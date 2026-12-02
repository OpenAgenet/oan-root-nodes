// Copyright (c) 2026 OpenAgenet contributors
//
// Initial author: JINLIANG XU
// Email: jlxufly@gmail.com

use super::*;

pub(super) fn pipeline_chunk_size(
    batch_size: usize,
    max_in_flight: usize,
    prepared_len: usize,
) -> usize {
    let upper = prepared_len.max(1);
    let configured = batch_size.min(max_in_flight.max(1)).max(1);
    configured.min(32).min(upper).max(1)
}

pub(super) fn completion_flush_size(batch_size: usize, prepared_len: usize) -> usize {
    batch_size.max(192).min(prepared_len.max(1))
}

pub(super) fn completion_flush_max_wait_ms(fetch_timeout_ms: u64) -> u64 {
    fetch_timeout_ms.clamp(250, 1_500)
}

pub(super) fn completion_buffer_max_items(batch_size: usize, max_in_flight: usize) -> usize {
    batch_size
        .max(max_in_flight.max(1))
        .saturating_mul(8)
        .clamp(384, 6_144)
}

pub(super) fn should_flush_callback_buffer(
    buffered_count: usize,
    flush_size: usize,
    max_items: usize,
    cycle_fetched: usize,
    oldest_age_ms: Option<u128>,
    max_wait_ms: u64,
) -> bool {
    if buffered_count == 0 {
        return false;
    }
    if buffered_count >= max_items {
        return true;
    }
    if buffered_count >= flush_size {
        return true;
    }
    if cycle_fetched == 0 {
        return true;
    }
    oldest_age_ms.unwrap_or(0) >= u128::from(max_wait_ms)
}

pub(super) fn should_force_flush_at_cycle_tail(
    buffered_count: usize,
    cycle_fetched: usize,
    fetch_limit: usize,
) -> bool {
    buffered_count > 0 && cycle_fetched > 0 && cycle_fetched < fetch_limit.max(1)
}

pub(super) async fn run_publisher_loop(state: AppState) -> Result<()> {
    let client = async_nats::connect(&state.config.events.endpoint).await?;
    let context = async_nats::jetstream::new(client);
    let stream = context
        .get_or_create_stream(async_nats::jetstream::stream::Config {
            name: state.config.events.stream.clone(),
            subjects: vec![state.config.events.subject.clone()],
            ..Default::default()
        })
        .await?;
    let consumer = stream
        .get_or_create_consumer(
            &state.config.events.durable_consumer,
            async_nats::jetstream::consumer::pull::Config {
                durable_name: Some(state.config.events.durable_consumer.clone()),
                ack_policy: async_nats::jetstream::consumer::AckPolicy::Explicit,
                ..Default::default()
            },
        )
        .await?;

    loop {
        let started = std::time::Instant::now();
        let mut cycle_metrics = PublisherCycleMetrics::default();
        let mut fetched = 0usize;
        let mut acked = 0usize;
        let mut failed = 0usize;
        let fetch_limit = state
            .config
            .events
            .batch_size
            .min(state.config.events.max_in_flight.max(1))
            .max(1);
        let mut messages = consumer
            .fetch()
            .max_messages(fetch_limit)
            .expires(TokioDuration::from_millis(
                state.config.events.fetch_timeout_ms.max(1),
            ))
            .messages()
            .await?;
        let fetch_started = std::time::Instant::now();

        let mut batch = Vec::new();
        while let Some(message) = messages.next().await {
            fetched += 1;
            let message = match message {
                Ok(message) => message,
                Err(err) => {
                    failed += 1;
                    record_cycle(
                        &state,
                        fetched,
                        acked,
                        failed,
                        started.elapsed().as_millis(),
                        cycle_metrics.clone(),
                        Some(err.to_string()),
                    );
                    continue;
                }
            };
            let decoded = decode_event_payload(&message.payload);
            batch.push((message, decoded));
        }
        cycle_metrics.fetch_elapsed_ms = fetch_started.elapsed().as_millis();
        cycle_metrics.effective_batch_size = batch.len();
        cycle_metrics.fetch_stage = PublisherStageRuntime {
            last_batch_size: batch.len(),
            last_concurrency: 1,
            last_success_count: batch.iter().filter(|(_, event)| event.is_ok()).count(),
            last_failure_count: batch.iter().filter(|(_, event)| event.is_err()).count(),
            last_elapsed_ms: cycle_metrics.fetch_elapsed_ms,
        };

        let (decoded, decode_failures) = decode_fetched_batch(batch);
        let fetch_failures = decode_failures.len();
        failed += fetch_failures;
        let mut terminal_ack_messages = decode_failures
            .into_iter()
            .map(|item| item.message)
            .collect::<Vec<_>>();
        let (decoded, duplicate_tasks) = dedupe_fetched_tasks_by_job_key(decoded);
        let duplicate_ack_count = duplicate_tasks.len();
        terminal_ack_messages.extend(duplicate_tasks.into_iter().map(|item| item.message));

        let (prepared, terminal_prepared_failures, root_fetch_metrics, binding_metrics) =
            if decoded.is_empty() {
                (
                    Vec::new(),
                    Vec::new(),
                    PublisherStageRuntime::default(),
                    PublisherStageRuntime::default(),
                )
            } else {
                match prepare_publish_batch(&state, decoded).await {
                    Ok(result) => result,
                    Err(err) => {
                        record_cycle(
                            &state,
                            fetched,
                            acked,
                            failed,
                            started.elapsed().as_millis(),
                            cycle_metrics,
                            Some(err.to_string()),
                        );
                        continue;
                    }
                }
            };
        terminal_ack_messages.extend(
            terminal_prepared_failures
                .into_iter()
                .map(|item| item.message),
        );
        cycle_metrics.root_fetch_elapsed_ms = root_fetch_metrics.last_elapsed_ms;
        cycle_metrics.binding_elapsed_ms = binding_metrics.last_elapsed_ms;
        cycle_metrics.root_fetch_stage = root_fetch_metrics;
        let binding_failure_count = binding_metrics.last_failure_count;
        cycle_metrics.binding_stage = binding_metrics;
        failed += cycle_metrics.root_fetch_stage.last_failure_count;
        failed += cycle_metrics.binding_stage.last_failure_count;

        if !prepared.is_empty() {
            let ack_concurrency = state.config.events.max_in_flight.max(1);
            cycle_metrics.ack_concurrency = ack_concurrency;
            let chunk_size = pipeline_chunk_size(
                state.config.events.batch_size,
                state.config.events.max_in_flight,
                prepared.len(),
            );
            let total_prepared = prepared.len();
            let mut publish_success_count = 0usize;
            let mut publish_failure_count = 0usize;
            let mut callback_success_count = 0usize;
            let mut ack_success_count = 0usize;
            let mut ack_target_count = fetch_failures + binding_failure_count + duplicate_ack_count;
            let mut chunk = Vec::with_capacity(chunk_size);
            let mut chunk_error: Option<String> = None;
            let callback_flush_size =
                completion_flush_size(state.config.events.batch_size, total_prepared);
            let callback_flush_max_wait_ms =
                completion_flush_max_wait_ms(state.config.events.fetch_timeout_ms);
            let callback_buffer_max_items = completion_buffer_max_items(
                state.config.events.batch_size,
                state.config.events.max_in_flight,
            );

            for item in prepared.into_iter() {
                chunk.push(item);
                if chunk.len() < chunk_size {
                    continue;
                }
                let (publish_success, publish_failure, chunk_successes, publish_elapsed_ms) =
                    match process_publish_chunk(&state, std::mem::take(&mut chunk)).await {
                        Ok(value) => value,
                        Err(err) => {
                            chunk_error = Some(err.to_string());
                            break;
                        }
                    };
                publish_success_count += publish_success;
                publish_failure_count += publish_failure;
                cycle_metrics.publish_elapsed_ms += publish_elapsed_ms;
                buffer_callback_successes(&state, chunk_successes, callback_buffer_max_items);
                if should_flush_pending_callbacks(
                    &state,
                    callback_flush_size,
                    callback_buffer_max_items,
                    fetched,
                    callback_flush_max_wait_ms,
                ) {
                    let (flushed_callbacks, acked_batch, callback_elapsed_ms) =
                        match flush_published_callback_batch(&state, ack_concurrency).await {
                            Ok(value) => value,
                            Err(err) => {
                                chunk_error = Some(err.to_string());
                                break;
                            }
                        };
                    callback_success_count += flushed_callbacks;
                    ack_target_count += flushed_callbacks;
                    ack_success_count += acked_batch;
                    acked += acked_batch;
                    cycle_metrics.callback_elapsed_ms += callback_elapsed_ms;
                }
            }
            if chunk_error.is_none() && !chunk.is_empty() {
                let (publish_success, publish_failure, chunk_successes, publish_elapsed_ms) =
                    match process_publish_chunk(&state, chunk).await {
                        Ok(value) => value,
                        Err(err) => {
                            chunk_error = Some(err.to_string());
                            (0, 0, Vec::new(), 0)
                        }
                    };
                publish_success_count += publish_success;
                publish_failure_count += publish_failure;
                cycle_metrics.publish_elapsed_ms += publish_elapsed_ms;
                buffer_callback_successes(&state, chunk_successes, callback_buffer_max_items);
            }
            if chunk_error.is_none()
                && should_flush_pending_callbacks(
                    &state,
                    callback_flush_size,
                    callback_buffer_max_items,
                    fetched,
                    callback_flush_max_wait_ms,
                )
            {
                let (flushed_callbacks, acked_batch, callback_elapsed_ms) =
                    match flush_published_callback_batch(&state, ack_concurrency).await {
                        Ok(value) => value,
                        Err(err) => {
                            chunk_error = Some(err.to_string());
                            (0, 0, 0)
                        }
                    };
                callback_success_count += flushed_callbacks;
                ack_target_count += flushed_callbacks;
                ack_success_count += acked_batch;
                acked += acked_batch;
                cycle_metrics.callback_elapsed_ms += callback_elapsed_ms;
            }
            if chunk_error.is_none() {
                let (buffered_count, _) = pending_callback_state(&state);
                if should_force_flush_at_cycle_tail(buffered_count, fetched, fetch_limit) {
                    let (flushed_callbacks, acked_batch, callback_elapsed_ms) =
                        match flush_published_callback_batch(&state, ack_concurrency).await {
                            Ok(value) => value,
                            Err(err) => {
                                chunk_error = Some(err.to_string());
                                (0, 0, 0)
                            }
                        };
                    callback_success_count += flushed_callbacks;
                    ack_target_count += flushed_callbacks;
                    ack_success_count += acked_batch;
                    acked += acked_batch;
                    cycle_metrics.callback_elapsed_ms += callback_elapsed_ms;
                }
            }
            if let Some(err) = chunk_error {
                record_cycle(
                    &state,
                    fetched,
                    acked,
                    failed,
                    started.elapsed().as_millis(),
                    cycle_metrics,
                    Some(err),
                );
                continue;
            }
            failed += publish_failure_count;

            if !terminal_ack_messages.is_empty() {
                let ack_started = std::time::Instant::now();
                let acked_batch = match ack_messages(terminal_ack_messages, ack_concurrency).await {
                    Ok(value) => value,
                    Err(err) => {
                        record_cycle(
                            &state,
                            fetched,
                            acked,
                            failed,
                            started.elapsed().as_millis(),
                            cycle_metrics,
                            Some(err.to_string()),
                        );
                        continue;
                    }
                };
                acked += acked_batch;
                ack_success_count += acked_batch;
                cycle_metrics.ack_elapsed_ms += ack_started.elapsed().as_millis();
                if acked_batch < fetch_failures + binding_failure_count + duplicate_ack_count {
                    failed += (fetch_failures + binding_failure_count + duplicate_ack_count)
                        - acked_batch;
                }
            }

            cycle_metrics.cdn_publish_stage = PublisherStageRuntime {
                last_batch_size: total_prepared,
                last_concurrency: 1,
                last_success_count: publish_success_count,
                last_failure_count: publish_failure_count,
                last_elapsed_ms: cycle_metrics.publish_elapsed_ms,
            };
            cycle_metrics.root_callback_stage = PublisherStageRuntime {
                last_batch_size: callback_success_count,
                last_concurrency: 1,
                last_success_count: callback_success_count,
                last_failure_count: 0,
                last_elapsed_ms: cycle_metrics.callback_elapsed_ms,
            };
            cycle_metrics.ack_stage = PublisherStageRuntime {
                last_batch_size: ack_target_count,
                last_concurrency: ack_concurrency,
                last_success_count: ack_success_count,
                last_failure_count: ack_target_count.saturating_sub(ack_success_count),
                last_elapsed_ms: cycle_metrics.ack_elapsed_ms,
            };
        } else if !terminal_ack_messages.is_empty() {
            let ack_concurrency = state.config.events.max_in_flight.max(1);
            cycle_metrics.ack_concurrency = ack_concurrency;
            let ack_started = std::time::Instant::now();
            let acked_batch = match ack_messages(terminal_ack_messages, ack_concurrency).await {
                Ok(value) => value,
                Err(err) => {
                    record_cycle(
                        &state,
                        fetched,
                        acked,
                        failed,
                        started.elapsed().as_millis(),
                        cycle_metrics,
                        Some(err.to_string()),
                    );
                    continue;
                }
            };
            acked += acked_batch;
            cycle_metrics.ack_elapsed_ms = ack_started.elapsed().as_millis();
            let ack_target_count = fetch_failures + binding_failure_count + duplicate_ack_count;
            cycle_metrics.ack_stage = PublisherStageRuntime {
                last_batch_size: ack_target_count,
                last_concurrency: ack_concurrency,
                last_success_count: acked_batch,
                last_failure_count: ack_target_count.saturating_sub(acked_batch),
                last_elapsed_ms: cycle_metrics.ack_elapsed_ms,
            };
            if acked_batch < ack_target_count {
                failed += ack_target_count - acked_batch;
            }
        }
        if fetched == 0 {
            let callback_flush_size = completion_flush_size(state.config.events.batch_size, 1);
            let callback_flush_max_wait_ms =
                completion_flush_max_wait_ms(state.config.events.fetch_timeout_ms);
            let callback_buffer_max_items = completion_buffer_max_items(
                state.config.events.batch_size,
                state.config.events.max_in_flight,
            );
            if should_flush_pending_callbacks(
                &state,
                callback_flush_size,
                callback_buffer_max_items,
                0,
                callback_flush_max_wait_ms,
            ) {
                let ack_concurrency = state.config.events.max_in_flight.max(1);
                let (flushed_callbacks, acked_batch, callback_elapsed_ms) =
                    match flush_published_callback_batch(&state, ack_concurrency).await {
                        Ok(value) => value,
                        Err(err) => {
                            record_cycle(
                                &state,
                                fetched,
                                acked,
                                failed,
                                started.elapsed().as_millis(),
                                cycle_metrics,
                                Some(err.to_string()),
                            );
                            tokio::task::yield_now().await;
                            continue;
                        }
                    };
                acked += acked_batch;
                cycle_metrics.callback_elapsed_ms += callback_elapsed_ms;
                cycle_metrics.root_callback_stage = PublisherStageRuntime {
                    last_batch_size: flushed_callbacks,
                    last_concurrency: 1,
                    last_success_count: flushed_callbacks,
                    last_failure_count: 0,
                    last_elapsed_ms: cycle_metrics.callback_elapsed_ms,
                };
                cycle_metrics.ack_stage = PublisherStageRuntime {
                    last_batch_size: flushed_callbacks,
                    last_concurrency: ack_concurrency,
                    last_success_count: acked_batch,
                    last_failure_count: flushed_callbacks.saturating_sub(acked_batch),
                    last_elapsed_ms: cycle_metrics.ack_elapsed_ms,
                };
                if acked_batch < flushed_callbacks {
                    failed += flushed_callbacks - acked_batch;
                }
            }
        }
        record_cycle(
            &state,
            fetched,
            acked,
            failed,
            started.elapsed().as_millis(),
            cycle_metrics,
            None,
        );
        if fetched == 0 {
            tokio::task::yield_now().await;
        }
    }
}

pub(super) async fn process_publish_chunk(
    state: &AppState,
    chunk: Vec<PreparedPublishTask>,
) -> Result<(usize, usize, Vec<ChunkPublishSuccess>, u128)> {
    if chunk.is_empty() {
        return Ok((0, 0, Vec::new(), 0));
    }
    let publish_started = std::time::Instant::now();
    let publish_outcome = publish_packages_to_cdn(
        state,
        chunk
            .iter()
            .map(|item| (item.publication_cursor, item.package.clone()))
            .collect(),
    )
    .await?;

    let mut successful = Vec::new();
    let mut unknown_publish_failures = 0usize;
    for item in chunk {
        if publish_outcome
            .published_cursors
            .contains(&item.publication_cursor)
        {
            successful.push(ChunkPublishSuccess {
                item: ResourceCdnPublishBatchItem {
                    publication_cursor: item.publication_cursor,
                    package: item.package.clone(),
                },
                message: item.message,
            });
        } else if !publish_outcome
            .failed_cursors
            .contains(&item.publication_cursor)
        {
            unknown_publish_failures = unknown_publish_failures.saturating_add(1);
        }
    }

    Ok((
        publish_outcome.published_count,
        publish_outcome.retry_count + unknown_publish_failures,
        successful,
        publish_outcome
            .publish_elapsed_ms
            .max(publish_started.elapsed().as_millis()),
    ))
}

pub(super) async fn flush_published_callback_batch(
    state: &AppState,
    ack_concurrency: usize,
) -> Result<(usize, usize, u128)> {
    let drained = take_pending_callback_batch(state);
    if drained.is_empty() {
        return Ok((0, 0, 0));
    }
    let items = drained
        .iter()
        .map(|item| item.item.clone())
        .collect::<Vec<_>>();
    let messages = drained
        .into_iter()
        .map(|item| item.message)
        .collect::<Vec<_>>();
    let callback_started = std::time::Instant::now();
    mark_root_jobs_published(state, &items).await?;
    let callback_elapsed_ms = callback_started.elapsed().as_millis();
    let acked_batch = ack_messages(messages, ack_concurrency).await?;
    Ok((items.len(), acked_batch, callback_elapsed_ms))
}

pub(super) fn buffer_callback_successes(
    state: &AppState,
    successes: Vec<ChunkPublishSuccess>,
    _max_items: usize,
) {
    if successes.is_empty() {
        return;
    }
    if let Ok(mut pending) = state.pending_callbacks.lock() {
        if pending.first_buffered_at.is_none() {
            pending.first_buffered_at = Some(std::time::Instant::now());
        }
        pending.items.extend(successes);
    }
}

pub(super) fn pending_callback_state(state: &AppState) -> (usize, Option<u128>) {
    state.pending_callbacks.lock().map_or((0, None), |pending| {
        (
            pending.items.len(),
            pending
                .first_buffered_at
                .map(|started| started.elapsed().as_millis()),
        )
    })
}

pub(super) fn should_flush_pending_callbacks(
    state: &AppState,
    flush_size: usize,
    max_items: usize,
    cycle_fetched: usize,
    max_wait_ms: u64,
) -> bool {
    let (buffered_count, oldest_age_ms) = pending_callback_state(state);
    should_flush_callback_buffer(
        buffered_count,
        flush_size,
        max_items,
        cycle_fetched,
        oldest_age_ms,
        max_wait_ms,
    )
}

pub(super) fn take_pending_callback_batch(state: &AppState) -> Vec<ChunkPublishSuccess> {
    if let Ok(mut pending) = state.pending_callbacks.lock() {
        pending.first_buffered_at = None;
        return std::mem::take(&mut pending.items);
    }
    Vec::new()
}

pub(super) async fn ack_messages(
    messages: Vec<async_nats::jetstream::Message>,
    concurrency: usize,
) -> Result<usize> {
    if messages.is_empty() {
        return Ok(0);
    }
    let mut acked = 0usize;
    let mut in_flight = JoinSet::new();
    let mut iter = messages.into_iter();
    let concurrency = concurrency.max(1);
    loop {
        while in_flight.len() < concurrency {
            let Some(message) = iter.next() else {
                break;
            };
            in_flight
                .spawn(async move { message.ack().await.map_err(|err| anyhow!(err.to_string())) });
        }
        if in_flight.is_empty() {
            break;
        }
        let Some(result) = in_flight.join_next().await else {
            break;
        };
        result.map_err(|err| anyhow!("cdn_publisher_ack_task_failed:{err}"))??;
        acked += 1;
    }
    Ok(acked)
}

pub(super) fn decode_fetched_batch(
    batch: Vec<(
        async_nats::jetstream::Message,
        Result<CdnPublishRequestedEvent>,
    )>,
) -> (Vec<FetchedEventTask>, Vec<TerminalFailureTask>) {
    let mut decoded = Vec::new();
    let mut failures = Vec::new();
    for (message, event) in batch {
        match event {
            Ok(event) => decoded.push(FetchedEventTask { message, event }),
            Err(err) => {
                eprintln!("cdn-publisher failed to decode task: {err}");
                failures.push(TerminalFailureTask { message });
            }
        }
    }
    (decoded, failures)
}

pub(super) fn decode_event_payload(payload: &[u8]) -> Result<CdnPublishRequestedEvent> {
    let event: CdnPublishRequestedEvent = serde_json::from_slice(payload)?;
    event.validate().map_err(|err| anyhow!(err))?;
    Ok(event)
}

pub(super) fn dedupe_fetched_tasks_by_job_key(
    tasks: Vec<FetchedEventTask>,
) -> (Vec<FetchedEventTask>, Vec<FetchedEventTask>) {
    split_duplicate_tasks_by_key(tasks, |task| task.event.job_key.as_str())
}

pub(super) fn split_duplicate_tasks_by_key<T, F>(tasks: Vec<T>, key: F) -> (Vec<T>, Vec<T>)
where
    F: Fn(&T) -> &str,
{
    let mut seen = BTreeSet::new();
    let mut unique = Vec::new();
    let mut duplicates = Vec::new();
    for task in tasks {
        if seen.insert(key(&task).to_owned()) {
            unique.push(task);
        } else {
            duplicates.push(task);
        }
    }
    (unique, duplicates)
}

pub(super) async fn prepare_publish_batch(
    state: &AppState,
    decoded: Vec<FetchedEventTask>,
) -> Result<(
    Vec<PreparedPublishTask>,
    Vec<TerminalFailureTask>,
    PublisherStageRuntime,
    PublisherStageRuntime,
)> {
    if decoded.is_empty() {
        return Ok((
            Vec::new(),
            Vec::new(),
            PublisherStageRuntime::default(),
            PublisherStageRuntime::default(),
        ));
    }
    let input_batch_size = decoded.len();
    let root_fetch_started = std::time::Instant::now();
    let event_refs = decoded.iter().map(|item| &item.event).collect::<Vec<_>>();
    let packages = fetch_resource_packages_batch(state, event_refs.as_slice()).await?;
    let root_fetch_elapsed_ms = root_fetch_started.elapsed().as_millis();

    let binding_started = std::time::Instant::now();
    let events = decoded
        .iter()
        .map(|item| item.event.clone())
        .collect::<Vec<_>>();
    let classification = classify_prepared_packages(&events, &packages);
    let mut classified_by_job = classification
        .prepared
        .into_iter()
        .map(|(job_key, publication_cursor, package)| (job_key, (publication_cursor, package)))
        .collect::<BTreeMap<_, _>>();
    let mut prepared = Vec::new();
    let mut terminal_failures = Vec::new();
    for item in decoded {
        if let Some((publication_cursor, package)) = classified_by_job.remove(&item.event.job_key) {
            prepared.push(PreparedPublishTask {
                message: item.message,
                publication_cursor,
                package,
            });
        } else if classification
            .terminal_job_keys
            .contains(&item.event.job_key)
        {
            eprintln!(
                "cdn-publisher dropped terminal invalid task for job: {}",
                item.event.job_key
            );
            terminal_failures.push(TerminalFailureTask {
                message: item.message,
            });
        } else if !packages.contains_key(&item.event.job_key) {
            eprintln!(
                "cdn-publisher will retry missing root package for job: {}",
                item.event.job_key
            );
        } else {
            eprintln!(
                "cdn-publisher will retry unresolved task for {}",
                item.event.job_key
            );
        }
    }
    let binding_elapsed_ms = binding_started.elapsed().as_millis();
    Ok((
        prepared,
        terminal_failures,
        PublisherStageRuntime {
            last_batch_size: input_batch_size,
            last_concurrency: 1,
            last_success_count: input_batch_size.saturating_sub(classification.root_fetch_failures),
            last_failure_count: classification.root_fetch_failures,
            last_elapsed_ms: root_fetch_elapsed_ms,
        },
        PublisherStageRuntime {
            last_batch_size: input_batch_size.saturating_sub(classification.root_fetch_failures),
            last_concurrency: 1,
            last_success_count: input_batch_size.saturating_sub(
                classification.root_fetch_failures + classification.binding_failures,
            ),
            last_failure_count: classification.binding_failures,
            last_elapsed_ms: binding_elapsed_ms,
        },
    ))
}

pub(super) fn validate_package_matches_event(
    package: &ResourcePackage,
    event: &CdnPublishRequestedEvent,
) -> Result<()> {
    if package.resource_did != event.resource_did {
        return Err(anyhow!("resource_did_mismatch"));
    }
    if package.package_version != event.package_version {
        return Err(anyhow!("package_version_mismatch"));
    }
    Ok(())
}

pub(super) fn classify_prepared_packages(
    events: &[CdnPublishRequestedEvent],
    packages: &BTreeMap<String, (i64, ResourcePackage)>,
) -> PreparedBatchClassification {
    let mut classification = PreparedBatchClassification::default();
    for event in events {
        let job_key = event.job_key.clone();
        let Some((publication_cursor, package)) = packages.get(&job_key).cloned() else {
            classification.root_fetch_failures += 1;
            continue;
        };
        if validate_package_matches_event(&package, event).is_err() {
            classification.binding_failures += 1;
            classification.terminal_job_keys.insert(job_key);
            continue;
        }
        classification
            .prepared
            .push((job_key, publication_cursor, package));
    }
    classification
}

pub(super) async fn fetch_resource_packages_batch(
    state: &AppState,
    events: &[&CdnPublishRequestedEvent],
) -> Result<std::collections::BTreeMap<String, (i64, ResourcePackage)>> {
    if events.is_empty() {
        return Ok(std::collections::BTreeMap::new());
    }
    let Some(admin_token) = state.config.root.admin_token.as_ref() else {
        return Err(anyhow!("root_admin_token_required_for_package_batch"));
    };
    let url = root_package_batch_url(
        &state.config.root.endpoint,
        &state.config.root.package_batch_path,
    )?;
    let mut packages = BTreeMap::new();
    for chunk in events.chunks(ROOT_BATCH_MAX_JOBS) {
        let jobs = chunk
            .iter()
            .map(|event| {
                json!({
                    "jobKey": event.job_key
                })
            })
            .collect::<Vec<_>>();
        let response = state
            .client
            .post(url.clone())
            .bearer_auth(admin_token)
            .json(&json!({ "jobs": jobs }))
            .send()
            .await?;
        let status = response.status();
        let value = response.json::<Value>().await.unwrap_or_else(|_| json!({}));
        if !status.is_success() {
            return Err(anyhow!("root_package_batch_failed:{status}:{value}"));
        }
        let items = serde_json::from_value::<Vec<RootBatchPackageItem>>(
            value
                .get("items")
                .cloned()
                .ok_or_else(|| anyhow!("root_package_batch_items_missing"))?,
        )?;
        for item in items {
            if item.job_key.trim().is_empty() {
                return Err(anyhow!("root_package_batch_job_key_missing"));
            }
            if item.publication_cursor <= 0 {
                return Err(anyhow!("root_package_batch_cursor_missing"));
            }
            if item.resource_did != item.package.resource_did {
                return Err(anyhow!("root_package_batch_resource_did_mismatch"));
            }
            if item.package_version != item.package.package_version {
                return Err(anyhow!("root_package_batch_package_version_mismatch"));
            }
            if item.package_hash != item.package.package_hash {
                return Err(anyhow!("root_package_batch_package_hash_mismatch"));
            }
            if item.did_document_hash != item.package.did_document_hash {
                return Err(anyhow!("root_package_batch_did_document_hash_mismatch"));
            }
            if item.metadata_hash != item.package.metadata_hash {
                return Err(anyhow!("root_package_batch_metadata_hash_mismatch"));
            }
            packages.insert(item.job_key, (item.publication_cursor, item.package));
        }
    }
    Ok(packages)
}


pub(super) fn root_package_batch_url(root_endpoint: &str, path: &str) -> Result<Url> {
    let mut url = Url::parse(root_endpoint)?;
    {
        let mut segments = url
            .path_segments_mut()
            .map_err(|_| anyhow!("root_endpoint_cannot_be_base"))?;
        segments.pop_if_empty();
        for segment in path.trim_start_matches('/').split('/') {
            if !segment.is_empty() {
                segments.push(segment);
            }
        }
    }
    Ok(url)
}

pub(super) async fn publish_packages_to_cdn(
    state: &AppState,
    packages: Vec<(i64, ResourcePackage)>,
) -> Result<CdnBatchPublishOutcome> {
    if packages.is_empty() {
        return Ok(CdnBatchPublishOutcome::default());
    }
    let request = build_cdn_batch_publish_request(state, packages)?;
    let url = cdn_publish_batch_url(
        &state.config.cdn.endpoint,
        &state.config.cdn.publish_batch_path,
    )?;
    let publish_started = std::time::Instant::now();
    let response = state.client.post(url).json(&request).send().await?;
    let publish_elapsed_ms = publish_started.elapsed().as_millis();
    let status = response.status();
    let body = response.text().await?;
    let value = serde_json::from_str::<Value>(&body).unwrap_or_else(|_| {
        json!({
            "rawBody": body
        })
    });
    if !status.is_success() {
        return Err(anyhow!("cdn_publish_failed:{status}:{value}"));
    }
    let published_cursors = extract_publish_cursors(&value, "items")?;
    let failed_cursors = extract_publish_cursors(&value, "failed").unwrap_or_default();
    let retry_count = value
        .get("failedCount")
        .and_then(Value::as_u64)
        .unwrap_or(0) as usize;
    if published_cursors.len() + retry_count != request.items.len() {
        return Err(anyhow!(
            "cdn_publish_response_count_mismatch:accepted={} failed={} requested={}",
            published_cursors.len(),
            retry_count,
            request.items.len()
        ));
    }
    Ok(CdnBatchPublishOutcome {
        published_count: published_cursors.len(),
        retry_count,
        failed_cursors,
        published_cursors,
        publish_elapsed_ms,
    })
}

pub(super) fn extract_publish_cursors(value: &Value, field: &str) -> Result<BTreeSet<i64>> {
    let mut cursors = BTreeSet::new();
    let items = value
        .get(field)
        .and_then(Value::as_array)
        .ok_or_else(|| anyhow!("cdn_publish_items_missing"))?;
    for item in items {
        let cursor = item
            .get("publicationCursor")
            .and_then(Value::as_i64)
            .ok_or_else(|| anyhow!("cdn_publish_item_cursor_missing"))?;
        cursors.insert(cursor);
    }
    Ok(cursors)
}

pub(super) async fn mark_root_jobs_published(
    state: &AppState,
    items: &[ResourceCdnPublishBatchItem],
) -> Result<()> {
    let Some(admin_token) = state.config.root.admin_token.as_ref() else {
        return Err(anyhow!("root_admin_token_required_for_mark_published"));
    };
    let url = root_mark_published_url(
        &state.config.root.endpoint,
        &state.config.root.mark_published_path,
    )?;
    let jobs = build_mark_published_jobs(items);
    for chunk in jobs.chunks(ROOT_BATCH_MAX_JOBS) {
        let response = state
            .client
            .post(url.clone())
            .bearer_auth(admin_token)
            .json(&json!({ "jobs": chunk }))
            .send()
            .await?;
        let status = response.status();
        let value = response.json::<Value>().await.unwrap_or_else(|_| json!({}));
        if !status.is_success() {
            return Err(anyhow!("root_mark_published_failed:{status}:{value}"));
        }
    }
    Ok(())
}

pub(super) fn build_mark_published_jobs(items: &[ResourceCdnPublishBatchItem]) -> Vec<Value> {
    items
        .iter()
        .map(|item| {
            json!({
                "jobKey": format!("{}:{}", item.package.resource_did, item.package.package_version)
            })
        })
        .collect()
}

pub(super) fn root_mark_published_url(root_endpoint: &str, path: &str) -> Result<Url> {
    let mut url = Url::parse(root_endpoint)?;
    let path = path.trim_start_matches('/');
    {
        let mut segments = url
            .path_segments_mut()
            .map_err(|_| anyhow!("root_endpoint_cannot_be_base"))?;
        segments.pop_if_empty();
        for segment in path.split('/') {
            segments.push(segment);
        }
    }
    Ok(url)
}

pub(super) fn cdn_publish_batch_url(cdn_endpoint: &str, path: &str) -> Result<Url> {
    let mut url = Url::parse(cdn_endpoint)?;
    let path = path.trim_start_matches('/');
    {
        let mut segments = url
            .path_segments_mut()
            .map_err(|_| anyhow!("cdn_endpoint_cannot_be_base"))?;
        segments.pop_if_empty();
        for segment in path.split('/') {
            segments.push(segment);
        }
    }
    Ok(url)
}

pub(super) fn build_cdn_batch_publish_request(
    state: &AppState,
    packages: Vec<(i64, ResourcePackage)>,
) -> Result<ResourceCdnBatchPublishRequest> {
    let items = packages
        .into_iter()
        .map(
            |(publication_cursor, package)| ResourceCdnPublishBatchItem {
                publication_cursor,
                package,
            },
        )
        .collect::<Vec<_>>();
    let verification_method = format!("{}#key-1", state.root_did);
    let envelope = create_signed_request_envelope(SignedRequestEnvelopeInput {
        request_id: request_id("resource-cdn-batch-publish"),
        protocol_version: OAN_RESOURCE_PROTOCOL_VERSION.to_owned(),
        purpose: PURPOSE_CDN_PUBLISH.to_owned(),
        method: "POST".to_owned(),
        path: PATH_CDN_RESOURCES_BATCH.to_owned(),
        aud: state.root_did.clone(),
        payload: &items,
        creator: state.root_did.clone(),
        verification_method,
        signing_key: &state.signing_key,
        nonce: request_nonce("resource-cdn-batch-publish"),
    })?;
    Ok(ResourceCdnBatchPublishRequest {
        items,
        upstream_auth: envelope,
    })
}

pub(super) fn record_cycle(
    state: &AppState,
    fetched: usize,
    acked: usize,
    failed: usize,
    elapsed_ms: u128,
    metrics: PublisherCycleMetrics,
    error: Option<String>,
) {
    if let Ok(mut runtime) = state.runtime.lock() {
        runtime.last_fetched_count = fetched;
        runtime.last_acked_count = acked;
        runtime.last_failed_count = failed;
        runtime.total_acked_count = runtime.total_acked_count.saturating_add(acked as u64);
        runtime.total_failed_count = runtime.total_failed_count.saturating_add(failed as u64);
        runtime.last_elapsed_ms = elapsed_ms;
        runtime.last_fetch_elapsed_ms = metrics.fetch_elapsed_ms;
        runtime.last_prepare_elapsed_ms = metrics
            .root_fetch_elapsed_ms
            .saturating_add(metrics.binding_elapsed_ms);
        runtime.last_publish_elapsed_ms = metrics.publish_elapsed_ms;
        runtime.last_callback_elapsed_ms = metrics.callback_elapsed_ms;
        runtime.last_ack_elapsed_ms = metrics.ack_elapsed_ms;
        runtime.last_effective_batch_size = metrics.effective_batch_size;
        runtime.last_ack_concurrency = metrics.ack_concurrency;
        runtime.fetch_stage = metrics.fetch_stage;
        runtime.root_fetch_stage = metrics.root_fetch_stage;
        runtime.binding_stage = metrics.binding_stage;
        runtime.cdn_publish_stage = metrics.cdn_publish_stage;
        runtime.root_callback_stage = metrics.root_callback_stage;
        runtime.ack_stage = metrics.ack_stage;
        if error.is_some() {
            runtime.last_error = error;
        }
        runtime.updated_at = Some(Utc::now());
    }
}
