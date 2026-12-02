// Copyright (c) 2026 OpenAgenet contributors
//
// Initial author: JINLIANG XU
// Email: jlxufly@gmail.com

use super::*;

pub(super) fn spawn_root_background_workers(state: AppState) {
    let discovery_state = state.clone();
    tokio::spawn(async move {
        root_discovery_worker_loop(discovery_state).await;
    });
    if (state.sqlite.is_some() || state.postgres.is_some()) && state.config.debug.export_snapshots {
        tokio::spawn(async move {
            root_debug_export_loop(state).await;
        });
    }
}

pub(super) fn spawn_request_nonce_cleanup(state: AppState) {
    tokio::spawn(async move {
        let mut delay = request_nonce_cleanup_delay(0);
        loop {
            sleep(delay).await;
            match state
                .request_nonce_store
                .cleanup_expired(Utc::now(), ROOT_REQUEST_NONCE_CLEANUP_BATCH)
                .await
            {
                Ok(deleted) => delay = request_nonce_cleanup_delay(deleted),
                Err(err) => {
                    eprintln!("request nonce cleanup failed: {err}");
                    delay = request_nonce_cleanup_delay(0);
                }
            }
        }
    });
}

pub(super) fn request_nonce_cleanup_delay(deleted: u64) -> TokioDuration {
    if deleted == ROOT_REQUEST_NONCE_CLEANUP_BATCH as u64 {
        TokioDuration::from_secs(ROOT_REQUEST_NONCE_CLEANUP_BACKLOG_INTERVAL_SECONDS)
    } else {
        TokioDuration::from_secs(ROOT_REQUEST_NONCE_CLEANUP_INTERVAL_SECONDS)
    }
}

pub(super) fn spawn_cdn_outbox_relay(state: AppState) {
    tokio::spawn(async move {
        root_cdn_outbox_relay_loop(state).await;
    });
}

pub(super) fn spawn_trust_indexer_watcher(state: AppState) {
    tokio::spawn(async move {
        let interval_ms = state
            .config
            .security
            .trust_indexer
            .poll_interval_ms
            .max(500);
        loop {
            if let Err(err) = reconcile_governance_state(&state).await {
                eprintln!("trust indexer reconciliation failed: {err}");
            }
            sleep(TokioDuration::from_millis(interval_ms)).await;
        }
    });
}

pub(super) async fn root_cdn_outbox_relay_loop(state: AppState) {
    let interval_ms = state.config.security.workers.cdn_interval_ms.max(100);
    loop {
        let _ = consume_pending_worker_signal_trigger(&state, true);
        let cycle = match run_cdn_outbox_relay_cycle(&state).await {
            Ok(result) => Some(result),
            Err(err) => {
                eprintln!("root cdn outbox relay cycle failed: {err}");
                None
            }
        };
        let made_progress = cycle.as_ref().map(cdn_cycle_made_progress).unwrap_or(false);
        let should_continue_immediately = cycle
            .as_ref()
            .map(cdn_cycle_should_continue_immediately)
            .unwrap_or(false);
        if should_continue_immediately {
            tokio::task::yield_now().await;
            continue;
        }
        if made_progress {
            continue;
        }
        record_worker_noop_cycle(&state, true);
        tokio::select! {
            _ = state.cdn_worker_notify.notified() => {
                record_worker_trigger(&state, true, WorkerTriggerType::Event);
                if let Some(delay_ms) = take_worker_event_delay_ms(&state, true) {
                    record_worker_event_delay(&state, true, delay_ms);
                }
            }
            _ = sleep(TokioDuration::from_millis(interval_ms)) => {
                record_worker_trigger(&state, true, WorkerTriggerType::Timer);
            }
        }
    }
}

pub(super) async fn root_discovery_worker_loop(state: AppState) {
    let interval_ms = state.config.security.workers.discovery_interval_ms.max(100);
    loop {
        let _ = consume_pending_worker_signal_trigger(&state, false);
        let cycle = match run_discovery_notify_cycle(&state).await {
            Ok(result) => Some(result),
            Err(err) => {
                eprintln!("root discovery worker cycle failed: {err}");
                None
            }
        };
        let made_progress = cycle
            .as_ref()
            .map(discovery_cycle_made_progress)
            .unwrap_or(false);
        let should_continue_immediately = cycle
            .as_ref()
            .map(discovery_cycle_should_continue_immediately)
            .unwrap_or(false);
        if should_continue_immediately {
            tokio::task::yield_now().await;
            continue;
        }
        if made_progress {
            continue;
        }
        record_worker_noop_cycle(&state, false);
        tokio::select! {
            _ = state.discovery_worker_notify.notified() => {
                record_worker_trigger(&state, false, WorkerTriggerType::Event);
                if let Some(delay_ms) = take_worker_event_delay_ms(&state, false) {
                    record_worker_event_delay(&state, false, delay_ms);
                }
            }
            _ = sleep(TokioDuration::from_millis(interval_ms)) => {
                record_worker_trigger(&state, false, WorkerTriggerType::Timer);
            }
        }
    }
}

pub(super) async fn root_debug_export_loop(state: AppState) {
    loop {
        if let Err(err) = export_root_debug_snapshot(&state).await {
            eprintln!("root debug export failed: {err}");
        }
        sleep(TokioDuration::from_millis(
            state.config.debug.export_interval_ms.max(100),
        ))
        .await;
    }
}

pub(super) async fn api_mark_cdn_publication_jobs_published(
    headers: HeaderMap,
    State(state): State<AppState>,
    Json(request): Json<MarkCdnPublicationJobsPublishedRequest>,
) -> ApiResult<Value> {
    let started = Instant::now();
    let _principal = require_admin(&headers, &state)?;
    if request.jobs.is_empty() {
        return Err(ApiError::bad_request("empty_jobs"));
    }
    if request.jobs.len() > MAX_CDN_PUBLICATION_JOB_REQUESTS {
        return Err(ApiError::bad_request("too_many_jobs"));
    }
    let job_keys = request
        .jobs
        .iter()
        .map(|job| job.job_key.trim().to_owned())
        .collect::<Vec<_>>();
    if job_keys.iter().any(|job_key| job_key.is_empty()) {
        return Err(ApiError::bad_request("empty_job_key"));
    }
    if job_keys
        .iter()
        .any(|job_key| job_key.len() > MAX_CDN_PUBLICATION_JOB_KEY_BYTES)
    {
        return Err(ApiError::bad_request("job_key_too_long"));
    }
    let authorization_state = current_authorization_state(&state);
    let completion = repository::complete_cdn_publication_jobs_impl(
        &state,
        &request.jobs,
        &authorization_state.discovery_nodes,
        &state.tag_tree,
    )
    .await
    .map_err(|err| {
        let message = err.to_string();
        if message.contains("unknown_cdn_publication_job") {
            ApiError::bad_request(message)
        } else {
            ApiError::internal(err)
        }
    })?;
    invalidate_status_counts_cache(&state);
    let total_elapsed_ms = started.elapsed().as_millis();
    record_mark_published_runtime(
        &state,
        MarkPublishedRuntimeSample {
            job_count: completion.marked_count,
            fetch_elapsed_ms: completion.fetch_elapsed_ms,
            fetch_sql_elapsed_ms: completion.fetch_sql_elapsed_ms,
            watermark_match_elapsed_ms: completion.watermark_match_elapsed_ms,
            update_elapsed_ms: completion.update_elapsed_ms,
            watermark_elapsed_ms: completion.watermark_elapsed_ms,
            store_items_elapsed_ms: completion.store_items_elapsed_ms,
            upsert_targets_elapsed_ms: completion.upsert_targets_elapsed_ms,
            delete_jobs_elapsed_ms: completion.delete_jobs_elapsed_ms,
            total_elapsed_ms,
        },
    );
    if completion.advanced_discovery_count > 0 {
        signal_worker_event(&state, false);
    }
    Ok(Json(json!({
        "status": "ok",
        "markedCount": completion.marked_count,
        "storedNotificationCount": completion.stored_notification_count,
        "advancedDiscoveryCount": completion.advanced_discovery_count,
        "timing": {
            "fetchElapsedMs": completion.fetch_elapsed_ms,
            "fetchSqlElapsedMs": completion.fetch_sql_elapsed_ms,
            "watermarkMatchElapsedMs": completion.watermark_match_elapsed_ms,
            "updateElapsedMs": completion.update_elapsed_ms,
            "watermarkElapsedMs": completion.watermark_elapsed_ms,
            "storeItemsElapsedMs": completion.store_items_elapsed_ms,
            "upsertTargetsElapsedMs": completion.upsert_targets_elapsed_ms,
            "deleteJobsElapsedMs": completion.delete_jobs_elapsed_ms,
            "totalElapsedMs": total_elapsed_ms
        }
    })))
}

pub(super) async fn api_cdn_publication_jobs_packages(
    headers: HeaderMap,
    State(state): State<AppState>,
    Json(request): Json<CdnPublicationJobsPackageRequest>,
) -> ApiResult<Value> {
    let _principal = require_admin(&headers, &state)?;
    if request.jobs.is_empty() {
        return Err(ApiError::bad_request("empty_jobs"));
    }
    if request.jobs.len() > MAX_CDN_PUBLICATION_JOB_REQUESTS {
        return Err(ApiError::bad_request("too_many_jobs"));
    }
    let job_keys = request
        .jobs
        .iter()
        .map(|job| job.job_key.trim().to_owned())
        .collect::<Vec<_>>();
    if job_keys.iter().any(|job_key| job_key.is_empty()) {
        return Err(ApiError::bad_request("empty_job_key"));
    }
    if job_keys
        .iter()
        .any(|job_key| job_key.len() > MAX_CDN_PUBLICATION_JOB_KEY_BYTES)
    {
        return Err(ApiError::bad_request("job_key_too_long"));
    }
    let packages = resource_packages_for_jobs(&state, &job_keys)
        .await
        .map_err(|err| match err.to_string().as_str() {
            "resource_package_too_large" | "batch_response_too_large" => {
                ApiError::bad_request(err.to_string())
            }
            _ => ApiError::internal(err),
        })?;
    let mut response_bytes = 0_usize;
    let mut items = Vec::new();
    for job_key in &job_keys {
        let Some((package, publication_cursor)) = packages.get(job_key) else {
            continue;
        };
        let item = json!({
                    "jobKey": job_key,
                    "publicationCursor": publication_cursor,
                    "resourceDid": package.resource_did,
                    "packageVersion": package.package_version,
                    "packageHash": package.package_hash,
                    "didDocumentHash": package.did_document_hash,
                    "metadataHash": package.metadata_hash,
                    "package": package
        });
        let item_bytes = serde_json::to_vec(&item).map_err(ApiError::internal)?.len();
        if item_bytes > MAX_CDN_PUBLICATION_PACKAGE_BYTES {
            return Err(ApiError::bad_request("resource_package_too_large"));
        }
        if response_bytes.saturating_add(item_bytes) > MAX_CDN_PUBLICATION_RESPONSE_BYTES {
            return Err(ApiError::bad_request("batch_response_too_large"));
        }
        response_bytes = response_bytes.saturating_add(item_bytes);
        items.push(item);
    }
    Ok(Json(json!({
        "status": "ok",
        "requestedCount": request.jobs.len(),
        "foundCount": items.len(),
        "items": items
    })))
}

pub(super) async fn api_cdn_publish_queue(State(state): State<AppState>) -> ApiResult<Value> {
    let queue = read_cdn_queue(&state).await.map_err(ApiError::internal)?;
    Ok(Json(json!({ "items": queue, "count": queue.len() })))
}

pub(super) async fn api_discovery_notify_queue(State(state): State<AppState>) -> ApiResult<Value> {
    let queue = read_discovery_queue(&state)
        .await
        .map_err(ApiError::internal)?;
    Ok(Json(json!({ "items": queue, "count": queue.len() })))
}

pub(super) async fn enqueue_resource_cdn(
    state: &AppState,
    package: &ResourcePackage,
) -> Result<()> {
    let mut queue: Vec<ResourcePackage> = state
        .data
        .read("queues/cdn-publish.json")
        .unwrap_or_default();
    queue.retain(|item| item.resource_did != package.resource_did);
    queue.push(package.clone());
    state.data.write("queues/cdn-publish.json", &queue)?;
    Ok(())
}




pub(super) async fn publish_cdn_requested_outbox_event(
    state: &AppState,
    event: &CdnPublishRequestedEvent,
) -> Result<()> {
    match state.event_publisher.publish_cdn_requested(event).await {
        Ok(true) => record_event_publish_success(state),
        Ok(false) => {}
        Err(err) => {
            record_event_publish_failure(state, &err.to_string());
            return Err(err);
        }
    }
    Ok(())
}

pub(super) async fn read_cdn_queue(state: &AppState) -> Result<Vec<ResourcePackage>> {
    repository::read_cdn_queue_impl(state).await
}

pub(super) async fn read_ready_cdn_queue(state: &AppState) -> Result<Vec<ResourcePackage>> {
    repository::read_ready_cdn_queue_impl(state).await
}

pub(super) async fn read_discovery_queue(state: &AppState) -> Result<Vec<Value>> {
    if state.sqlite.is_some() || state.postgres.is_some() {
        let targets = read_discovery_target_states(state).await?;
        return Ok(targets
            .into_iter()
            .filter(|item| item.pending_cursor > item.delivered_cursor)
            .map(|item| {
                json!({
                    "discoveryDid": item.discovery_did,
                    "pendingCursor": item.pending_cursor,
                    "deliveredCursor": item.delivered_cursor,
                    "status": item.status,
                    "attemptCount": item.attempt_count,
                    "nextAttemptAt": item.next_attempt_at,
                    "lastError": item.last_error,
                    "updatedAt": item.updated_at
                })
            })
            .collect());
    }
    Ok(state
        .data
        .read("queues/discovery-notify.json")
        .unwrap_or_default())
}

pub(super) fn is_ready_discovery_target(item: &DiscoveryNotifyTargetState) -> bool {
    if item.status != "active" || item.pending_cursor <= item.delivered_cursor {
        return false;
    }
    let next_attempt_ready = chrono::DateTime::parse_from_rfc3339(&item.next_attempt_at)
        .map(|next_attempt_at| next_attempt_at.with_timezone(&Utc) <= Utc::now())
        .unwrap_or(true);
    if !next_attempt_ready {
        return false;
    }
    match &item.lease_expires_at {
        Some(lease_expires_at) => chrono::DateTime::parse_from_rfc3339(lease_expires_at)
            .map(|lease_expires_at| lease_expires_at.with_timezone(&Utc) <= Utc::now())
            .unwrap_or(true),
        None => true,
    }
}

pub(super) async fn read_ready_discovery_queue(state: &AppState) -> Result<Vec<Value>> {
    if state.sqlite.is_some() || state.postgres.is_some() {
        let targets = read_discovery_target_states(state).await?;
        return Ok(targets
            .into_iter()
            .filter(is_ready_discovery_target)
            .map(|item| {
                json!({
                    "discoveryDid": item.discovery_did,
                    "pendingCursor": item.pending_cursor,
                    "deliveredCursor": item.delivered_cursor,
                    "status": item.status,
                    "attemptCount": item.attempt_count,
                    "nextAttemptAt": item.next_attempt_at,
                    "lastError": item.last_error,
                    "updatedAt": item.updated_at
                })
            })
            .collect());
    }
    read_discovery_queue(state).await
}

pub(super) async fn export_root_debug_snapshot(state: &AppState) -> Result<()> {
    if state.sqlite.is_none() && state.postgres.is_none() {
        return Ok(());
    }
    let bulletin = read_bulletin_from_store(state)?;
    write_bulletin(state, &bulletin)?;
    let latest = read_latest_versions(state)?;
    state
        .data
        .write("indexes/latest-did-document-versions.json", &latest)?;
    let cdn_queue = read_cdn_queue(state).await?;
    state.data.write("queues/cdn-publish.json", &cdn_queue)?;
    let discovery_queue = read_discovery_queue(state).await?;
    state
        .data
        .write("queues/discovery-notify.json", &discovery_queue)?;
    Ok(())
}

pub(super) async fn read_discovery_target_states(
    state: &AppState,
) -> Result<Vec<DiscoveryNotifyTargetState>> {
    repository::read_discovery_target_states_impl(state).await
}

pub(super) async fn claim_discovery_targets(
    state: &AppState,
    worker_id: &str,
    limit: usize,
    lease_seconds: i64,
) -> Result<Vec<DiscoveryNotifyTargetLease>> {
    repository::claim_discovery_targets_impl(state, worker_id, limit, lease_seconds).await
}

pub(super) async fn oldest_ready_discovery_target_age_ms(state: &AppState) -> Result<Option<u128>> {
    if state.sqlite.is_some() || state.postgres.is_some() {
        return repository::oldest_ready_discovery_target_age_ms_impl(state).await;
    }
    let queue = read_ready_discovery_queue(state).await?;
    Ok(Some(discovery_queue_oldest_age_ms(&queue)))
}

pub(super) async fn mark_discovery_target_notified(
    state: &AppState,
    discovery_did: &str,
    delivered_cursor: i64,
    lease_owner: &str,
) -> Result<()> {
    repository::mark_discovery_target_notified_impl(
        state,
        discovery_did,
        delivered_cursor,
        lease_owner,
    )
    .await?;
    invalidate_status_counts_cache(state);
    Ok(())
}

pub(super) async fn mark_discovery_target_retry(
    state: &AppState,
    discovery_did: &str,
    error: &str,
    lease_owner: &str,
) -> Result<()> {
    repository::mark_discovery_target_retry_impl(state, discovery_did, error, lease_owner).await?;
    invalidate_status_counts_cache(state);
    Ok(())
}


pub(super) async fn resource_packages_for_jobs(
    state: &AppState,
    job_keys: &[String],
) -> Result<BTreeMap<String, (ResourcePackage, i64)>> {
    repository::resource_packages_for_jobs_impl(state, job_keys).await
}

pub(super) async fn claim_cdn_outbox_events(
    state: &AppState,
    worker_id: &str,
    limit: i64,
    lease_seconds: i64,
) -> Result<Vec<(String, CdnPublishRequestedEvent)>> {
    repository::claim_cdn_outbox_events_impl(state, worker_id, limit, lease_seconds).await
}

pub(super) async fn oldest_ready_cdn_outbox_age_ms(state: &AppState) -> Result<Option<u128>> {
    if state.sqlite.is_some() || state.postgres.is_some() {
        return repository::oldest_ready_cdn_outbox_age_ms_impl(state).await;
    }
    let queue = read_ready_cdn_queue(state).await?;
    Ok(Some(resource_package_oldest_age_ms(&queue)))
}

pub(super) async fn mark_cdn_outbox_events_published_batch(
    state: &AppState,
    job_keys: &[String],
) -> Result<u64> {
    let updated = repository::mark_cdn_outbox_events_published_batch_impl(state, job_keys).await?;
    if updated > 0 {
        invalidate_status_counts_cache(state);
    }
    Ok(updated)
}

pub(super) async fn mark_cdn_outbox_events_retry_batch(
    state: &AppState,
    jobs: &[(String, String)],
) -> Result<u64> {
    let updated = repository::mark_cdn_outbox_events_retry_batch_impl(state, jobs).await?;
    if updated > 0 {
        invalidate_status_counts_cache(state);
    }
    Ok(updated)
}


pub(super) async fn authorized_discovery_summary_items(
    state: &AppState,
    discovery_did: &str,
    delivered_cursor: i64,
    target_cursor: i64,
    max_items: usize,
) -> Result<Vec<DiscoveryNotificationItem>> {
    repository::authorized_discovery_summary_items_impl(
        state,
        discovery_did,
        delivered_cursor,
        target_cursor,
        max_items,
    )
    .await
}

pub(super) async fn run_cdn_outbox_relay_cycle(state: &AppState) -> Result<Value> {
    let started = std::time::Instant::now();
    if let Some(age_ms) = oldest_ready_cdn_outbox_age_ms(state).await? {
        record_worker_oldest_pending_age(state, true, age_ms);
    }
    let (ready_depth_before, active_depth_before) = cdn_queue_depths(state).await?;
    let batch_size = state
        .config
        .security
        .workers
        .cdn_batch_size
        .max(1)
        .saturating_mul(4)
        .min(5_000);
    let worker_id = request_id("root-cdn-outbox-relay");
    let claim_started = std::time::Instant::now();
    let claimed = claim_cdn_outbox_events(
        state,
        &worker_id,
        batch_size as i64,
        state.config.security.workers.lease_seconds,
    )
    .await?;
    let claimed = order_cdn_outbox_claims_by_publication_cursor(claimed);
    let claim_elapsed_ms = claim_started.elapsed().as_millis();
    let attempted_count = claimed.len();
    let concurrency = state.config.security.workers.cdn_concurrency.max(1);
    let mut published = Vec::new();
    let mut failed = Vec::new();
    let mut in_flight = JoinSet::new();
    let mut claimed_iter = claimed.into_iter();
    let publish_started = std::time::Instant::now();
    loop {
        while in_flight.len() < concurrency {
            let Some((job_key, event)) = claimed_iter.next() else {
                break;
            };
            let state = state.clone();
            in_flight.spawn(async move {
                let result = publish_cdn_requested_outbox_event(&state, &event).await;
                (job_key, result)
            });
        }
        if in_flight.is_empty() {
            break;
        }
        let Some(joined) = in_flight.join_next().await else {
            break;
        };
        let (job_key, result) =
            joined.map_err(|err| anyhow!("cdn_outbox_publish_task_failed:{err}"))?;
        match result {
            Ok(()) => published.push(job_key),
            Err(err) => failed.push(json!({
                "jobKey": job_key,
                "error": err.to_string(),
                "mode": state.config.events.failure_mode
            })),
        }
    }
    let failed_jobs = failed
        .iter()
        .filter_map(|item| {
            Some((
                item.get("jobKey")?.as_str()?.to_owned(),
                item.get("error")?.as_str()?.to_owned(),
            ))
        })
        .collect::<Vec<_>>();
    let publish_elapsed_ms = publish_started.elapsed().as_millis();
    let mark_published_started = std::time::Instant::now();
    let marked_published_count = mark_cdn_outbox_events_published_batch(state, &published).await?;
    let mark_published_elapsed_ms = mark_published_started.elapsed().as_millis();
    let mark_retry_started = std::time::Instant::now();
    let marked_retry_count = mark_cdn_outbox_events_retry_batch(state, &failed_jobs).await?;
    let mark_retry_elapsed_ms = mark_retry_started.elapsed().as_millis();
    let elapsed_ms = started.elapsed().as_millis();
    let (ready_depth_after, active_depth_after) = cdn_queue_depths(state).await?;
    record_cdn_worker_runtime(
        state,
        elapsed_ms,
        published.len(),
        failed.len(),
        batch_size,
        concurrency,
        CdnWorkerStageMetrics {
            claim_elapsed_ms,
            publish_elapsed_ms,
            mark_published_elapsed_ms,
            mark_retry_elapsed_ms,
        },
    );
    Ok(json!({
        "enabled": true,
        "attemptedCount": attempted_count,
        "publishedCount": published.len(),
        "failedCount": failed.len(),
        "concurrency": concurrency,
        "effectiveBatchSize": batch_size,
        "claimElapsedMs": claim_elapsed_ms,
        "publishElapsedMs": publish_elapsed_ms,
        "markPublishedElapsedMs": mark_published_elapsed_ms,
        "markRetryElapsedMs": mark_retry_elapsed_ms,
        "elapsedMs": elapsed_ms,
        "drainRatePerSec": drain_rate_per_sec(published.len(), elapsed_ms),
        "markedPublishedCount": marked_published_count,
        "markedRetryCount": marked_retry_count,
        "readyQueueDepthBefore": ready_depth_before,
        "activeQueueDepthBefore": active_depth_before,
        "readyQueueDepthAfter": ready_depth_after,
        "activeQueueDepthAfter": active_depth_after,
        "published": published,
        "failed": failed
    }))
}

pub(super) fn order_cdn_outbox_claims_by_publication_cursor(
    mut claimed: Vec<(String, CdnPublishRequestedEvent)>,
) -> Vec<(String, CdnPublishRequestedEvent)> {
    claimed.sort_by(|a, b| {
        a.1.publication_cursor
            .cmp(&b.1.publication_cursor)
            .then_with(|| a.0.cmp(&b.0))
    });
    claimed
}

pub(super) fn discovery_sync_url(
    discovery_did: &str,
    auth: &DiscoveryAuthorizationState,
    endpoint_overrides: &BTreeMap<String, String>,
) -> Result<String> {
    let did_document = auth
        .did_document_snapshot
        .as_ref()
        .ok_or_else(|| anyhow!("discovery_did_document_missing"))?;
    let logical_endpoint = did_document
        .service
        .iter()
        .find(|service| {
            service
                .service_type
                .eq_ignore_ascii_case("AgentDiscoveryService")
                || service
                    .service_type
                    .eq_ignore_ascii_case("OANDiscoveryService")
        })
        .map(|service| service.service_endpoint.trim_end_matches('/').to_owned())
        .ok_or_else(|| anyhow!("discovery_service_endpoint_missing"))?;
    let endpoint = endpoint_overrides
        .get(discovery_did)
        .map(|value| value.trim_end_matches('/').to_owned())
        .unwrap_or(logical_endpoint);
    Ok(format!("{endpoint}/discovery/resources/sync-authorized"))
}

pub(super) fn load_discovery_delivery_endpoint_overrides() -> Result<BTreeMap<String, String>> {
    let Some(value) = std::env::var_os("OAN_DISCOVERY_DELIVERY_ENDPOINT_OVERRIDES") else {
        return Ok(BTreeMap::new());
    };
    let value = value
        .into_string()
        .map_err(|_| anyhow!("discovery_delivery_endpoint_overrides_invalid"))?;
    parse_discovery_delivery_endpoint_overrides(&value)
}

pub(super) fn parse_discovery_delivery_endpoint_overrides(
    value: &str,
) -> Result<BTreeMap<String, String>> {
    let mut overrides = BTreeMap::new();
    for entry in value.split(',').filter(|entry| !entry.trim().is_empty()) {
        let (did, endpoint) = entry
            .split_once('=')
            .ok_or_else(|| anyhow!("discovery_delivery_endpoint_override_invalid"))?;
        let did = did.trim();
        let endpoint = endpoint.trim().trim_end_matches('/');
        if !did.starts_with("did:oan:")
            || !(endpoint.starts_with("http://") || endpoint.starts_with("https://"))
            || overrides
                .insert(did.to_owned(), endpoint.to_owned())
                .is_some()
        {
            return Err(anyhow!("discovery_delivery_endpoint_override_invalid"));
        }
    }
    Ok(overrides)
}

pub(super) async fn run_discovery_notify_cycle(state: &AppState) -> Result<Value> {
    let started = std::time::Instant::now();
    if let Some(age_ms) = oldest_ready_discovery_target_age_ms(state).await? {
        record_worker_oldest_pending_age(state, false, age_ms);
    }
    let (ready_depth_before, pending_depth_before) = discovery_queue_depths(state).await?;
    let claim_started = std::time::Instant::now();
    let targets = claim_discovery_targets(
        state,
        "root-discovery-worker",
        effective_worker_batch_size(
            state.config.security.workers.discovery_batch_size,
            ready_depth_before,
            2,
        ),
        state.config.security.workers.lease_seconds,
    )
    .await?;
    let claim_elapsed_ms = claim_started.elapsed().as_millis();
    let claimed_count = targets.len();
    let claimed_cursor_lag: i64 = targets
        .iter()
        .map(|target| (target.target_cursor - target.delivered_cursor).max(0))
        .sum();
    let authorization_state = current_authorization_state(state);
    let mut notified = Vec::new();
    let mut failed = Vec::<Value>::new();
    let mut carry_forward_count = 0usize;
    let concurrency = state.config.security.workers.discovery_concurrency.max(1);
    let discovery_item_batch_size = effective_discovery_target_item_batch_size(
        state.config.security.workers.discovery_batch_size,
        claimed_count,
        concurrency,
        claimed_cursor_lag,
    );
    let mut in_flight = JoinSet::new();
    let mut target_iter = targets.into_iter();
    let notify_started = std::time::Instant::now();

    loop {
        while in_flight.len() < concurrency {
            let Some(lease) = target_iter.next() else {
                break;
            };
            let state = state.clone();
            let auth = authorization_state
                .discovery_nodes
                .get(&lease.discovery_did)
                .cloned();
            in_flight.spawn(async move {
                let Some(auth) = auth else {
                    mark_discovery_target_retry(
                        &state,
                        &lease.discovery_did,
                        "discovery_not_authorized",
                        &lease.lease_owner,
                    )
                    .await?;
                    return Ok::<Value, anyhow::Error>(json!({
                        "kind": "failed",
                        "discoveryDid": lease.discovery_did,
                        "error": "discovery_not_authorized"
                    }));
                };
                if auth.status != "active" {
                    mark_discovery_target_retry(
                        &state,
                        &lease.discovery_did,
                        "discovery_not_active",
                        &lease.lease_owner,
                    )
                    .await?;
                    return Ok(json!({
                        "kind": "failed",
                        "discoveryDid": lease.discovery_did,
                        "error": "discovery_not_active"
                    }));
                }
                if let Err(reason) = ensure_governance_active(
                    &state,
                    GovernanceSubjectType::Discovery,
                    &lease.discovery_did,
                )
                .await
                {
                    mark_discovery_target_retry(
                        &state,
                        &lease.discovery_did,
                        &reason,
                        &lease.lease_owner,
                    )
                    .await?;
                    mark_local_governance_inactive(
                        &state,
                        GovernanceSubjectType::Discovery,
                        &lease.discovery_did,
                        &reason,
                    )?;
                    return Ok(json!({
                        "kind": "failed",
                        "discoveryDid": lease.discovery_did,
                        "error": reason
                    }));
                }
                let sync_url = match discovery_sync_url(
                    &lease.discovery_did,
                    &auth,
                    &state.discovery_delivery_endpoint_overrides,
                ) {
                    Ok(url) => url,
                    Err(err) => {
                        mark_discovery_target_retry(
                            &state,
                            &lease.discovery_did,
                            &err.to_string(),
                            &lease.lease_owner,
                        )
                        .await?;
                        return Ok(json!({
                            "kind": "failed",
                            "discoveryDid": lease.discovery_did,
                            "error": err.to_string()
                        }));
                    }
                };
                let summary_items = authorized_discovery_summary_items(
                    &state,
                    &lease.discovery_did,
                    lease.delivered_cursor,
                    lease.target_cursor,
                    discovery_item_batch_size.max(1),
                )
                .await?;
                if summary_items.is_empty() {
                    let error = "discovery_summary_waiting_for_publication";
                    mark_discovery_target_retry(
                        &state,
                        &lease.discovery_did,
                        error,
                        &lease.lease_owner,
                    )
                    .await?;
                    return Ok(json!({
                        "kind": "deferred",
                        "discoveryDid": lease.discovery_did,
                        "error": error
                    }));
                }
                let max_items = discovery_item_batch_size.max(1);
                let batch_target_cursor = summary_items
                    .last()
                    .map(|item| item.publication_cursor)
                    .unwrap_or(lease.target_cursor)
                    .min(lease.target_cursor)
                    .max(lease.delivered_cursor);
                let mut notification = json!({
                    "maxPublications": max_items,
                    "cursorHint": batch_target_cursor,
                    "items": summary_items
                });
                let admission_mode = state
                    .config
                    .security
                    .infrastructure_admission
                    .mode
                    .parse::<AdmissionMode>()
                    .map_err(|error| anyhow!(error))?;
                let mut admission_session = None;
                if admission_mode != AdmissionMode::Disabled {
                    let session = state
                        .infrastructure_admission
                        .active_for_subject(
                            &lease.discovery_did,
                            InfrastructureNodeRole::Discovery,
                        )
                        .await;
                    if let Some(session) = session {
                        let binding = build_root_discovery_binding(&state, &session, &notification)?;
                        notification["admissionEpoch"] = json!(session.grant.admission_epoch);
                        notification["admissionBinding"] = serde_json::to_value(binding)?;
                        admission_session = Some(session);
                    } else if admission_mode == AdmissionMode::Required
                        || (admission_mode == AdmissionMode::Optional
                            && !state
                                .config
                                .security
                                .infrastructure_admission
                                .optional_legacy_subjects
                                .contains(&lease.discovery_did))
                    {
                        mark_discovery_target_retry(
                            &state,
                            &lease.discovery_did,
                            "admission_required",
                            &lease.lease_owner,
                        )
                        .await?;
                        return Ok(json!({
                            "kind": "deferred",
                            "discoveryDid": lease.discovery_did,
                            "error": "admission_required"
                        }));
                    }
                }
                let response = state
                    .client
                    .post(&sync_url)
                    .json(&notification)
                    .send()
                    .await;
                match response {
                    Ok(response) if response.status().is_success() => {
                        let response_body = response.json::<Value>().await.unwrap_or_else(|_| json!({}));
                        if let Some(session) = admission_session.as_ref() {
                            let confirmation = verify_discovery_sync_confirmation(
                                &state,
                                session,
                                &response_body,
                            );
                            if admission_mode != AdmissionMode::Observe {
                                if let Err(error) = confirmation {
                                    mark_discovery_target_retry(
                                        &state,
                                        &lease.discovery_did,
                                        "admission_binding_invalid",
                                        &lease.lease_owner,
                                    )
                                    .await?;
                                    return Ok(json!({
                                        "kind": "deferred",
                                        "discoveryDid": lease.discovery_did,
                                        "error": error.to_string()
                                    }));
                                }
                            }
                        }
                        let delivered_cursor = response_body
                            .get("toCursor")
                            .and_then(Value::as_i64);
                        let delivered_cursor = delivered_cursor
                            .unwrap_or(batch_target_cursor)
                            .min(batch_target_cursor)
                            .max(lease.delivered_cursor);
                        let rejected_count = response_body
                            .get("rejectedCount")
                            .and_then(Value::as_i64)
                            .unwrap_or(0);
                        let cursor_lag = response_body
                            .get("cursorLag")
                            .and_then(Value::as_i64)
                            .unwrap_or_else(|| batch_target_cursor.saturating_sub(delivered_cursor));
                        if delivered_cursor > lease.delivered_cursor {
                            mark_discovery_target_notified(
                                &state,
                                &lease.discovery_did,
                                delivered_cursor,
                                &lease.lease_owner,
                            )
                            .await?;
                            if delivered_cursor < lease.target_cursor {
                                signal_worker_event(&state, false);
                            }
                        }
                        if rejected_count > 0 {
                            let error = format!(
                                "discovery_partial_sync:delivered={delivered_cursor}:target={}:rejected={rejected_count}:cursorLag={cursor_lag}",
                                batch_target_cursor
                            );
                            mark_discovery_target_retry(
                                &state,
                                &lease.discovery_did,
                                &error,
                                &lease.lease_owner,
                            )
                            .await?;
                            return Ok(json!({
                                "kind": "partial",
                                "rootDid": state.root_did,
                                "targetDiscoveryDid": lease.discovery_did,
                                "authorizedDomains": auth.authorized_domains,
                                "itemCount": summary_items.len(),
                                "deliveredCursor": delivered_cursor,
                                "targetCursor": batch_target_cursor,
                                "pendingTargetCursor": lease.target_cursor,
                                "previousDeliveredCursor": lease.delivered_cursor,
                                "syncUrl": sync_url,
                                "syncResult": response_body,
                                "error": error,
                                "createdAt": Utc::now()
                            }));
                        }
                        if cursor_lag > 0 || delivered_cursor < batch_target_cursor {
                            return Ok(json!({
                                "kind": "notified",
                                "rootDid": state.root_did,
                                "targetDiscoveryDid": lease.discovery_did,
                                "authorizedDomains": auth.authorized_domains,
                                "itemCount": summary_items.len(),
                                "deliveredCursor": delivered_cursor,
                                "targetCursor": batch_target_cursor,
                                "pendingTargetCursor": lease.target_cursor,
                                "remainingCursorLag": lease.target_cursor.saturating_sub(delivered_cursor),
                                "previousDeliveredCursor": lease.delivered_cursor,
                                "syncUrl": sync_url,
                                "syncResult": response_body,
                                "partialProgress": true,
                                "createdAt": Utc::now()
                            }));
                        }
                        Ok(json!({
                            "kind": "notified",
                            "rootDid": state.root_did,
                            "targetDiscoveryDid": lease.discovery_did,
                            "authorizedDomains": auth.authorized_domains,
                            "itemCount": summary_items.len(),
                            "deliveredCursor": delivered_cursor,
                            "targetCursor": batch_target_cursor,
                            "pendingTargetCursor": lease.target_cursor,
                            "remainingCursorLag": lease.target_cursor.saturating_sub(delivered_cursor),
                            "previousDeliveredCursor": lease.delivered_cursor,
                            "syncUrl": sync_url,
                            "syncResult": response_body,
                            "createdAt": Utc::now()
                        }))
                    }
                    Ok(response) => {
                        let status = response.status().as_u16();
                        let body = response.text().await.unwrap_or_default();
                        let error = if body.is_empty() {
                            format!("status:{status}")
                        } else {
                            format!("status:{status}:{body}")
                        };
                        mark_discovery_target_retry(
                            &state,
                            &lease.discovery_did,
                            &error,
                            &lease.lease_owner,
                        )
                        .await?;
                        Ok(json!({
                            "kind": "failed",
                            "discoveryDid": lease.discovery_did,
                            "syncUrl": sync_url,
                            "status": status,
                            "error": error
                        }))
                    }
                    Err(err) => {
                        let error = err.to_string();
                        mark_discovery_target_retry(
                            &state,
                            &lease.discovery_did,
                            &error,
                            &lease.lease_owner,
                        )
                        .await?;
                        Ok(json!({
                            "kind": "failed",
                            "discoveryDid": lease.discovery_did,
                            "syncUrl": sync_url,
                            "error": error
                        }))
                    }
                }
            });
        }

        let Some(joined) = in_flight.join_next().await else {
            break;
        };
        match joined {
            Ok(Ok(result)) if result["kind"] == "notified" => {
                if result["remainingCursorLag"].as_i64().unwrap_or(0) > 0 {
                    carry_forward_count = carry_forward_count.saturating_add(1);
                }
                notified.push(result)
            }
            Ok(Ok(result)) => failed.push(result),
            Ok(Err(err)) => failed.push(json!({ "error": err.to_string() })),
            Err(err) => failed.push(json!({ "error": err.to_string() })),
        }
    }
    let elapsed_ms = started.elapsed().as_millis();
    let notify_elapsed_ms = notify_started.elapsed().as_millis();
    let prepare_elapsed_ms = elapsed_ms.saturating_sub(claim_elapsed_ms + notify_elapsed_ms);
    let (ready_depth_after, pending_depth_after) = discovery_queue_depths(state).await?;
    record_discovery_worker_runtime(
        state,
        DiscoveryWorkerRuntimeSample {
            elapsed_ms,
            success_count: notified.len(),
            failed_count: failed.len(),
            batch_size: effective_worker_batch_size(
                state.config.security.workers.discovery_batch_size,
                ready_depth_before,
                2,
            ),
            concurrency,
            stage_metrics: DiscoveryWorkerStageMetrics {
                claim_elapsed_ms,
                prepare_elapsed_ms,
                notify_elapsed_ms,
            },
            outcome_metrics: DiscoveryWorkerOutcomeMetrics {
                claimed_target_count: claimed_count,
                carry_forward_count,
                ready_queue_depth_after: ready_depth_after,
                pending_queue_depth_after: pending_depth_after,
                claimed_cursor_lag,
                item_batch_size: discovery_item_batch_size,
            },
        },
    );
    let result = json!({
        "status": if failed.is_empty() { "ok" } else { "partial" },
        "notificationMode": "worker-watermark-trigger",
        "claimedTargetCount": claimed_count,
        "targetCount": notified.len() + failed.len(),
        "successCount": notified.len(),
        "notifiedCount": notified.len(),
        "failedCount": failed.len(),
        "carryForwardCount": carry_forward_count,
        "claimElapsedMs": claim_elapsed_ms,
        "prepareElapsedMs": prepare_elapsed_ms,
        "notifyElapsedMs": notify_elapsed_ms,
        "elapsedMs": elapsed_ms,
        "drainRatePerSec": drain_rate_per_sec(notified.len(), elapsed_ms),
        "claimedCursorLag": claimed_cursor_lag,
        "itemBatchSize": discovery_item_batch_size,
        "concurrency": concurrency,
        "readyQueueDepthBefore": ready_depth_before,
        "pendingQueueDepthBefore": pending_depth_before,
        "readyQueueDepthAfter": ready_depth_after,
        "pendingQueueDepthAfter": pending_depth_after,
        "targets": notified,
        "failed": failed
    });
    write_queue_cycle_history(
        state,
        "discovery-notify-cycle-history",
        json!({
            "cycleType": "discovery-notify",
            "processedAt": Utc::now(),
            "trigger": "worker-cycle",
            "targetCount": result["targetCount"],
            "notifiedCount": result["notifiedCount"],
            "failed": result["failed"]
        }),
    )
    .await?;
    Ok(result)
}

pub(super) fn drain_rate_per_sec(success_count: usize, elapsed_ms: u128) -> f64 {
    if success_count == 0 {
        return 0.0;
    }
    let elapsed_seconds = (elapsed_ms as f64 / 1000.0).max(0.001);
    success_count as f64 / elapsed_seconds
}

pub(super) fn value_u64(result: &Value, field: &str) -> u64 {
    result.get(field).and_then(Value::as_u64).unwrap_or(0)
}

pub(super) fn cdn_cycle_made_progress(result: &Value) -> bool {
    value_u64(result, "publishedCount") > 0 || value_u64(result, "failedCount") > 0
}

pub(super) fn cdn_cycle_should_continue_immediately(result: &Value) -> bool {
    let ready_after = value_u64(result, "readyQueueDepthAfter");
    let attempted = value_u64(result, "attemptedCount");
    let effective_batch_size = value_u64(result, "effectiveBatchSize");
    ready_after > 0 || (effective_batch_size > 0 && attempted >= effective_batch_size)
}

pub(super) fn discovery_cycle_made_progress(result: &Value) -> bool {
    discovery_cycle_advanced_cursor_count(result) > 0
}

pub(super) fn discovery_cycle_should_continue_immediately(result: &Value) -> bool {
    discovery_cycle_advanced_cursor_count(result) > 0
}

pub(super) fn discovery_cycle_advanced_cursor_count(result: &Value) -> u64 {
    result
        .get("targets")
        .and_then(Value::as_array)
        .map(|targets| {
            targets
                .iter()
                .filter(|target| {
                    let delivered = target
                        .get("deliveredCursor")
                        .and_then(Value::as_i64)
                        .unwrap_or_default();
                    let previous = target
                        .get("previousDeliveredCursor")
                        .and_then(Value::as_i64)
                        .unwrap_or_default();
                    delivered > previous
                })
                .count() as u64
        })
        .unwrap_or_default()
}

pub(super) async fn cdn_queue_depths(state: &AppState) -> Result<(usize, usize)> {
    if let Some(counts) = root_status_counts_from_database(state).await? {
        return Ok((
            counts.cdn_outbox_ready_count.max(0) as usize,
            counts.cdn_outbox_active_count.max(0) as usize,
        ));
    }
    let ready = read_ready_cdn_queue(state).await?.len();
    let active = read_cdn_queue(state).await?.len();
    Ok((ready, active))
}

pub(super) async fn discovery_queue_depths(state: &AppState) -> Result<(usize, usize)> {
    if let Some(counts) = root_status_counts_from_database(state).await? {
        return Ok((
            counts.discovery_ready_queue_count.max(0) as usize,
            counts.discovery_pending_queue_count.max(0) as usize,
        ));
    }
    Ok((
        read_ready_discovery_queue(state).await?.len(),
        read_discovery_queue(state).await?.len(),
    ))
}

pub(super) async fn write_queue_cycle_history(
    state: &AppState,
    namespace: &str,
    item: Value,
) -> Result<()> {
    if let Some(sqlite) = &state.sqlite {
        sqlite
            .upsert_json(
                namespace,
                &format!("{}", Utc::now().timestamp_nanos_opt().unwrap_or_default()),
                &item,
            )
            .await?;
        return Ok(());
    }
    if let Some(postgres) = &state.postgres {
        postgres
            .upsert_json(
                namespace,
                &format!("{}", Utc::now().timestamp_nanos_opt().unwrap_or_default()),
                &item,
            )
            .await?;
        return Ok(());
    }
    let mut history: Vec<Value> = state
        .data
        .read(format!("indexes/{namespace}.json"))
        .unwrap_or_default();
    history.push(item);
    state
        .data
        .write(format!("indexes/{namespace}.json"), &history)?;
    Ok(())
}
