// Copyright (c) 2026 OpenAgenet contributors
//
// Initial author: JINLIANG XU
// Email: jlxufly@gmail.com

use super::*;

pub(super) async fn health(State(state): State<AppState>) -> Json<HealthResponse> {
    Json(HealthResponse {
        status: "ok".to_owned(),
        node_type: "root".to_owned(),
        did: Some(state.root_did),
    })
}

pub(super) async fn ready(State(state): State<AppState>) -> Response {
    let issuer_ready = match &state.credential_issuer {
        Some(runtime) => runtime.acquire(Utc::now().timestamp_millis()).await.is_ok(),
        None => true,
    };
    let status = if issuer_ready {
        StatusCode::OK
    } else {
        StatusCode::SERVICE_UNAVAILABLE
    };
    (
        status,
        Json(json!({
            "status": if issuer_ready { "ready" } else { "not_ready" },
            "credentialIssuerReady": issuer_ready,
        })),
    )
        .into_response()
}

pub(super) async fn acquire_credential_issuer_lease(
    state: &AppState,
) -> Result<Option<CredentialIssuerLease>> {
    match &state.credential_issuer {
        Some(runtime) => runtime
            .acquire(Utc::now().timestamp_millis())
            .await
            .map(Some)
            .map_err(Into::into),
        None => Ok(None),
    }
}

pub(super) async fn assert_credential_issuer_lease(
    state: &AppState,
    lease: Option<&CredentialIssuerLease>,
) -> Result<()> {
    match (&state.credential_issuer, lease) {
        (Some(runtime), Some(lease)) => runtime
            .assert_current(lease, Utc::now().timestamp_millis())
            .await
            .map_err(Into::into),
        (None, None) => Ok(()),
        _ => Err(anyhow!("credential_issuer_lease_missing")),
    }
}

pub(super) async fn credential_write_fence(
    State(state): State<AppState>,
    request: Request,
    next: Next,
) -> Response {
    if matches!(
        *request.method(),
        Method::GET | Method::HEAD | Method::OPTIONS
    ) || state.credential_issuer.is_none()
    {
        return next.run(request).await;
    }
    match acquire_credential_issuer_lease(&state).await {
        Ok(_) => next.run(request).await,
        Err(_) => ApiError::unavailable("credential_writer_not_ready").into_response(),
    }
}

pub(super) fn block_on_sqlite<F, T>(future: F) -> Result<T>
where
    F: std::future::Future<Output = Result<T>> + Send,
    T: Send,
{
    if let Ok(handle) = tokio::runtime::Handle::try_current() {
        tokio::task::block_in_place(|| handle.block_on(future))
    } else {
        let runtime = tokio::runtime::Runtime::new()?;
        runtime.block_on(future)
    }
}

pub(super) async fn root_did_document(State(state): State<AppState>) -> ApiResult<DidDocument> {
    state
        .data
        .read("did-document.json")
        .map(Json)
        .map_err(ApiError::internal)
}

pub(super) async fn bulletin(State(state): State<AppState>) -> ApiResult<Bulletin> {
    read_bulletin(&state).map(Json).map_err(ApiError::internal)
}

pub(super) async fn api_status(State(state): State<AppState>) -> ApiResult<Value> {
    let authorization_state = current_authorization_state(&state);
    if let Some(counts) = cached_root_status_counts_from_database(&state)
        .await
        .map_err(ApiError::internal)?
    {
        return Ok(Json(json!({
            "rootDid": state.root_did,
            "bulletinEventCount": counts.bulletin_event_count,
            "latestVersionCount": counts.latest_version_count,
            "cdnQueueCount": counts.cdn_ready_queue_count,
            "cdnReadyQueueCount": counts.cdn_ready_queue_count,
            "cdnActiveQueueCount": counts.cdn_active_queue_count,
            "cdnOutboxCount": counts.cdn_outbox_active_count,
            "cdnOutboxReadyCount": counts.cdn_outbox_ready_count,
            "cdnOutboxActiveCount": counts.cdn_outbox_active_count,
            "discoveryQueueCount": counts.discovery_ready_queue_count,
            "discoveryReadyQueueCount": counts.discovery_ready_queue_count,
            "discoveryPendingQueueCount": counts.discovery_pending_queue_count,
            "discoveryItemPendingCount": counts.discovery_item_pending_count,
            "statusBackend": counts.backend,
            "capabilityTreeVersion": state.tag_tree.version,
            "registrarAuthorizationCount": authorization_state.registrars.len(),
            "discoveryAuthorizationCount": authorization_state.discovery_nodes.len(),
            "vcIssuerAuthorizationCount": authorization_state.vc_issuers.len(),
            "workerProfile": worker_profile_json(&state.config.security.workers),
            "workerRuntime": worker_runtime_json(&state),
            "eventRuntime": event_runtime_json(&state),
            "admissionRuntime": admission_runtime_json(&state),
            "trustIndexer": {
                "enabled": state.config.security.trust_indexer.enabled,
                "endpoint": state.config.security.trust_indexer.endpoint,
                "failMode": state.config.security.trust_indexer.fail_mode,
                "pollIntervalMs": state.config.security.trust_indexer.poll_interval_ms,
                "timeoutMs": state.config.security.trust_indexer.timeout_ms
            }
        })));
    }
    let bulletin = read_bulletin(&state).map_err(ApiError::internal)?;
    let latest_versions = read_latest_versions(&state).map_err(ApiError::internal)?;
    let cdn_queue = read_ready_cdn_queue(&state)
        .await
        .map_err(ApiError::internal)?;
    let cdn_active_queue = read_cdn_queue(&state).await.map_err(ApiError::internal)?;
    let discovery_pending_queue = read_discovery_queue(&state)
        .await
        .map_err(ApiError::internal)?;
    let discovery_ready_queue = read_ready_discovery_queue(&state)
        .await
        .map_err(ApiError::internal)?;
    Ok(Json(json!({
        "rootDid": state.root_did,
        "bulletinEventCount": bulletin.events.len(),
        "latestVersionCount": latest_versions.len(),
        "cdnQueueCount": cdn_queue.len(),
        "cdnReadyQueueCount": cdn_queue.len(),
        "cdnActiveQueueCount": cdn_active_queue.len(),
        "cdnOutboxCount": 0,
        "cdnOutboxReadyCount": 0,
        "cdnOutboxActiveCount": 0,
        "discoveryQueueCount": discovery_ready_queue.len(),
        "discoveryReadyQueueCount": discovery_ready_queue.len(),
        "discoveryPendingQueueCount": discovery_pending_queue.len(),
        "discoveryItemPendingCount": 0,
        "capabilityTreeVersion": state.tag_tree.version,
        "registrarAuthorizationCount": authorization_state.registrars.len(),
        "discoveryAuthorizationCount": authorization_state.discovery_nodes.len(),
        "vcIssuerAuthorizationCount": authorization_state.vc_issuers.len(),
        "workerProfile": worker_profile_json(&state.config.security.workers),
        "workerRuntime": worker_runtime_json(&state),
        "eventRuntime": event_runtime_json(&state),
        "admissionRuntime": admission_runtime_json(&state),
        "trustIndexer": {
            "enabled": state.config.security.trust_indexer.enabled,
            "endpoint": state.config.security.trust_indexer.endpoint,
            "failMode": state.config.security.trust_indexer.fail_mode,
            "pollIntervalMs": state.config.security.trust_indexer.poll_interval_ms,
            "timeoutMs": state.config.security.trust_indexer.timeout_ms
        }
    })))
}

pub(super) fn worker_profile_json(workers: &WorkerSecurityConfig) -> Value {
    json!({
        "enabled": workers.enabled,
        "cdnIntervalMs": workers.cdn_interval_ms,
        "discoveryIntervalMs": workers.discovery_interval_ms,
        "cdnBatchSize": workers.cdn_batch_size,
        "discoveryBatchSize": workers.discovery_batch_size,
        "cdnConcurrency": workers.cdn_concurrency,
        "discoveryConcurrency": workers.discovery_concurrency,
        "admissionConcurrency": workers.admission_concurrency,
        "leaseSeconds": workers.lease_seconds,
        "retryBackoffSeconds": workers.retry_backoff_seconds,
        "httpTimeoutSeconds": workers.http_timeout_seconds
    })
}

pub(super) fn worker_runtime_json(state: &AppState) -> Value {
    state
        .worker_runtime
        .lock()
        .map(|runtime| serde_json::to_value(&*runtime).unwrap_or_else(|_| json!({})))
        .unwrap_or_else(|_| json!({"status": "unavailable"}))
}

pub(super) fn event_runtime_json(state: &AppState) -> Value {
    state
        .event_runtime
        .lock()
        .map(|runtime| serde_json::to_value(&*runtime).unwrap_or_else(|_| json!({})))
        .unwrap_or_else(|_| json!({"status": "unavailable"}))
}

pub(super) fn admission_runtime_json(state: &AppState) -> Value {
    state
        .admission_runtime
        .lock()
        .map(|runtime| serde_json::to_value(&*runtime).unwrap_or_else(|_| json!({})))
        .unwrap_or_else(|_| json!({"status": "unavailable"}))
}

pub(super) fn invalidate_status_counts_cache(state: &AppState) {
    if let Ok(mut cache) = state.status_counts_cache.lock() {
        *cache = None;
    }
}

pub(super) fn effective_worker_batch_size(
    configured: usize,
    ready_depth: usize,
    max_multiplier: usize,
) -> usize {
    let base = configured.max(1);
    if ready_depth > base * 4 {
        base.saturating_mul(max_multiplier.max(1)).min(5_000)
    } else if ready_depth > base * 2 {
        base.saturating_mul(2).min(5_000)
    } else {
        base
    }
}

pub(super) fn effective_discovery_target_item_batch_size(
    configured: usize,
    _claimed_target_count: usize,
    _concurrency: usize,
    _claimed_cursor_lag: i64,
) -> usize {
    configured.max(1)
}

pub(super) fn record_discovery_worker_runtime(
    state: &AppState,
    sample: DiscoveryWorkerRuntimeSample,
) {
    if let Ok(mut runtime) = state.worker_runtime.lock() {
        let trigger_type = runtime.discovery_last_trigger_type.clone().or_else(|| {
            if runtime.discovery_event_trigger_count > runtime.discovery_timer_trigger_count {
                Some("event".to_owned())
            } else if runtime.discovery_timer_trigger_count > 0 {
                Some("timer".to_owned())
            } else {
                None
            }
        });
        runtime.discovery_last_elapsed_ms = sample.elapsed_ms;
        runtime.discovery_last_success_count = sample.success_count;
        runtime.discovery_last_failed_count = sample.failed_count;
        if sample.success_count > 0 || sample.failed_count > 0 {
            runtime.discovery_last_progress_elapsed_ms = sample.elapsed_ms;
            runtime.discovery_last_progress_success_count = sample.success_count;
            runtime.discovery_last_progress_failed_count = sample.failed_count;
            runtime.discovery_last_progress_trigger_type = trigger_type;
        }
        runtime.discovery_last_claim_elapsed_ms = sample.stage_metrics.claim_elapsed_ms;
        runtime.discovery_last_prepare_elapsed_ms = sample.stage_metrics.prepare_elapsed_ms;
        runtime.discovery_last_notify_elapsed_ms = sample.stage_metrics.notify_elapsed_ms;
        runtime.discovery_effective_batch_size = sample.batch_size;
        runtime.discovery_effective_item_batch_size = sample.outcome_metrics.item_batch_size;
        runtime.discovery_effective_concurrency = sample.concurrency;
        runtime.discovery_last_claimed_target_count = sample.outcome_metrics.claimed_target_count;
        runtime.discovery_last_carry_forward_count = sample.outcome_metrics.carry_forward_count;
        runtime.discovery_last_ready_queue_depth_after =
            sample.outcome_metrics.ready_queue_depth_after;
        runtime.discovery_last_pending_queue_depth_after =
            sample.outcome_metrics.pending_queue_depth_after;
        runtime.discovery_last_claimed_cursor_lag = sample.outcome_metrics.claimed_cursor_lag;
        runtime.updated_at = Some(Utc::now());
    }
}

pub(super) fn record_admission_accepted(state: &AppState, wait_ms: u128) {
    if let Ok(mut runtime) = state.admission_runtime.lock() {
        runtime.last_wait_ms = wait_ms;
        runtime.max_wait_ms = runtime.max_wait_ms.max(wait_ms);
        runtime.accepted_count = runtime.accepted_count.saturating_add(1);
        runtime.last_error = None;
        runtime.updated_at = Some(Utc::now());
    }
}

pub(super) fn record_admission_busy(state: &AppState, wait_ms: u128) {
    if let Ok(mut runtime) = state.admission_runtime.lock() {
        runtime.last_wait_ms = wait_ms;
        runtime.max_wait_ms = runtime.max_wait_ms.max(wait_ms);
        runtime.busy_rejected_count = runtime.busy_rejected_count.saturating_add(1);
        runtime.last_error = Some("root_admission_busy".to_owned());
        runtime.updated_at = Some(Utc::now());
    }
}

pub(super) fn record_cdn_worker_runtime(
    state: &AppState,
    elapsed_ms: u128,
    success_count: usize,
    failed_count: usize,
    batch_size: usize,
    concurrency: usize,
    stage_metrics: CdnWorkerStageMetrics,
) {
    if let Ok(mut runtime) = state.worker_runtime.lock() {
        let trigger_type = runtime.cdn_last_trigger_type.clone().or_else(|| {
            if runtime.cdn_event_trigger_count > runtime.cdn_timer_trigger_count {
                Some("event".to_owned())
            } else if runtime.cdn_timer_trigger_count > 0 {
                Some("timer".to_owned())
            } else {
                None
            }
        });
        runtime.cdn_last_elapsed_ms = elapsed_ms;
        runtime.cdn_last_success_count = success_count;
        runtime.cdn_last_failed_count = failed_count;
        if success_count > 0 || failed_count > 0 {
            runtime.cdn_last_progress_elapsed_ms = elapsed_ms;
            runtime.cdn_last_progress_success_count = success_count;
            runtime.cdn_last_progress_failed_count = failed_count;
            runtime.cdn_last_progress_trigger_type = trigger_type;
        }
        runtime.cdn_last_claim_elapsed_ms = stage_metrics.claim_elapsed_ms;
        runtime.cdn_last_publish_elapsed_ms = stage_metrics.publish_elapsed_ms;
        runtime.cdn_last_mark_published_elapsed_ms = stage_metrics.mark_published_elapsed_ms;
        runtime.cdn_last_mark_retry_elapsed_ms = stage_metrics.mark_retry_elapsed_ms;
        runtime.cdn_effective_batch_size = batch_size;
        runtime.cdn_effective_concurrency = concurrency;
        runtime.updated_at = Some(Utc::now());
    }
}

pub(super) fn record_worker_trigger(
    state: &AppState,
    cdn_worker: bool,
    trigger: WorkerTriggerType,
) {
    if let Ok(mut runtime) = state.worker_runtime.lock() {
        match (cdn_worker, trigger) {
            (true, WorkerTriggerType::Event) => {
                runtime.cdn_event_trigger_count = runtime.cdn_event_trigger_count.saturating_add(1);
                runtime.cdn_last_trigger_type = Some("event".to_owned());
            }
            (true, WorkerTriggerType::Timer) => {
                runtime.cdn_timer_trigger_count = runtime.cdn_timer_trigger_count.saturating_add(1);
                runtime.cdn_last_trigger_type = Some("timer".to_owned());
            }
            (false, WorkerTriggerType::Event) => {
                runtime.discovery_event_trigger_count =
                    runtime.discovery_event_trigger_count.saturating_add(1);
                runtime.discovery_last_trigger_type = Some("event".to_owned());
            }
            (false, WorkerTriggerType::Timer) => {
                runtime.discovery_timer_trigger_count =
                    runtime.discovery_timer_trigger_count.saturating_add(1);
                runtime.discovery_last_trigger_type = Some("timer".to_owned());
            }
        }
        runtime.updated_at = Some(Utc::now());
    }
}

pub(super) fn signal_worker_event(state: &AppState, cdn_worker: bool) {
    if let Ok(mut wake_state) = state.worker_wake_state.lock() {
        if cdn_worker {
            wake_state.cdn_last_event_signal_at = Some(Instant::now());
            wake_state.cdn_pending_event_signal_count =
                wake_state.cdn_pending_event_signal_count.saturating_add(1);
        } else {
            wake_state.discovery_last_event_signal_at = Some(Instant::now());
            wake_state.discovery_pending_event_signal_count = wake_state
                .discovery_pending_event_signal_count
                .saturating_add(1);
        }
    }
    if cdn_worker {
        state.cdn_worker_notify.notify_one();
    } else {
        state.discovery_worker_notify.notify_one();
    }
}

pub(super) fn consume_pending_worker_signal_trigger(state: &AppState, cdn_worker: bool) -> bool {
    let had_pending_signal = if let Ok(mut wake_state) = state.worker_wake_state.lock() {
        if cdn_worker {
            if wake_state.cdn_pending_event_signal_count > 0 {
                wake_state.cdn_pending_event_signal_count -= 1;
                true
            } else {
                false
            }
        } else if wake_state.discovery_pending_event_signal_count > 0 {
            wake_state.discovery_pending_event_signal_count -= 1;
            true
        } else {
            false
        }
    } else {
        false
    };
    if had_pending_signal {
        record_worker_trigger(state, cdn_worker, WorkerTriggerType::Event);
        if let Some(delay_ms) = take_worker_event_delay_ms(state, cdn_worker) {
            record_worker_event_delay(state, cdn_worker, delay_ms);
        }
    }
    had_pending_signal
}

pub(super) fn take_worker_event_delay_ms(state: &AppState, cdn_worker: bool) -> Option<u128> {
    let signaled_at = state
        .worker_wake_state
        .lock()
        .ok()
        .and_then(|mut wake_state| {
            if cdn_worker {
                wake_state.cdn_pending_event_signal_count =
                    wake_state.cdn_pending_event_signal_count.saturating_sub(1);
                if wake_state.cdn_pending_event_signal_count == 0 {
                    wake_state.cdn_last_event_signal_at.take()
                } else {
                    wake_state.cdn_last_event_signal_at
                }
            } else {
                wake_state.discovery_pending_event_signal_count = wake_state
                    .discovery_pending_event_signal_count
                    .saturating_sub(1);
                if wake_state.discovery_pending_event_signal_count == 0 {
                    wake_state.discovery_last_event_signal_at.take()
                } else {
                    wake_state.discovery_last_event_signal_at
                }
            }
        })?;
    Some(signaled_at.elapsed().as_millis())
}

pub(super) fn record_worker_event_delay(state: &AppState, cdn_worker: bool, delay_ms: u128) {
    if let Ok(mut runtime) = state.worker_runtime.lock() {
        if cdn_worker {
            runtime.cdn_last_event_to_cycle_start_ms = delay_ms;
        } else {
            runtime.discovery_last_event_to_cycle_start_ms = delay_ms;
        }
        runtime.updated_at = Some(Utc::now());
    }
}

pub(super) fn record_worker_oldest_pending_age(state: &AppState, cdn_worker: bool, age_ms: u128) {
    if let Ok(mut runtime) = state.worker_runtime.lock() {
        if cdn_worker {
            runtime.cdn_oldest_pending_age_ms = age_ms;
        } else {
            runtime.discovery_oldest_pending_age_ms = age_ms;
        }
        runtime.updated_at = Some(Utc::now());
    }
}

pub(super) fn resource_package_oldest_age_ms(items: &[ResourcePackage]) -> u128 {
    let now = Utc::now();
    items
        .iter()
        .filter_map(|item| (now - item.created_at).to_std().ok())
        .map(|duration| duration.as_millis())
        .max()
        .unwrap_or(0)
}

pub(super) fn discovery_queue_oldest_age_ms(items: &[Value]) -> u128 {
    let now = Utc::now();
    items
        .iter()
        .filter_map(|item| item.get("updatedAt").and_then(Value::as_str))
        .filter_map(|value| chrono::DateTime::parse_from_rfc3339(value).ok())
        .map(|value| now.signed_duration_since(value.with_timezone(&Utc)))
        .filter_map(|duration| duration.to_std().ok())
        .map(|duration| duration.as_millis())
        .max()
        .unwrap_or(0)
}

pub(super) fn record_worker_noop_cycle(state: &AppState, cdn_worker: bool) {
    if let Ok(mut runtime) = state.worker_runtime.lock() {
        if cdn_worker {
            runtime.cdn_noop_cycle_count = runtime.cdn_noop_cycle_count.saturating_add(1);
        } else {
            runtime.discovery_noop_cycle_count =
                runtime.discovery_noop_cycle_count.saturating_add(1);
        }
        runtime.updated_at = Some(Utc::now());
    }
}

pub(super) fn record_mark_published_runtime(state: &AppState, sample: MarkPublishedRuntimeSample) {
    if let Ok(mut runtime) = state.worker_runtime.lock() {
        runtime.mark_published_last_job_count = sample.job_count;
        runtime.mark_published_last_fetch_elapsed_ms = sample.fetch_elapsed_ms;
        runtime.mark_published_last_fetch_sql_elapsed_ms = sample.fetch_sql_elapsed_ms;
        runtime.mark_published_last_watermark_match_elapsed_ms = sample.watermark_match_elapsed_ms;
        runtime.mark_published_last_update_elapsed_ms = sample.update_elapsed_ms;
        runtime.mark_published_last_watermark_elapsed_ms = sample.watermark_elapsed_ms;
        runtime.mark_published_last_store_items_elapsed_ms = sample.store_items_elapsed_ms;
        runtime.mark_published_last_upsert_targets_elapsed_ms = sample.upsert_targets_elapsed_ms;
        runtime.mark_published_last_delete_jobs_elapsed_ms = sample.delete_jobs_elapsed_ms;
        runtime.mark_published_last_total_elapsed_ms = sample.total_elapsed_ms;
        runtime.mark_published_total_call_count =
            runtime.mark_published_total_call_count.saturating_add(1);
        runtime.mark_published_max_update_elapsed_ms = runtime
            .mark_published_max_update_elapsed_ms
            .max(sample.update_elapsed_ms);
        runtime.mark_published_max_total_elapsed_ms = runtime
            .mark_published_max_total_elapsed_ms
            .max(sample.total_elapsed_ms);
        runtime.updated_at = Some(Utc::now());
    }
}

pub(super) fn record_event_publish_success(state: &AppState) {
    if let Ok(mut runtime) = state.event_runtime.lock() {
        runtime.publish_success_count = runtime.publish_success_count.saturating_add(1);
        runtime.last_error = None;
        runtime.updated_at = Some(Utc::now());
    }
}

pub(super) fn record_event_publish_failure(state: &AppState, error: &str) {
    if let Ok(mut runtime) = state.event_runtime.lock() {
        runtime.publish_failure_count = runtime.publish_failure_count.saturating_add(1);
        runtime.last_error = Some(error.to_owned());
        runtime.updated_at = Some(Utc::now());
    }
}

pub(super) async fn cached_root_status_counts_from_database(
    state: &AppState,
) -> Result<Option<RootStatusCounts>> {
    if let Ok(cache) = state.status_counts_cache.lock() {
        if let Some(cached) = cache.as_ref() {
            if cached.captured_at.elapsed() <= StdDuration::from_millis(ROOT_STATUS_CACHE_TTL_MS) {
                return Ok(Some(cached.counts.clone()));
            }
        }
    }
    let counts = root_status_counts_from_database(state).await?;
    if let Some(counts) = counts.as_ref() {
        if let Ok(mut cache) = state.status_counts_cache.lock() {
            *cache = Some(CachedRootStatusCounts {
                captured_at: Instant::now(),
                counts: counts.clone(),
            });
        }
    }
    Ok(counts)
}

pub(super) async fn root_status_counts_from_database(
    state: &AppState,
) -> Result<Option<RootStatusCounts>> {
    let now = Utc::now().to_rfc3339();
    if let Some(sqlite) = &state.sqlite {
        let bulletin_event_count =
            sqlx::query(&format!("SELECT COUNT(*) FROM {ROOT_BULLETIN_EVENT_TABLE}"))
                .fetch_one(sqlite.pool())
                .await?
                .get::<i64, _>(0);
        let latest_version_count =
            sqlx::query(&format!("SELECT COUNT(*) FROM {ROOT_SUBJECT_LATEST_TABLE}"))
                .fetch_one(sqlite.pool())
                .await?
                .get::<i64, _>(0);
        let cdn_ready_queue_count = sqlx::query(&format!(
            r#"
            SELECT COUNT(*) FROM {ROOT_CDN_JOB_TABLE}
            WHERE status = 'ready'
               OR (status = 'retry-wait' AND next_attempt_at <= ?)
               OR (status = 'leased' AND lease_expires_at IS NOT NULL AND lease_expires_at <= ?)
            "#
        ))
        .bind(&now)
        .bind(&now)
        .fetch_one(sqlite.pool())
        .await?
        .get::<i64, _>(0);
        let cdn_active_queue_count = sqlx::query(&format!(
            "SELECT COUNT(*) FROM {ROOT_CDN_JOB_TABLE} WHERE status IN ('ready', 'leased', 'retry-wait')"
        ))
        .fetch_one(sqlite.pool())
        .await?
        .get::<i64, _>(0);
        let cdn_outbox_ready_count = sqlx::query(&format!(
            r#"
            SELECT COUNT(*) FROM {ROOT_CDN_OUTBOX_TABLE}
            WHERE status = 'ready'
               OR (status = 'retry-wait' AND next_attempt_at <= ?)
               OR (status = 'leased' AND lease_expires_at IS NOT NULL AND lease_expires_at <= ?)
            "#
        ))
        .bind(&now)
        .bind(&now)
        .fetch_one(sqlite.pool())
        .await?
        .get::<i64, _>(0);
        let cdn_outbox_active_count = sqlx::query(&format!(
            "SELECT COUNT(*) FROM {ROOT_CDN_OUTBOX_TABLE} WHERE status IN ('ready', 'leased', 'retry-wait')"
        ))
        .fetch_one(sqlite.pool())
        .await?
        .get::<i64, _>(0);
        let discovery_ready_queue_count = sqlx::query(&format!(
            r#"
            SELECT COUNT(*) FROM {ROOT_DISCOVERY_TARGET_TABLE}
            WHERE status = 'active'
              AND pending_cursor > delivered_cursor
              AND next_attempt_at <= ?
              AND (lease_expires_at IS NULL OR lease_expires_at <= ?)
            "#
        ))
        .bind(&now)
        .bind(&now)
        .fetch_one(sqlite.pool())
        .await?
        .get::<i64, _>(0);
        let discovery_pending_queue_count = sqlx::query(&format!(
            "SELECT COUNT(*) FROM {ROOT_DISCOVERY_TARGET_TABLE} WHERE status = 'active' AND pending_cursor > delivered_cursor"
        ))
        .fetch_one(sqlite.pool())
        .await?
        .get::<i64, _>(0);
        let discovery_item_pending_count =
            sqlx::query(&format!("SELECT COUNT(*) FROM {ROOT_DISCOVERY_ITEM_TABLE}"))
                .fetch_one(sqlite.pool())
                .await?
                .get::<i64, _>(0);
        return Ok(Some(RootStatusCounts {
            backend: "sqlite",
            bulletin_event_count,
            latest_version_count,
            cdn_ready_queue_count,
            cdn_active_queue_count,
            cdn_outbox_ready_count,
            cdn_outbox_active_count,
            discovery_ready_queue_count,
            discovery_pending_queue_count,
            discovery_item_pending_count,
        }));
    }
    if let Some(postgres) = &state.postgres {
        let row = sqlx::query(&format!(
            r#"
            SELECT
                (SELECT COUNT(*) FROM {ROOT_BULLETIN_EVENT_TABLE}) AS bulletin_event_count,
                (SELECT COUNT(*) FROM {ROOT_SUBJECT_LATEST_TABLE}) AS latest_version_count,
                (
                    SELECT COUNT(*) FROM {ROOT_CDN_JOB_TABLE}
                    WHERE status = 'ready'
                       OR (status = 'retry-wait' AND next_attempt_at <= $1::timestamptz)
                       OR (status = 'leased' AND lease_expires_at IS NOT NULL AND lease_expires_at <= $1::timestamptz)
                ) AS cdn_ready_queue_count,
                (
                    SELECT COUNT(*) FROM {ROOT_CDN_JOB_TABLE}
                    WHERE status IN ('ready', 'leased', 'retry-wait')
                ) AS cdn_active_queue_count,
                (
                    SELECT COUNT(*) FROM {ROOT_CDN_OUTBOX_TABLE}
                    WHERE status = 'ready'
                       OR (status = 'retry-wait' AND next_attempt_at <= $1::timestamptz)
                       OR (status = 'leased' AND lease_expires_at IS NOT NULL AND lease_expires_at <= $1::timestamptz)
                ) AS cdn_outbox_ready_count,
                (
                    SELECT COUNT(*) FROM {ROOT_CDN_OUTBOX_TABLE}
                    WHERE status IN ('ready', 'leased', 'retry-wait')
                ) AS cdn_outbox_active_count,
                (
                    SELECT COUNT(*) FROM {ROOT_DISCOVERY_TARGET_TABLE}
                    WHERE status = 'active'
                      AND pending_cursor > delivered_cursor
                      AND next_attempt_at <= $1::timestamptz
                      AND (lease_expires_at IS NULL OR lease_expires_at <= $1::timestamptz)
                ) AS discovery_ready_queue_count,
                (
                    SELECT COUNT(*) FROM {ROOT_DISCOVERY_TARGET_TABLE}
                    WHERE status = 'active' AND pending_cursor > delivered_cursor
                ) AS discovery_pending_queue_count,
                (
                    SELECT COUNT(*) FROM {ROOT_DISCOVERY_ITEM_TABLE}
                ) AS discovery_item_pending_count
            "#
        ))
        .bind(&now)
        .fetch_one(postgres.pool())
        .await?;
        return Ok(Some(RootStatusCounts {
            backend: "postgres",
            bulletin_event_count: row.get::<i64, _>("bulletin_event_count"),
            latest_version_count: row.get::<i64, _>("latest_version_count"),
            cdn_ready_queue_count: row.get::<i64, _>("cdn_ready_queue_count"),
            cdn_active_queue_count: row.get::<i64, _>("cdn_active_queue_count"),
            cdn_outbox_ready_count: row.get::<i64, _>("cdn_outbox_ready_count"),
            cdn_outbox_active_count: row.get::<i64, _>("cdn_outbox_active_count"),
            discovery_ready_queue_count: row.get::<i64, _>("discovery_ready_queue_count"),
            discovery_pending_queue_count: row.get::<i64, _>("discovery_pending_queue_count"),
            discovery_item_pending_count: row.get::<i64, _>("discovery_item_pending_count"),
        }));
    }
    Ok(None)
}

pub(super) async fn api_capability_tree(
    State(state): State<AppState>,
) -> ApiResult<CapabilityTagTree> {
    Ok(Json(state.tag_tree.as_ref().clone()))
}

pub(super) async fn api_validate_tags(
    State(state): State<AppState>,
    Json(payload): Json<Value>,
) -> ApiResult<Value> {
    let tags = payload["capabilityTags"]
        .as_array()
        .cloned()
        .unwrap_or_default()
        .into_iter()
        .filter_map(|value| value.as_str().map(ToOwned::to_owned))
        .collect::<Vec<_>>();
    let custom_tags = tags
        .iter()
        .filter(|tag| state.tag_tree.normalize_tag(tag).is_none())
        .cloned()
        .collect::<Vec<_>>();
    let canonical_tags = tags
        .iter()
        .filter_map(|tag| state.tag_tree.normalize_tag(tag).map(ToOwned::to_owned))
        .collect::<Vec<_>>();
    Ok(Json(json!({
        "valid": true,
        "canonicalTags": canonical_tags,
        "customTags": custom_tags,
        "note": "Capability tree tags are recommended for network-wide coarse discovery. Custom tags are allowed and can be used for later fine-grained filtering."
    })))
}

pub(super) async fn api_bulletin_events(
    State(state): State<AppState>,
    Query(query): Query<BulletinEventsQuery>,
) -> ApiResult<Value> {
    let limit = query.limit.unwrap_or(ROOT_DEFAULT_PAGE_SIZE);
    if limit == 0 || limit > ROOT_MAX_PAGE_SIZE {
        return Err(ApiError::bad_request("invalid_bulletin_page_limit"));
    }
    if state.sqlite.is_some() || state.postgres.is_some() {
        let page = repository::bulletin_events_page_impl(&state, query.after, limit)
            .map_err(ApiError::internal)?;
        return Ok(Json(json!({
            "items": page.items,
            "count": page.items.len(),
            "next": page.next,
            "hasMore": page.has_more
        })));
    }
    let bulletin = read_bulletin(&state).map_err(ApiError::internal)?;
    let mut items = bulletin
        .events
        .into_iter()
        .filter(|event| query.after.is_none_or(|after| event.core.sequence > after))
        .map(|event| serde_json::to_value(event).map_err(ApiError::internal))
        .collect::<Result<Vec<_>, _>>()?;
    let has_more = items.len() > limit as usize;
    items.truncate(limit as usize);
    let next = items
        .last()
        .and_then(|item| item.get("core"))
        .and_then(|core| core.get("sequence"))
        .cloned();
    Ok(Json(json!({
        "items": items,
        "count": items.len(),
        "next": if has_more { next } else { None },
        "hasMore": has_more
    })))
}

pub(super) async fn api_bulletin_event_detail(
    State(state): State<AppState>,
    AxumPath(sequence): AxumPath<u64>,
) -> ApiResult<Value> {
    let bulletin = read_bulletin(&state).map_err(ApiError::internal)?;
    let event = bulletin
        .events
        .into_iter()
        .find(|event| event.core.sequence == sequence);
    Ok(Json(json!({ "event": event })))
}

pub(super) fn latest_node_status(bulletin: &Bulletin, did: &str) -> String {
    if bulletin.events.iter().any(|event| {
        event.core.subject_did == did
            && matches!(event.core.event_type, BulletinEventType::NodeRevoked)
    }) {
        "revoked".to_owned()
    } else {
        "active".to_owned()
    }
}

pub(super) fn default_tag_tree() -> CapabilityTagTree {
    CapabilityTagTree {
        version: 1,
        tags: vec![
            tag("text-processing", "Text Processing", None, &[]),
            tag(
                "translation",
                "Translation",
                Some("text-processing"),
                &["translate"],
            ),
            tag(
                "summarization",
                "Summarization",
                Some("text-processing"),
                &["summary"],
            ),
            tag("echo", "Echo", Some("text-processing"), &[]),
            tag("mcp", "MCP", None, &[]),
            tag("a2a", "A2A", None, &[]),
        ],
        tree: vec![],
    }
}

pub(super) fn tag(id: &str, label: &str, parent: Option<&str>, aliases: &[&str]) -> CapabilityTag {
    CapabilityTag {
        id: id.to_owned(),
        label: label.to_owned(),
        parent: parent.map(ToOwned::to_owned),
        aliases: aliases.iter().map(|value| (*value).to_owned()).collect(),
    }
}

