// Copyright (c) 2026 OpenAgenet contributors
//
// Initial author: JINLIANG XU
// Email: jlxufly@gmail.com

use super::*;
use oan_protocol::{
    CredentialRevocationDeliveryStatus, CredentialRevocationPublishMode,
    CredentialRevocationPublishPayload, CredentialRevocationPublishRequest,
    CredentialRevocationPublishResponse, CredentialRevocationPublishResultStatus,
    PATH_ROOT_CREDENTIAL_REVOCATIONS_PUBLISH, PURPOSE_CREDENTIAL_REVOCATION_PUBLISH,
};

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct RootRevocationIssuerConfig {
    pub issuer_state_id: String,
    pub authorization_version: u64,
    pub publish_mode: CredentialRevocationPublishMode,
    pub config_version: u64,
    pub enabled: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct RootRevocationRequestState {
    pub request: CredentialRevocationPublishRequest,
    pub response: CredentialRevocationPublishResponse,
    #[serde(default)]
    pub attempts: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next_attempt_at: Option<DateTime<Utc>>,
    pub updated_at: DateTime<Utc>,
}

pub(super) fn seed_issuer_configs(
    config: &Config,
    authorization_state: &mut AuthorizationState,
) -> Result<()> {
    if !config.security.credential_revocation.enabled {
        return Ok(());
    }
    for configured in &config.security.credential_revocation.issuers {
        let publish_mode = match configured.publish_mode.as_str() {
            "root_proxy" => CredentialRevocationPublishMode::RootProxy,
            "root_or_issuer" => CredentialRevocationPublishMode::RootOrIssuer,
            "issuer_direct" => CredentialRevocationPublishMode::IssuerDirect,
            _ => return Err(anyhow!("credential_revocation_publish_mode_invalid")),
        };
        oan_protocol::CredentialRevocationPublishPayload {
            issuer_did: configured.issuer_did.clone(),
            issuer_state_id: configured.issuer_state_id.clone(),
            credential_id_digest: "00".repeat(32),
            idempotency_key: "configuration-check".to_owned(),
            publish_config_version: configured.config_version,
        }
        .validate()
        .map_err(|error| anyhow!(error))?;
        if configured.authorization_version == 0 {
            return Err(anyhow!(
                "credential_revocation_authorization_version_invalid"
            ));
        }
        let value = RootRevocationIssuerConfig {
            issuer_state_id: oan_protocol::canonical_hex_32(&configured.issuer_state_id)
                .map_err(|error| anyhow!(error))?,
            authorization_version: configured.authorization_version,
            publish_mode,
            config_version: configured.config_version,
            enabled: configured.enabled,
        };
        if let Some(existing) = authorization_state
            .revocation_issuers
            .get(&configured.issuer_did)
        {
            let same_generation = existing.authorization_version == value.authorization_version;
            let next_generation =
                value.authorization_version == existing.authorization_version.saturating_add(1);
            if existing.config_version > value.config_version
                || (existing.config_version == value.config_version
                    && (existing.publish_mode != value.publish_mode
                        || existing.enabled != value.enabled
                        || existing.issuer_state_id != value.issuer_state_id
                        || existing.authorization_version != value.authorization_version))
                || (existing.config_version < value.config_version
                    && ((!same_generation && !next_generation)
                        || (same_generation && existing.issuer_state_id != value.issuer_state_id)
                        || (next_generation && existing.issuer_state_id == value.issuer_state_id)))
            {
                return Err(anyhow!("credential_revocation_persisted_config_conflict"));
            }
            if existing.config_version < value.config_version {
                authorization_state
                    .revocation_issuers
                    .insert(configured.issuer_did.clone(), value);
            }
        } else {
            authorization_state
                .revocation_issuers
                .insert(configured.issuer_did.clone(), value);
        }
    }
    Ok(())
}

pub(super) async fn publish_revocation(
    State(state): State<AppState>,
    Json(request): Json<CredentialRevocationPublishRequest>,
) -> ApiResult<CredentialRevocationPublishResponse> {
    if !state.config.security.credential_revocation.enabled {
        return Err(ApiError::unavailable("credential_revocation_disabled"));
    }
    request.payload.validate().map_err(ApiError::bad_request)?;
    let issuer_config = current_authorization_state(&state)
        .revocation_issuers
        .get(&request.payload.issuer_did)
        .cloned()
        .ok_or_else(|| ApiError::bad_request("credential_revocation_issuer_not_configured"))?;
    if !issuer_config.enabled
        || issuer_config.issuer_state_id
            != oan_protocol::canonical_hex_32(&request.payload.issuer_state_id)
                .map_err(ApiError::bad_request)?
        || issuer_config.config_version != request.payload.publish_config_version
        || !matches!(
            issuer_config.publish_mode,
            CredentialRevocationPublishMode::RootProxy
                | CredentialRevocationPublishMode::RootOrIssuer
        )
    {
        return Err(ApiError::bad_request(
            "credential_revocation_publish_configuration_mismatch",
        ));
    }
    let governance_projection = current_authorization_state(&state)
        .governance_projections
        .iter()
        .find_map(|(key, projection)| {
            key.ends_with(&format!(":{}", request.payload.issuer_did))
                .then_some(projection)
        })
        .cloned();
    if state.config.security.trust_indexer.enabled && governance_projection.is_none() {
        return Err(ApiError::bad_request(
            "credential_revocation_issuer_authorization_unknown",
        ));
    }
    if let Some(projection) = governance_projection {
        if projection.version != issuer_config.authorization_version || projection.status != 1 {
            return Err(ApiError::bad_request(
                "credential_revocation_issuer_authorization_mismatch",
            ));
        }
    }
    let signer_document = authorized_issuer_document(&state, &request.payload.issuer_did)?;
    let policy = TrustedUpstreamPolicy {
        expected_purpose: PURPOSE_CREDENTIAL_REVOCATION_PUBLISH.to_owned(),
        expected_method: "POST".to_owned(),
        expected_path: PATH_ROOT_CREDENTIAL_REVOCATIONS_PUBLISH.to_owned(),
        expected_audience: state.root_did.clone(),
        max_clock_skew_seconds: state
            .config
            .security
            .trusted_upstream
            .max_clock_skew_seconds,
        nonce_ttl_seconds: state.config.security.trusted_upstream.nonce_ttl_seconds,
        nonce_store_path: state.config.paths.request_nonce_file.clone(),
    };
    let now = Utc::now();
    validate_signed_request_envelope_before_nonce(&request.envelope, &policy, now)
        .map_err(security_error)?;
    state
        .request_nonce_store
        .claim_scoped(
            RootRequestNonceBackend::CREDENTIAL_REVOCATION_SCOPE,
            &request.envelope.request_nonce,
            request.envelope.request_timestamp,
            now,
            policy.nonce_ttl_seconds,
        )
        .await
        .map_err(security_error)?;
    verify_signed_request_envelope_after_nonce(
        &request.envelope,
        &request.payload,
        &request.payload.issuer_did,
        &signer_document,
    )
    .map_err(security_error)?;

    let idempotency_key = format!(
        "{}|{}",
        request.payload.issuer_did, request.payload.idempotency_key
    );
    let mut authorization_state = current_authorization_state(&state);
    if let Some(existing) = authorization_state
        .revocation_requests
        .get(&idempotency_key)
    {
        if existing.request.payload != request.payload {
            return Err(ApiError::bad_request(
                "credential_revocation_idempotency_conflict",
            ));
        }
        return Ok(Json(existing.response.clone()));
    }
    let response = CredentialRevocationPublishResponse {
        status: CredentialRevocationPublishResultStatus::Pending,
        request_id: request.envelope.request_id.clone(),
        transaction_digest: None,
        issuer_sequence: None,
        checkpoint: None,
        error_code: None,
    };
    authorization_state.revocation_requests.insert(
        idempotency_key,
        RootRevocationRequestState {
            request,
            response: response.clone(),
            attempts: 0,
            next_attempt_at: None,
            updated_at: now,
        },
    );
    persist_authorization_state(&state, authorization_state).map_err(ApiError::internal)?;
    Ok(Json(response))
}

pub(super) async fn revocation_result(
    State(state): State<AppState>,
    AxumPath(request_id): AxumPath<String>,
) -> ApiResult<CredentialRevocationPublishResponse> {
    current_authorization_state(&state)
        .revocation_requests
        .values()
        .find(|record| record.response.request_id == request_id)
        .map(|record| Json(record.response.clone()))
        .ok_or_else(|| ApiError::not_found("credential_revocation_request_not_found"))
}

pub(super) fn spawn_worker(state: AppState) {
    if !state.config.security.credential_revocation.enabled {
        return;
    }
    tokio::spawn(async move {
        loop {
            if let Err(error) = drain_pending(&state).await {
                eprintln!("credential revocation publisher failed: {error:#}");
            }
            sleep(TokioDuration::from_secs(
                state
                    .config
                    .security
                    .credential_revocation
                    .retry_seconds
                    .max(1),
            ))
            .await;
        }
    });
}

pub(super) async fn drain_pending(state: &AppState) -> Result<()> {
    let Some(endpoint) = state
        .config
        .security
        .credential_revocation
        .publisher_endpoint
        .as_deref()
    else {
        return Ok(());
    };
    let pending = current_authorization_state(state)
        .revocation_requests
        .into_iter()
        .filter(|(_, record)| {
            matches!(
                record.response.status,
                CredentialRevocationPublishResultStatus::Accepted
                    | CredentialRevocationPublishResultStatus::Pending
            ) && record
                .next_attempt_at
                .map_or(true, |next_attempt_at| next_attempt_at <= Utc::now())
        })
        .collect::<Vec<_>>();
    for (key, record) in pending {
        let current_state = current_authorization_state(state);
        let Some(issuer_config) = current_state
            .revocation_issuers
            .get(&record.request.payload.issuer_did)
            .cloned()
        else {
            reject_proxy_request(state, &key, "credential_revocation_issuer_not_configured")?;
            continue;
        };
        if !issuer_config.enabled {
            reject_proxy_request(state, &key, "credential_revocation_issuer_disabled")?;
            continue;
        }
        if issuer_config.issuer_state_id
            != oan_protocol::canonical_hex_32(&record.request.payload.issuer_state_id)
                .map_err(|error| anyhow!(error))?
        {
            reject_proxy_request(
                state,
                &key,
                "credential_revocation_issuer_generation_changed",
            )?;
            continue;
        }
        if issuer_config.publish_mode == CredentialRevocationPublishMode::IssuerDirect {
            reject_proxy_request(state, &key, "credential_revocation_root_proxy_disabled")?;
            continue;
        }
        let governance_projection =
            current_state
                .governance_projections
                .iter()
                .find_map(|(projection_key, projection)| {
                    projection_key
                        .ends_with(&format!(":{}", record.request.payload.issuer_did))
                        .then_some(projection)
                });
        if state.config.security.trust_indexer.enabled && governance_projection.is_none() {
            reject_proxy_request(
                state,
                &key,
                "credential_revocation_issuer_authorization_unknown",
            )?;
            continue;
        }
        if governance_projection.is_some_and(|projection| {
            projection.version != issuer_config.authorization_version || projection.status != 1
        }) {
            reject_proxy_request(
                state,
                &key,
                "credential_revocation_issuer_authorization_mismatch",
            )?;
            continue;
        }
        let mut effective_payload = record.request.payload.clone();
        effective_payload.issuer_state_id = issuer_config.issuer_state_id;
        effective_payload.publish_config_version = issuer_config.config_version;
        let mut authorization_state = current_authorization_state(state);
        if let Some(current) = authorization_state.revocation_requests.get_mut(&key) {
            current.attempts = current.attempts.saturating_add(1);
            current.next_attempt_at = None;
            current.updated_at = Utc::now();
        }
        persist_authorization_state(state, authorization_state)?;
        let response = match state
            .client
            .post(endpoint)
            .json(&effective_payload)
            .send()
            .await
        {
            Ok(response) => response,
            Err(error) => {
                update_proxy_failure(state, &key, &error.to_string())?;
                continue;
            }
        };
        if !response.status().is_success() {
            update_proxy_failure(state, &key, "credential_revocation_publisher_rejected")?;
            continue;
        }
        let published: CredentialRevocationPublishResponse = match response.json().await {
            Ok(published) => published,
            Err(error) => {
                update_proxy_failure(state, &key, &error.to_string())?;
                continue;
            }
        };
        let mut authorization_state = current_authorization_state(state);
        if let Some(current) = authorization_state.revocation_requests.get_mut(&key) {
            current.response = published;
            current.next_attempt_at = None;
            current.updated_at = Utc::now();
        }
        persist_authorization_state(state, authorization_state)?;
    }
    drain_root_outbox(state, endpoint).await?;
    Ok(())
}

fn reject_proxy_request(state: &AppState, key: &str, error: &str) -> Result<()> {
    let mut authorization_state = current_authorization_state(state);
    if let Some(current) = authorization_state.revocation_requests.get_mut(key) {
        current.response.status = CredentialRevocationPublishResultStatus::Rejected;
        current.response.error_code = Some(error.to_owned());
        current.next_attempt_at = None;
        current.updated_at = Utc::now();
    }
    persist_authorization_state(state, authorization_state)
}

fn update_proxy_failure(state: &AppState, key: &str, error: &str) -> Result<()> {
    let mut authorization_state = current_authorization_state(state);
    if let Some(current) = authorization_state.revocation_requests.get_mut(key) {
        current.response.error_code = Some(error.to_owned());
        current.next_attempt_at = Some(
            Utc::now()
                + chrono::Duration::seconds(
                    state
                        .config
                        .security
                        .credential_revocation
                        .retry_seconds
                        .max(1) as i64,
                ),
        );
        current.updated_at = Utc::now();
    }
    persist_authorization_state(state, authorization_state)
}

async fn drain_root_outbox(state: &AppState, endpoint: &str) -> Result<()> {
    let pending = current_authorization_state(state)
        .credential_issuance
        .iter()
        .flat_map(|(subject_did, issuance)| {
            issuance
                .revocation_outbox
                .iter()
                .filter_map(move |(key, item)| {
                    (!matches!(
                        item.status,
                        CredentialRevocationDeliveryStatus::Confirmed
                            | CredentialRevocationDeliveryStatus::DeadLetter
                    ))
                    .then_some((
                        subject_did.clone(),
                        key.clone(),
                        item.clone(),
                    ))
                })
        })
        .collect::<Vec<_>>();
    for (subject_did, outbox_key, outbox) in pending {
        if let Some(next_attempt_at) = outbox.next_attempt_at {
            if next_attempt_at > Utc::now() {
                continue;
            }
        }
        let mut authorization_state = current_authorization_state(state);
        let root_config = authorization_state
            .revocation_issuers
            .get(&state.root_did)
            .cloned();
        let Some(item) = authorization_state
            .credential_issuance
            .get_mut(&subject_did)
            .and_then(|issuance| issuance.revocation_outbox.get_mut(&outbox_key))
        else {
            continue;
        };
        let Some(root_config) = root_config.filter(|config| config.enabled) else {
            item.status = CredentialRevocationDeliveryStatus::DeadLetter;
            item.last_error = Some("credential_revocation_root_issuer_disabled".to_owned());
            item.next_attempt_at = None;
            persist_authorization_state(state, authorization_state)?;
            continue;
        };
        if root_config.issuer_state_id != item.issuer_state_id {
            item.status = CredentialRevocationDeliveryStatus::DeadLetter;
            item.last_error = Some("credential_revocation_root_generation_changed".to_owned());
            item.next_attempt_at = None;
            persist_authorization_state(state, authorization_state)?;
            continue;
        }
        if root_config.publish_mode == CredentialRevocationPublishMode::IssuerDirect {
            item.status = CredentialRevocationDeliveryStatus::DeadLetter;
            item.last_error = Some("credential_revocation_root_publish_mode_invalid".to_owned());
            item.next_attempt_at = None;
            persist_authorization_state(state, authorization_state)?;
            continue;
        }
        item.publish_mode = root_config.publish_mode;
        item.publish_config_version = root_config.config_version;
        item.status = CredentialRevocationDeliveryStatus::Leased;
        item.attempts = item.attempts.saturating_add(1);
        item.next_attempt_at = None;
        item.last_error = None;
        let effective_outbox = item.clone();
        persist_authorization_state(state, authorization_state)?;
        let payload = CredentialRevocationPublishPayload {
            issuer_did: state.root_did.clone(),
            issuer_state_id: effective_outbox.issuer_state_id,
            credential_id_digest: effective_outbox.credential_id_digest,
            idempotency_key: outbox_key.clone(),
            publish_config_version: effective_outbox.publish_config_version,
        };
        let published = match state.client.post(endpoint).json(&payload).send().await {
            Ok(response) if response.status().is_success() => {
                match response.json::<CredentialRevocationPublishResponse>().await {
                    Ok(published) => Ok(published),
                    Err(error) => Err(error.to_string()),
                }
            }
            Ok(_) => Err("credential_revocation_publisher_rejected".to_owned()),
            Err(error) => Err(error.to_string()),
        };
        let mut authorization_state = current_authorization_state(state);
        let Some(item) = authorization_state
            .credential_issuance
            .get_mut(&subject_did)
            .and_then(|issuance| issuance.revocation_outbox.get_mut(&outbox_key))
        else {
            continue;
        };
        match published {
            Ok(published) => {
                item.transaction_digest = published.transaction_digest;
                item.issuer_sequence = published.issuer_sequence;
                item.checkpoint = published.checkpoint;
                item.status = match published.status {
                    CredentialRevocationPublishResultStatus::Confirmed => {
                        item.confirmed_at = Some(Utc::now());
                        CredentialRevocationDeliveryStatus::Confirmed
                    }
                    CredentialRevocationPublishResultStatus::Rejected => {
                        item.last_error = published.error_code;
                        CredentialRevocationDeliveryStatus::DeadLetter
                    }
                    CredentialRevocationPublishResultStatus::Accepted
                    | CredentialRevocationPublishResultStatus::Pending => {
                        item.next_attempt_at = Some(
                            Utc::now()
                                + chrono::Duration::seconds(
                                    state
                                        .config
                                        .security
                                        .credential_revocation
                                        .retry_seconds
                                        .max(1) as i64,
                                ),
                        );
                        CredentialRevocationDeliveryStatus::Retry
                    }
                };
            }
            Err(error) => {
                item.last_error = Some(error);
                item.next_attempt_at = Some(
                    Utc::now()
                        + chrono::Duration::seconds(
                            state
                                .config
                                .security
                                .credential_revocation
                                .retry_seconds
                                .max(1) as i64,
                        ),
                );
                item.status = CredentialRevocationDeliveryStatus::Retry;
            }
        }
        persist_authorization_state(state, authorization_state)?;
    }
    Ok(())
}

fn authorized_issuer_document(
    state: &AppState,
    issuer_did: &str,
) -> std::result::Result<DidDocument, ApiError> {
    let authorization_state = current_authorization_state(state);
    let entry = authorization_state
        .registrars
        .get(issuer_did)
        .or_else(|| authorization_state.vc_issuers.get(issuer_did))
        .ok_or_else(|| ApiError::bad_request("credential_revocation_issuer_not_authorized"))?;
    if entry.status != "active" {
        return Err(ApiError::bad_request(
            "credential_revocation_issuer_not_authorized",
        ));
    }
    entry
        .did_document_snapshot
        .clone()
        .ok_or_else(|| ApiError::bad_request("credential_revocation_issuer_document_missing"))
}

pub(super) fn record_root_authorization_revocation(
    state: &AppState,
    authorization_state: &mut AuthorizationState,
    subject_did: &str,
) -> Result<()> {
    if !state.config.security.credential_revocation.enabled {
        return Ok(());
    }
    let root_config = authorization_state
        .revocation_issuers
        .get(&state.root_did)
        .cloned()
        .filter(|config| config.enabled)
        .ok_or_else(|| anyhow!("credential_revocation_root_issuer_not_configured"))?;
    if root_config.publish_mode == CredentialRevocationPublishMode::IssuerDirect {
        return Err(anyhow!("credential_revocation_root_publish_mode_invalid"));
    }
    let Some(issuance) = authorization_state.credential_issuance.get_mut(subject_did) else {
        return Ok(());
    };
    let Some(credential_id) = issuance.ledger.current_credential_id.clone() else {
        return Ok(());
    };
    let now = Utc::now();
    let revoked = issuance
        .ledger
        .revoke(&credential_id, "subject_decommissioned", None, now)
        .map_err(|error| anyhow!(error))?;
    let outbox_key = format!("governance-revocation:{credential_id}");
    let request_id = request_id("root-authorization-vc-revocation");
    issuance
        .revocation_outbox
        .entry(outbox_key)
        .or_insert(CredentialRevocationOutboxRecord {
            request_id,
            issuer_did: state.root_did.clone(),
            issuer_state_id: root_config.issuer_state_id,
            credential_id_digest: oan_protocol::credential_id_digest_hex(
                &state.root_did,
                &revoked.credential_id,
            ),
            publish_mode: root_config.publish_mode,
            publish_config_version: root_config.config_version,
            reason_code: "subject_decommissioned".to_owned(),
            status: oan_protocol::CredentialRevocationDeliveryStatus::Ready,
            attempts: 0,
            created_at: now,
            next_attempt_at: None,
            last_error: None,
            transaction_digest: None,
            issuer_sequence: None,
            checkpoint: None,
            confirmed_at: None,
        });
    Ok(())
}

fn security_error(error: SecurityError) -> ApiError {
    ApiError {
        status: StatusCode::UNAUTHORIZED,
        message: error.to_string(),
    }
}
