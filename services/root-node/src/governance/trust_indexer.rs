// Copyright (c) 2026 OpenAgenet contributors
//
// Initial author: JINLIANG XU
// Email: jlxufly@gmail.com

use super::*;

pub(crate) async fn reconcile_governance_state(state: &AppState) -> Result<()> {
    if !state.config.security.trust_indexer.enabled {
        return Ok(());
    }
    let issuer_lease = acquire_credential_issuer_lease(state).await?;
    assert_credential_issuer_lease(state, issuer_lease.as_ref()).await?;
    let authorization_state = current_authorization_state(state);

    for (subject_type, dids) in [
        (
            GovernanceSubjectType::Registrar,
            authorization_state
                .registrars
                .keys()
                .cloned()
                .collect::<Vec<_>>(),
        ),
        (
            GovernanceSubjectType::Discovery,
            authorization_state
                .discovery_nodes
                .keys()
                .cloned()
                .collect::<Vec<_>>(),
        ),
        (
            GovernanceSubjectType::VcIssuer,
            authorization_state
                .vc_issuers
                .keys()
                .cloned()
                .collect::<Vec<_>>(),
        ),
    ] {
        for did in dids {
            match ensure_governance_active(state, subject_type, &did).await {
                Ok(_) => match fetch_governance_subject_record(state, subject_type, &did).await {
                    Ok(subject) if governance_subject_is_active(&subject) => {
                        if let Err(error) =
                            sync_governance_subject(state, subject_type, &did, &subject).await
                        {
                            eprintln!(
                                "failed to synchronize governance projection for {} {}: {error:#}",
                                subject_type.label(),
                                did
                            );
                        }
                    }
                    Ok(subject) => {
                        mark_local_governance_inactive(
                            state,
                            subject_type,
                            &did,
                            &format!(
                                "governance_inactive:{}",
                                if subject.status_label.is_empty() {
                                    "not_active"
                                } else {
                                    subject.status_label.as_str()
                                }
                            ),
                        )?;
                    }
                    Err(reason) => {
                        // Preserve the existing fail-open behavior: an unavailable or
                        // incomplete indexer must not overwrite a known-good local state.
                        eprintln!(
                            "skip governance projection refresh for {} {}: {}",
                            subject_type.label(),
                            did,
                            reason
                        );
                    }
                },
                Err(reason) => {
                    mark_local_governance_inactive(state, subject_type, &did, &reason)?;
                }
            }
        }
    }
    Ok(())
}

pub(crate) async fn sync_governance_subject(
    state: &AppState,
    subject_type: GovernanceSubjectType,
    did: &str,
    subject: &GovernanceSubjectRecord,
) -> Result<()> {
    if subject.subject_type != subject_type.code() {
        return Err(anyhow!("governance_subject_type_mismatch"));
    }
    if subject.subject_did != did {
        return Err(anyhow!("governance_subject_did_mismatch"));
    }
    if !governance_subject_is_active(subject) {
        return Err(anyhow!("governance_subject_not_active"));
    }
    let projection_without_time = GovernanceProjection {
        subject_type: subject.subject_type,
        subject_type_label: subject.subject_type_label.clone(),
        status: subject.status,
        status_label: subject.status_label.clone(),
        authorized_domains: subject.authorized_domains.clone(),
        policy_hash: subject.policy_hash.clone(),
        metadata_hash: subject.metadata_hash.clone(),
        effective_from_ms: subject.effective_from_ms,
        expires_at_ms: subject.expires_at_ms,
        version: subject.version,
        updated_at_ms: subject.updated_at_ms,
        last_sequence: subject.last_sequence,
        last_event_digest: subject.last_event_digest.clone(),
        synchronized_at: Utc::now(),
    };
    let projection_key = format!("{}:{}", subject_type.code(), did);
    let mut authorization_state = current_authorization_state(state);
    let previous_projection = authorization_state
        .governance_projections
        .get(&projection_key)
        .cloned();
    let projection_changed = previous_projection
        .as_ref()
        .map(|previous| {
            previous.subject_type != projection_without_time.subject_type
                || previous.subject_type_label != projection_without_time.subject_type_label
                || previous.status != projection_without_time.status
                || previous.status_label != projection_without_time.status_label
                || previous.authorized_domains != projection_without_time.authorized_domains
                || previous.policy_hash != projection_without_time.policy_hash
                || previous.metadata_hash != projection_without_time.metadata_hash
                || previous.effective_from_ms != projection_without_time.effective_from_ms
                || previous.expires_at_ms != projection_without_time.expires_at_ms
                || previous.version != projection_without_time.version
                || previous.updated_at_ms != projection_without_time.updated_at_ms
                || previous.last_sequence != projection_without_time.last_sequence
                || previous.last_event_digest != projection_without_time.last_event_digest
        })
        .unwrap_or(true);
    let mut changed = projection_changed;
    if !root_authorization_vc_is_valid(state, subject_type, did, subject).await {
        changed = true;
    }
    let effective_domains = if matches!(
        subject_type,
        GovernanceSubjectType::Registrar | GovernanceSubjectType::Discovery
    ) {
        validate_authorized_domain_list(&subject.authorized_domains)
            .map_err(|error| anyhow!("invalid governed authorized domains: {error}"))?;
        subject.authorized_domains.clone()
    } else {
        Vec::new()
    };

    match subject_type {
        GovernanceSubjectType::Registrar => {
            if let Some(entry) = authorization_state.registrars.get_mut(did) {
                if entry.status == "governance_inactive" {
                    entry.status = "active".to_owned();
                    changed = true;
                }
                if entry.authorized_domains != effective_domains {
                    entry.authorized_domains = effective_domains.clone();
                    changed = true;
                }
                if changed {
                    entry.updated_at = Utc::now();
                }
            }
        }
        GovernanceSubjectType::Discovery => {
            if let Some(entry) = authorization_state.discovery_nodes.get_mut(did) {
                if entry.status == "governance_inactive" {
                    entry.status = "active".to_owned();
                    changed = true;
                }
                if entry.authorized_domains != effective_domains {
                    entry.authorized_domains = effective_domains.clone();
                    changed = true;
                }
                if changed {
                    entry.updated_at = Utc::now();
                }
            }
        }
        GovernanceSubjectType::VcIssuer => {
            if let Some(entry) = authorization_state.vc_issuers.get_mut(did) {
                if entry.status == "governance_inactive" {
                    entry.status = "active".to_owned();
                    changed = true;
                }
                if changed {
                    entry.updated_at = Utc::now();
                }
            }
        }
    }
    if changed {
        let issuer_lease = acquire_credential_issuer_lease(state).await?;
        assert_credential_issuer_lease(state, issuer_lease.as_ref()).await?;
        persist_authorization_state(state, authorization_state)?;
        if subject_type == GovernanceSubjectType::Discovery
            && (state.sqlite.is_some() || state.postgres.is_some())
        {
            sync_discovery_target_state(state, did, "active")?;
        }
        refresh_root_authorization_vc(state, subject_type, did, subject).await?;
        let mut authorization_state = current_authorization_state(state);
        authorization_state
            .governance_projections
            .insert(projection_key, projection_without_time);
        persist_authorization_state(state, authorization_state)?;
    }
    Ok(())
}

pub(crate) fn governance_subject_is_active(subject: &GovernanceSubjectRecord) -> bool {
    match subject.status_label.as_str() {
        "" | "active" => subject.status == 1,
        _ => false,
    }
}

pub(crate) async fn ensure_governance_active(
    state: &AppState,
    subject_type: GovernanceSubjectType,
    did: &str,
) -> std::result::Result<GovernanceDecision, String> {
    if !state.config.security.trust_indexer.enabled {
        return Ok(GovernanceDecision {
            governance_active: true,
            authorized: true,
            reason: "trust_indexer_disabled".to_owned(),
            subject_type: subject_type.label().to_owned(),
            subject_type_code: subject_type.code(),
            subject_did: did.to_owned(),
            status: Some("not_checked".to_owned()),
        });
    }
    let endpoint = state
        .config
        .security
        .trust_indexer
        .endpoint
        .as_deref()
        .ok_or_else(|| "trust_indexer_endpoint_missing".to_owned())?
        .trim_end_matches('/')
        .to_owned();
    let encoded_did = url::form_urlencoded::byte_serialize(did.as_bytes()).collect::<String>();
    let url = format!(
        "{endpoint}/v1/subjects/{}/{encoded_did}/governance-active",
        subject_type.code()
    );
    let response = match state.trust_indexer_client.get(url).send().await {
        Ok(response) => response,
        Err(err) => {
            return governance_unavailable_decision(state, subject_type, did, err.to_string());
        }
    };
    if !response.status().is_success() {
        return governance_unavailable_decision(
            state,
            subject_type,
            did,
            format!("trust_indexer_status_{}", response.status().as_u16()),
        );
    }
    let decision = match response.json::<GovernanceDecision>().await {
        Ok(decision) => decision,
        Err(err) => {
            return governance_unavailable_decision(state, subject_type, did, err.to_string());
        }
    };
    if decision.governance_active {
        Ok(decision)
    } else {
        Err(format!(
            "governance_inactive:{}",
            if decision.reason.is_empty() {
                "not_active"
            } else {
                decision.reason.as_str()
            }
        ))
    }
}

pub(crate) async fn fetch_governance_subject_record(
    state: &AppState,
    subject_type: GovernanceSubjectType,
    did: &str,
) -> std::result::Result<GovernanceSubjectRecord, String> {
    if !state.config.security.trust_indexer.enabled {
        return Ok(GovernanceSubjectRecord {
            subject_type: subject_type.code(),
            subject_type_label: subject_type.label().to_owned(),
            subject_did: did.to_owned(),
            status: 1,
            status_label: "active".to_owned(),
            authorized_domains: Vec::new(),
            policy_hash: String::new(),
            metadata_hash: String::new(),
            effective_from_ms: 0,
            expires_at_ms: 0,
            version: 0,
            updated_at_ms: 0,
            last_sequence: 0,
            last_event_digest: String::new(),
        });
    }
    let endpoint = state
        .config
        .security
        .trust_indexer
        .endpoint
        .as_deref()
        .ok_or_else(|| "trust_indexer_endpoint_missing".to_owned())?
        .trim_end_matches('/')
        .to_owned();
    let encoded_did = url::form_urlencoded::byte_serialize(did.as_bytes()).collect::<String>();
    let url = format!(
        "{endpoint}/v1/subjects/{}/{encoded_did}",
        subject_type.code()
    );
    let response = state
        .trust_indexer_client
        .get(url)
        .send()
        .await
        .map_err(|err| format!("trust_indexer_subject_unavailable:{err}"))?;
    if !response.status().is_success() {
        return Err(format!(
            "trust_indexer_subject_status_{}",
            response.status().as_u16()
        ));
    }
    response
        .json::<GovernanceSubjectRecord>()
        .await
        .map_err(|err| format!("trust_indexer_subject_decode_failed:{err}"))
}

pub(crate) async fn fetch_trust_indexer_status(
    state: &AppState,
) -> std::result::Result<TrustIndexerStatus, String> {
    if !state.config.security.trust_indexer.enabled {
        return Ok(TrustIndexerStatus::default());
    }
    let endpoint = state
        .config
        .security
        .trust_indexer
        .endpoint
        .as_deref()
        .ok_or_else(|| "trust_indexer_endpoint_missing".to_owned())?
        .trim_end_matches('/')
        .to_owned();
    let url = format!("{endpoint}/v1/status");
    let response = state
        .trust_indexer_client
        .get(url)
        .send()
        .await
        .map_err(|err| format!("trust_indexer_status_unavailable:{err}"))?;
    if !response.status().is_success() {
        return Err(format!(
            "trust_indexer_status_status_{}",
            response.status().as_u16()
        ));
    }
    let status = response
        .json::<TrustIndexerStatus>()
        .await
        .map_err(|err| format!("trust_indexer_status_decode_failed:{err}"))?;
    if status.sequence_gap_detected || status.digest_gap_detected {
        return Err("trust_indexer_status_not_healthy".to_owned());
    }
    Ok(status)
}

pub(crate) fn validate_governance_subject_binding(
    subject_type: GovernanceSubjectType,
    payload: &InfrastructureAuthorizationVcIssuePayload,
    did_document_stable_hash: &str,
    subject: &GovernanceSubjectRecord,
) -> std::result::Result<(), String> {
    if subject.subject_type != subject_type.code() {
        return Err("governance_subject_type_mismatch".to_owned());
    }
    if subject.subject_did != payload.subject_did {
        return Err("governance_subject_did_mismatch".to_owned());
    }
    if subject.status_label != "active" && subject.status != 1 {
        return Err(format!(
            "governance_subject_not_active:{}",
            subject.status_label
        ));
    }
    let chain_hash = normalize_chain_metadata_hash(&subject.metadata_hash);
    if chain_hash.is_empty() {
        return Err("governance_subject_metadata_hash_missing".to_owned());
    }
    if chain_hash != did_document_stable_hash {
        return Err("governance_subject_metadata_hash_mismatch".to_owned());
    }
    if matches!(
        subject_type,
        GovernanceSubjectType::Registrar | GovernanceSubjectType::Discovery
    ) {
        let mut payload_domains = payload.authorized_domains.clone();
        let mut chain_domains = subject.authorized_domains.clone();
        payload_domains.sort();
        chain_domains.sort();
        if payload_domains != chain_domains {
            return Err("governance_authorized_domains_mismatch".to_owned());
        }
    }
    if subject_type == GovernanceSubjectType::VcIssuer {
        let policy = payload
            .vc_issuer_policy
            .as_ref()
            .ok_or_else(|| "vc_issuer_policy_required".to_owned())?;
        validate_vc_issuer_policy(policy)?;
        let policy_hash = format!(
            "sha256:{}",
            hash_json_with_suite(CryptoSuite::Ed25519Sha256, policy)
                .map_err(|_| "vc_issuer_policy_hash_failed".to_owned())?
        );
        if normalize_chain_metadata_hash(&subject.policy_hash) != policy_hash {
            return Err("governance_vc_issuer_policy_hash_mismatch".to_owned());
        }
    } else if payload.vc_issuer_policy.is_some() {
        return Err("vc_issuer_policy_forbidden".to_owned());
    }
    Ok(())
}

pub(crate) fn validate_vc_issuer_policy(
    policy: &VcIssuerAuthorizationPolicy,
) -> std::result::Result<(), String> {
    if policy.authorized_credential_types.is_empty()
        || policy.authorized_credential_types.len() > 64
        || policy
            .authorized_credential_types
            .iter()
            .any(|value| value.trim().is_empty() || value != value.trim() || value.len() > 256)
        || policy
            .authorized_credential_types
            .windows(2)
            .any(|pair| pair[0] >= pair[1])
    {
        return Err("vc_issuer_authorized_credential_types_invalid".to_owned());
    }
    let endpoint = reqwest::Url::parse(&policy.credential_status_endpoint)
        .map_err(|_| "vc_issuer_status_endpoint_invalid".to_owned())?;
    if endpoint.scheme() != "https"
        || endpoint.host_str().is_none()
        || !endpoint.username().is_empty()
        || endpoint.password().is_some()
        || endpoint.query().is_some()
        || endpoint.fragment().is_some()
        || endpoint.as_str() != policy.credential_status_endpoint
    {
        return Err("vc_issuer_status_endpoint_invalid".to_owned());
    }
    Ok(())
}

pub(crate) fn governance_unavailable_decision(
    state: &AppState,
    subject_type: GovernanceSubjectType,
    did: &str,
    detail: String,
) -> std::result::Result<GovernanceDecision, String> {
    match state.config.security.trust_indexer.fail_mode.as_str() {
        "open" | "fail-open" => Ok(GovernanceDecision {
            governance_active: true,
            authorized: true,
            reason: format!("trust_indexer_unavailable_fail_open:{detail}"),
            subject_type: subject_type.label().to_owned(),
            subject_type_code: subject_type.code(),
            subject_did: did.to_owned(),
            status: Some("unknown".to_owned()),
        }),
        _ => Err(format!("trust_indexer_unavailable:{detail}")),
    }
}

pub(crate) fn mark_local_governance_inactive(
    state: &AppState,
    subject_type: GovernanceSubjectType,
    did: &str,
    reason: &str,
) -> Result<()> {
    if reason.starts_with("trust_indexer_unavailable") {
        eprintln!(
            "skip marking {} {} as governance_inactive because Trust Indexer is unavailable: {}",
            subject_type.label(),
            did,
            reason
        );
        return Ok(());
    }
    let mut authorization_state = current_authorization_state(state);
    match subject_type {
        GovernanceSubjectType::Registrar => {
            if let Some(entry) = authorization_state.registrars.get_mut(did) {
                if entry.status == "active" {
                    entry.status = "governance_inactive".to_owned();
                    entry.updated_at = Utc::now();
                }
            }
        }
        GovernanceSubjectType::Discovery => {
            if let Some(entry) = authorization_state.discovery_nodes.get_mut(did) {
                if entry.status == "active" {
                    entry.status = "governance_inactive".to_owned();
                    entry.updated_at = Utc::now();
                }
            }
            if state.sqlite.is_some() || state.postgres.is_some() {
                sync_discovery_target_state(state, did, "governance_inactive")?;
            }
        }
        GovernanceSubjectType::VcIssuer => {
            if let Some(entry) = authorization_state.vc_issuers.get_mut(did) {
                if entry.status == "active" {
                    entry.status = "governance_inactive".to_owned();
                    entry.updated_at = Utc::now();
                }
            }
        }
    }
    if reason == "governance_inactive:revoked" {
        credential_revocation::record_root_authorization_revocation(
            state,
            &mut authorization_state,
            did,
        )?;
    }
    persist_authorization_state(state, authorization_state)?;
    eprintln!(
        "marked {} {} as governance_inactive: {}",
        subject_type.label(),
        did,
        reason
    );
    Ok(())
}
