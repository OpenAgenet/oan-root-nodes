// Copyright (c) 2026 OpenAgenet contributors
//
// Initial author: JINLIANG XU
// Email: jlxufly@gmail.com

use super::*;

pub(crate) async fn refresh_root_authorization_vc(
    state: &AppState,
    subject_type: GovernanceSubjectType,
    did: &str,
    subject: &GovernanceSubjectRecord,
) -> Result<()> {
    let authorization_state = current_authorization_state(state);
    let (snapshot, endpoint) = match subject_type {
        GovernanceSubjectType::Registrar => authorization_state
            .registrars
            .get(did)
            .and_then(|entry| entry.did_document_snapshot.as_ref())
            .map(|document| (document, "OANRegistrarService")),
        GovernanceSubjectType::Discovery => authorization_state
            .discovery_nodes
            .get(did)
            .and_then(|entry| entry.did_document_snapshot.as_ref())
            .map(|document| (document, "OANDiscoveryService")),
        GovernanceSubjectType::VcIssuer => authorization_state
            .vc_issuers
            .get(did)
            .and_then(|entry| entry.did_document_snapshot.as_ref())
            .map(|document| (document, "OANVcIssuerService")),
    }
    .ok_or_else(|| anyhow!("governance_subject_snapshot_missing:{did}"))?;
    let endpoint = snapshot
        .service
        .iter()
        .find(|service| service.service_type == endpoint)
        .map(|service| service.service_endpoint.clone());
    let vc_issuer_policy = if subject_type == GovernanceSubjectType::VcIssuer {
        let entry = authorization_state
            .vc_issuers
            .get(did)
            .ok_or_else(|| anyhow!("governance_subject_snapshot_missing:{did}"))?;
        Some(VcIssuerAuthorizationPolicy {
            authorized_credential_types: entry.authorized_credential_types.clone(),
            credential_status_endpoint: entry
                .credential_status_endpoint
                .clone()
                .ok_or_else(|| anyhow!("vc_issuer_status_endpoint_missing:{did}"))?,
        })
    } else {
        None
    };
    validate_infrastructure_did_prefix(&state.root_did, subject_type, did)
        .map_err(|error| anyhow!("governance_snapshot_invalid:{error}"))?;
    validate_infrastructure_suffix_prefix_unique(state, subject_type, did)
        .map_err(|error| anyhow!("governance_snapshot_invalid:{error}"))?;
    if snapshot.id != did {
        return Err(anyhow!(
            "governance_snapshot_invalid:did_document_subject_mismatch"
        ));
    }
    let metadata = snapshot
        .oan_metadata
        .as_ref()
        .ok_or_else(|| anyhow!("governance_snapshot_invalid:missing_oan_metadata"))?;
    let expected_resource_type = match subject_type {
        GovernanceSubjectType::Registrar => ResourceType::RegistrarNode,
        GovernanceSubjectType::Discovery => ResourceType::DiscoveryNode,
        GovernanceSubjectType::VcIssuer => ResourceType::VcIssuerNode,
    };
    if metadata.subject_type != SubjectType::InfrastructureNode
        || metadata.resource_type != expected_resource_type
    {
        return Err(anyhow!("governance_snapshot_invalid:role_mismatch"));
    }
    let stable_hash = normalize_hash_claim(&subject.metadata_hash)
        .map_err(|error| anyhow!("governance_subject_metadata_hash_invalid:{did}:{error}"))?;
    let payload = InfrastructureAuthorizationVcIssuePayload {
        subject_did: did.to_owned(),
        role: subject_type.label().to_owned(),
        did_document: snapshot.clone(),
        did_document_stable_hash: stable_hash.clone(),
        authorized_domains: if matches!(
            subject_type,
            GovernanceSubjectType::Registrar | GovernanceSubjectType::Discovery
        ) {
            subject.authorized_domains.clone()
        } else {
            Vec::new()
        },
        endpoint,
        vc_issuer_policy,
        issuance: root_issue_control(state, did),
    };
    validate_governance_subject_binding(subject_type, &payload, &stable_hash, subject)
        .map_err(|error| anyhow!("governance_subject_binding_invalid:{did}:{error}"))?;
    let issuer_lease = acquire_credential_issuer_lease(state).await?;
    issue_root_authorization_credential(
        state,
        subject_type,
        &payload,
        &stable_hash,
        issuer_lease.as_ref(),
    )
    .await?;
    Ok(())
}

pub(crate) fn root_authorization_vc_path(did: &str) -> String {
    format!(
        "root-authorization-vcs/{}.json",
        did_to_file_name(did).trim_end_matches(".json")
    )
}

pub(crate) fn root_issue_control(state: &AppState, did: &str) -> CredentialIssueControl {
    let current_credential_id = current_authorization_state(state)
        .credential_issuance
        .get(did)
        .and_then(|issuance| issuance.ledger.current_credential_id.clone())
        .or_else(|| {
            state
                .data
                .read::<Value>(root_authorization_vc_path(did))
                .ok()
                .and_then(|credential| {
                    oan_credentials::validate_current_credential_structure(&credential)
                        .ok()
                        .and_then(|_| {
                            credential
                                .get("id")
                                .and_then(Value::as_str)
                                .map(str::to_owned)
                        })
                })
        });
    CredentialIssueControl {
        operation: if current_credential_id.is_some() {
            CredentialIssueOperation::Reissue
        } else {
            CredentialIssueOperation::InitialIssue
        },
        current_credential_id,
        idempotency_key: request_id("root-credential-issue"),
    }
}

pub(crate) async fn root_authorization_vc_is_valid(
    state: &AppState,
    subject_type: GovernanceSubjectType,
    did: &str,
    subject: &GovernanceSubjectRecord,
) -> bool {
    let credential: OanInfrastructureAuthorizationCredential =
        match state.data.read(root_authorization_vc_path(did)) {
            Ok(value) => value,
            Err(_) => return false,
        };
    let expected_role = subject_type.label();
    let expected_resource_type = format!("{expected_role}_node");
    let expected_domains: &[String] = if matches!(
        subject_type,
        GovernanceSubjectType::Registrar | GovernanceSubjectType::Discovery
    ) {
        &subject.authorized_domains
    } else {
        &[]
    };
    let Ok(root_document) = state.data.read::<DidDocument>("did-document.json") else {
        return false;
    };
    let credential_value = serde_json::to_value(&credential).unwrap_or_default();
    credential.issuer == state.root_did
        && credential.credential_subject.id == did
        && credential.credential_subject.role == expected_role
        && credential.credential_subject.resource_type == expected_resource_type
        && credential.credential_subject.authorized_domains == *expected_domains
        && credential.credential_subject.did_document_hash
            == normalize_chain_metadata_hash(&subject.metadata_hash)
        && validate_infrastructure_authorization_credential(&credential).is_ok()
        && verify_credential_data_integrity_with_did_document(&credential_value, &root_document)
            .is_ok()
}

pub(crate) fn credential_signing_method(state: &AppState) -> Result<String> {
    let document: DidDocument = state.data.read("did-document.json")?;
    let expected_multibase = match &state.credential_signing_key {
        CredentialSigningKey::Ed25519 => {
            ed25519_public_key_multibase(&state.signing_key.verifying_key())?
        }
        CredentialSigningKey::MlDsa44(key) => {
            key.public_key_multibase().map_err(|error| anyhow!(error))?
        }
    };
    document
        .verification_method
        .iter()
        .find(|method| {
            method.method_type == "Multikey"
                && method.controller == state.root_did
                && method.public_key_jwk.is_none()
                && method.public_key_multibase.as_deref() == Some(expected_multibase.as_str())
                && document
                    .assertion_method
                    .iter()
                    .any(|method_id| method_id == &method.id)
        })
        .map(|method| method.id.clone())
        .ok_or_else(|| anyhow!("root_credential_multikey_missing"))
}

pub(crate) async fn authorize_registrar(
    headers: HeaderMap,
    State(state): State<AppState>,
    Json(request): Json<RootAuthorizeRequest>,
) -> ApiResult<Value> {
    let _principal = require_admin(&headers, &state)?;
    let suite = request
        .did_document
        .verification_method
        .iter()
        .find(|method| {
            request
                .did_document
                .assertion_method
                .iter()
                .any(|id| id == &method.id)
        })
        .and_then(|method| method.crypto_suite())
        .unwrap_or(CryptoSuite::Ed25519Sha256Legacy);
    let did_document_hash =
        hash_json_with_suite(suite, &request.did_document).map_err(ApiError::internal)?;
    append_event(
        &state,
        BulletinEventType::RegistrarAuthorized,
        &request.target_did,
        json!({
            "targetRole": request.target_role,
            "didDocumentHash": did_document_hash,
        }),
    )
    .map_err(ApiError::internal)?;
    let authorized_domains = request
        .did_document
        .oan_metadata
        .as_ref()
        .map(|metadata| metadata.authorized_domains.clone())
        .unwrap_or_default();
    update_authorization_state(
        &state,
        &request.target_did,
        NodeAuthorizationState {
            status: "active".to_owned(),
            updated_at: Utc::now(),
            did_document_hash,
            did_document_snapshot: Some(request.did_document),
            authorized_domains,
            authorized_credential_types: Vec::new(),
            credential_status_endpoint: None,
            governance_policy_hash: None,
        },
        &request.target_role,
        None,
    )
    .map_err(ApiError::internal)?;
    Ok(Json(json!({"status": "ok"})))
}

pub(crate) async fn authorize_discovery(
    headers: HeaderMap,
    State(state): State<AppState>,
    Json(request): Json<RootAuthorizeRequest>,
) -> ApiResult<Value> {
    let _principal = require_admin(&headers, &state)?;
    let suite = request
        .did_document
        .verification_method
        .iter()
        .find(|method| {
            request
                .did_document
                .assertion_method
                .iter()
                .any(|id| id == &method.id)
        })
        .and_then(|method| method.crypto_suite())
        .unwrap_or(CryptoSuite::Ed25519Sha256Legacy);
    let did_document_hash =
        hash_json_with_suite(suite, &request.did_document).map_err(ApiError::internal)?;
    append_event(
        &state,
        BulletinEventType::DiscoveryNodeAuthorized,
        &request.target_did,
        json!({
            "targetRole": request.target_role,
            "didDocumentHash": did_document_hash,
        }),
    )
    .map_err(ApiError::internal)?;
    update_discovery_authorization_state(
        &state,
        &request.target_did,
        DiscoveryAuthorizationState {
            status: "active".to_owned(),
            updated_at: Utc::now(),
            did_document_hash,
            did_document_snapshot: Some(request.did_document),
            authorized_domains: vec!["*".to_owned()],
            tag_tree_version: state.tag_tree.version,
        },
    )
    .map_err(ApiError::internal)?;
    Ok(Json(json!({"status": "ok"})))
}

pub(crate) async fn issue_infrastructure_authorization_vc(
    State(state): State<AppState>,
    Json(request): Json<InfrastructureAuthorizationVcIssueRequest>,
) -> ApiResult<Value> {
    let issuer_lease = acquire_credential_issuer_lease(&state)
        .await
        .map_err(|_| ApiError::unavailable("credential_issuer_not_ready"))?;
    let subject_type =
        governance_subject_type_for_role(&request.payload.role).map_err(ApiError::bad_request)?;
    let did_document_stable_hash = normalize_hash_claim(&request.payload.did_document_stable_hash)
        .map_err(ApiError::bad_request)?;
    validate_authorization_vc_issue_request(
        &state,
        &request,
        subject_type,
        &did_document_stable_hash,
    )
    .await
    .map_err(ApiError::bad_request)?;
    let did_document_hash = did_document_hash_for_root(&state, &request.payload.did_document)
        .map_err(ApiError::internal)?;
    let _governance = ensure_governance_active(&state, subject_type, &request.payload.subject_did)
        .await
        .map_err(ApiError::forbidden)?;
    let governance_subject =
        fetch_governance_subject_record(&state, subject_type, &request.payload.subject_did)
            .await
            .map_err(ApiError::forbidden)?;
    validate_governance_subject_binding(
        subject_type,
        &request.payload,
        &did_document_stable_hash,
        &governance_subject,
    )
    .map_err(ApiError::forbidden)?;
    let _indexer_status = fetch_trust_indexer_status(&state)
        .await
        .map_err(ApiError::forbidden)?;
    let credential = issue_root_authorization_credential(
        &state,
        subject_type,
        &request.payload,
        &did_document_stable_hash,
        issuer_lease.as_ref(),
    )
    .await
    .map_err(ApiError::internal)?;

    match subject_type {
        GovernanceSubjectType::Registrar | GovernanceSubjectType::VcIssuer => {
            update_authorization_state(
                &state,
                &request.payload.subject_did,
                NodeAuthorizationState {
                    status: "active".to_owned(),
                    updated_at: Utc::now(),
                    did_document_hash: did_document_hash.clone(),
                    did_document_snapshot: Some(request.payload.did_document.clone()),
                    authorized_domains: if subject_type == GovernanceSubjectType::Registrar {
                        request.payload.authorized_domains.clone()
                    } else {
                        Vec::new()
                    },
                    authorized_credential_types: request
                        .payload
                        .vc_issuer_policy
                        .as_ref()
                        .map(|policy| policy.authorized_credential_types.clone())
                        .unwrap_or_default(),
                    credential_status_endpoint: request
                        .payload
                        .vc_issuer_policy
                        .as_ref()
                        .map(|policy| policy.credential_status_endpoint.clone()),
                    governance_policy_hash: (subject_type == GovernanceSubjectType::VcIssuer)
                        .then(|| normalize_chain_metadata_hash(&governance_subject.policy_hash)),
                },
                subject_type.label(),
                None,
            )
            .map_err(ApiError::internal)?;
        }
        GovernanceSubjectType::Discovery => {
            update_discovery_authorization_state(
                &state,
                &request.payload.subject_did,
                DiscoveryAuthorizationState {
                    status: "active".to_owned(),
                    updated_at: Utc::now(),
                    did_document_hash: did_document_hash.clone(),
                    did_document_snapshot: Some(request.payload.did_document.clone()),
                    authorized_domains: request.payload.authorized_domains.clone(),
                    tag_tree_version: state.tag_tree.version,
                },
            )
            .map_err(ApiError::internal)?;
        }
    }

    Ok(Json(json!({
        "status": "issued",
        "subjectDid": request.payload.subject_did,
        "role": subject_type.label(),
        "didDocumentHash": did_document_hash,
        "didDocumentStableHash": did_document_stable_hash,
        "credential": credential
    })))
}

pub(crate) async fn update_discovery_domains(
    headers: HeaderMap,
    State(state): State<AppState>,
    axum::extract::Path(did): axum::extract::Path<String>,
    Json(payload): Json<Value>,
) -> ApiResult<Value> {
    let _principal = require_admin(&headers, &state)?;
    let domains = payload["authorizedDomains"]
        .as_array()
        .cloned()
        .unwrap_or_default()
        .into_iter()
        .filter_map(|value| value.as_str().map(ToOwned::to_owned))
        .collect::<Vec<_>>();
    append_event(
        &state,
        BulletinEventType::DiscoveryNodeDomainsUpdated,
        &did,
        payload,
    )
    .map_err(ApiError::internal)?;
    let mut authorization_state = current_authorization_state(&state);
    if let Some(entry) = authorization_state.discovery_nodes.get_mut(&did) {
        entry.authorized_domains = domains;
        entry.tag_tree_version = state.tag_tree.version;
        entry.updated_at = Utc::now();
        persist_authorization_state(&state, authorization_state).map_err(ApiError::internal)?;
    }
    Ok(Json(json!({"status": "ok"})))
}

pub(crate) async fn revoke_node(
    headers: HeaderMap,
    State(state): State<AppState>,
    axum::extract::Path(did): axum::extract::Path<String>,
    Json(_payload): Json<Value>,
) -> ApiResult<Value> {
    let _principal = require_admin(&headers, &state)?;
    let _ = did;
    Err(ApiError {
        status: StatusCode::CONFLICT,
        message: "governance_confirmation_required".to_owned(),
    })
}

pub(crate) fn governance_subject_type_for_role(
    role: &str,
) -> std::result::Result<GovernanceSubjectType, String> {
    match role {
        "registrar" | "Registrar" | "Registrar Node" | "registrar-node" => {
            Ok(GovernanceSubjectType::Registrar)
        }
        "discovery" | "Discovery" | "Discovery Node" | "discovery-node" => {
            Ok(GovernanceSubjectType::Discovery)
        }
        "vc_issuer" | "vc-issuer" | "VC Issuer" | "third-party-vc-issuer" => {
            Ok(GovernanceSubjectType::VcIssuer)
        }
        _ => Err("unsupported_infrastructure_role".to_owned()),
    }
}

pub(crate) async fn validate_authorization_vc_issue_request(
    state: &AppState,
    request: &InfrastructureAuthorizationVcIssueRequest,
    subject_type: GovernanceSubjectType,
    did_document_stable_hash: &str,
) -> std::result::Result<(), String> {
    request.payload.issuance.validate()?;
    if request.payload.subject_did.trim().is_empty() {
        return Err("missing_subject_did".to_owned());
    }
    if !request.payload.subject_did.starts_with("did:oan:") {
        return Err("unsupported_subject_did_method".to_owned());
    }
    validate_infrastructure_did_prefix(
        &state.root_did,
        subject_type,
        &request.payload.subject_did,
    )?;
    validate_infrastructure_suffix_prefix_unique(
        state,
        subject_type,
        &request.payload.subject_did,
    )?;
    if request.payload.did_document.id != request.payload.subject_did {
        return Err("did_document_subject_mismatch".to_owned());
    }
    if did_document_stable_hash.trim().is_empty() {
        return Err("missing_did_document_stable_hash".to_owned());
    }
    validate_infrastructure_did_document_profile(&request.payload, subject_type)?;
    let policy = TrustedUpstreamPolicy {
        expected_purpose: PURPOSE_INFRASTRUCTURE_AUTHORIZATION_VC_ISSUE.to_owned(),
        expected_method: "POST".to_owned(),
        expected_path: PATH_ROOT_INFRASTRUCTURE_AUTHORIZATION_VCS_ISSUE.to_owned(),
        expected_audience: state.root_did.clone(),
        max_clock_skew_seconds: state
            .config
            .security
            .trusted_upstream
            .max_clock_skew_seconds,
        nonce_ttl_seconds: state.config.security.trusted_upstream.nonce_ttl_seconds,
        nonce_store_path: state.config.paths.request_nonce_file.clone(),
    };
    verify_trusted_upstream_envelope(
        state,
        &request.upstream_auth,
        &request.payload,
        &request.payload.subject_did,
        &request.payload.did_document,
        &policy,
    )
    .await
    .map_err(|err| err.to_string())?;
    if matches!(
        subject_type,
        GovernanceSubjectType::Registrar | GovernanceSubjectType::Discovery
    ) && request.payload.authorized_domains.is_empty()
    {
        return Err("infrastructure_authorized_domains_required".to_owned());
    }
    if subject_type == GovernanceSubjectType::VcIssuer
        && !request.payload.authorized_domains.is_empty()
    {
        return Err("vc_issuer_authorized_domains_forbidden".to_owned());
    }
    if subject_type == GovernanceSubjectType::VcIssuer {
        validate_vc_issuer_policy(
            request
                .payload
                .vc_issuer_policy
                .as_ref()
                .ok_or_else(|| "vc_issuer_policy_required".to_owned())?,
        )?;
    } else if request.payload.vc_issuer_policy.is_some() {
        return Err("vc_issuer_policy_forbidden".to_owned());
    }
    if let Some(claimed_hash) =
        did_document_chain_governance_stable_hash(&request.payload.did_document)
    {
        if claimed_hash != did_document_stable_hash {
            return Err("did_document_stable_hash_claim_mismatch".to_owned());
        }
    }
    Ok(())
}

pub(crate) fn normalize_hash_claim(value: &str) -> std::result::Result<String, String> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return Err("missing_did_document_stable_hash".to_owned());
    }
    let normalized = if trimmed.starts_with("sha256:") {
        trimmed.to_owned()
    } else {
        format!("sha256:{trimmed}")
    };
    let hex = normalized.trim_start_matches("sha256:");
    if hex.len() != 64 || !hex.chars().all(|ch| ch.is_ascii_hexdigit()) {
        return Err("invalid_did_document_stable_hash".to_owned());
    }
    Ok(normalized.to_ascii_lowercase())
}

pub(crate) fn normalize_chain_metadata_hash(value: &str) -> String {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    if trimmed.starts_with("sha256:") {
        trimmed.to_ascii_lowercase()
    } else {
        format!("sha256:{}", trimmed.to_ascii_lowercase())
    }
}

pub(crate) fn validate_infrastructure_did_prefix(
    root_did: &str,
    _subject_type: GovernanceSubjectType,
    did: &str,
) -> std::result::Result<(), String> {
    let root =
        oan_did_oan::DidOan::parse(root_did).map_err(|_| "root_did_format_mismatch".to_owned())?;
    let subject = oan_did_oan::DidOan::parse(did)
        .map_err(|_| "infrastructure_did_format_mismatch".to_owned())?;
    if subject.routing_code() != root.suffix_code().get(..5).unwrap_or_default() {
        return Err("infrastructure_routing_code_mismatch".to_owned());
    }
    Ok(())
}

pub(crate) fn validate_infrastructure_suffix_prefix_unique(
    state: &AppState,
    subject_type: GovernanceSubjectType,
    did: &str,
) -> std::result::Result<(), String> {
    let subject = oan_did_oan::DidOan::parse(did)
        .map_err(|_| "infrastructure_did_format_mismatch".to_owned())?;
    let prefix = subject.suffix_code().get(..5).unwrap_or_default();
    let authorization_state = state
        .authorization_state
        .lock()
        .map_err(|_| "authorization_state_unavailable".to_owned())?;
    let documents = match subject_type {
        GovernanceSubjectType::Registrar => authorization_state
            .registrars
            .values()
            .filter_map(|entry| {
                (entry.status == "active")
                    .then_some(entry.did_document_snapshot.as_ref())
                    .flatten()
            })
            .collect::<Vec<_>>(),
        GovernanceSubjectType::Discovery => authorization_state
            .discovery_nodes
            .values()
            .filter_map(|entry| {
                (entry.status == "active")
                    .then_some(entry.did_document_snapshot.as_ref())
                    .flatten()
            })
            .collect::<Vec<_>>(),
        GovernanceSubjectType::VcIssuer => authorization_state
            .vc_issuers
            .values()
            .filter_map(|entry| {
                (entry.status == "active")
                    .then_some(entry.did_document_snapshot.as_ref())
                    .flatten()
            })
            .collect::<Vec<_>>(),
    };
    for document in documents {
        if document.id != did
            && oan_did_oan::DidOan::parse(&document.id)
                .ok()
                .map(|value| value.suffix_code()[..5].to_owned())
                == Some(prefix.to_owned())
        {
            return Err("infrastructure_suffix_prefix_conflict".to_owned());
        }
    }
    Ok(())
}

pub(crate) fn validate_infrastructure_did_document_profile(
    payload: &InfrastructureAuthorizationVcIssuePayload,
    subject_type: GovernanceSubjectType,
) -> std::result::Result<(), String> {
    let did_document = &payload.did_document;
    if did_document.verification_method.is_empty() {
        return Err("did_document_verification_method_required".to_owned());
    }
    let key_id = format!("{}#key-1", payload.subject_did);
    if !did_document
        .verification_method
        .iter()
        .any(|method| method.id == key_id && method.controller == payload.subject_did)
    {
        return Err("did_document_primary_key_required".to_owned());
    }
    if !did_document.authentication.iter().any(|id| id == &key_id) {
        return Err("did_document_authentication_key_required".to_owned());
    }
    if !did_document.assertion_method.iter().any(|id| id == &key_id) {
        return Err("did_document_assertion_key_required".to_owned());
    }
    let metadata = did_document
        .oan_metadata
        .as_ref()
        .ok_or_else(|| "did_document_oan_metadata_required".to_owned())?;
    if metadata.subject_type != SubjectType::InfrastructureNode {
        return Err("did_document_infrastructure_metadata_required".to_owned());
    }
    let expected_resource_type = match subject_type {
        GovernanceSubjectType::Registrar => ResourceType::RegistrarNode,
        GovernanceSubjectType::Discovery => ResourceType::DiscoveryNode,
        GovernanceSubjectType::VcIssuer => ResourceType::VcIssuerNode,
    };
    if metadata.resource_type != expected_resource_type {
        return Err("did_document_infrastructure_role_mismatch".to_owned());
    }
    did_document
        .validate_infrastructure_profile(expected_resource_type.clone())
        .map_err(|_| "did_document_infrastructure_profile_invalid".to_owned())?;
    verify_did_document_for_wire_blocking(
        serde_json::to_value(did_document).map_err(|_| "did_document_proof_invalid".to_owned())?,
    )
    .map_err(|_| "did_document_proof_invalid".to_owned())?;
    let expected_service_type = match subject_type {
        GovernanceSubjectType::Registrar => "OANRegistrarService",
        GovernanceSubjectType::Discovery => "OANDiscoveryService",
        GovernanceSubjectType::VcIssuer => "OANVcIssuerService",
    };
    let service = did_document
        .service
        .iter()
        .find(|service| service.service_type == expected_service_type)
        .ok_or_else(|| "did_document_service_type_mismatch".to_owned())?;
    if let Some(endpoint) = payload.endpoint.as_deref() {
        if service.service_endpoint != endpoint {
            return Err("did_document_endpoint_mismatch".to_owned());
        }
    }
    if matches!(
        subject_type,
        GovernanceSubjectType::Registrar | GovernanceSubjectType::Discovery
    ) {
        let metadata_domains = metadata.authorized_domains.clone();
        let mut request_domains = payload.authorized_domains.clone();
        let mut metadata_domains_sorted = metadata_domains;
        request_domains.sort();
        metadata_domains_sorted.sort();
        if request_domains != metadata_domains_sorted {
            return Err("did_document_authorized_domains_mismatch".to_owned());
        }
    }
    Ok(())
}

pub(crate) fn did_document_hash_for_root(
    state: &AppState,
    did_document: &DidDocument,
) -> Result<String> {
    hash_json_with_suite(state.signing_key.crypto_suite(), did_document)
        .map(|hash| format_hash("sha256", &hash))
        .map_err(Into::into)
}


pub(crate) fn did_document_chain_governance_stable_hash(
    did_document: &DidDocument,
) -> Option<String> {
    did_document
        .oan_metadata
        .as_ref()
        .and_then(|metadata| metadata.extra.get("chainGovernance"))
        .and_then(|value| value.get("didDocumentStableHash"))
        .and_then(Value::as_str)
        .map(ToOwned::to_owned)
}

pub(crate) async fn root_credential_issuance_fact_digest(
    state: &AppState,
    subject_type: GovernanceSubjectType,
    payload: &InfrastructureAuthorizationVcIssuePayload,
    did_document_stable_hash: &str,
) -> Result<String> {
    if !state.config.security.trust_indexer.enabled {
        return Ok(did_document_stable_hash.to_owned());
    }
    let governance = ensure_governance_active(state, subject_type, &payload.subject_did)
        .await
        .map_err(|error| anyhow!(error))?;
    let subject = fetch_governance_subject_record(state, subject_type, &payload.subject_did)
        .await
        .map_err(|error| anyhow!(error))?;
    validate_governance_subject_binding(subject_type, payload, did_document_stable_hash, &subject)
        .map_err(|error| anyhow!(error))?;
    let indexer = fetch_trust_indexer_status(state)
        .await
        .map_err(|error| anyhow!(error))?;
    let facts = json!({
        "didDocumentStableHash": did_document_stable_hash,
        "governance": governance,
        "subject": subject,
        "indexer": indexer,
    });
    Ok(format!(
        "sha256:{}",
        hash_json_with_suite(state.signing_key.crypto_suite(), &facts)?
    ))
}

pub(crate) async fn issue_root_authorization_credential(
    state: &AppState,
    subject_type: GovernanceSubjectType,
    payload: &InfrastructureAuthorizationVcIssuePayload,
    did_document_stable_hash: &str,
    issuer_lease: Option<&CredentialIssuerLease>,
) -> Result<OanInfrastructureAuthorizationCredential> {
    let request_digest = format!(
        "sha256:{}",
        hash_json_with_suite(state.signing_key.crypto_suite(), payload)?
    );
    let operation = match payload.issuance.operation {
        CredentialIssueOperation::InitialIssue => "initial_issue",
        CredentialIssueOperation::Reissue => "reissue",
    };
    let scope = format!(
        "{}|{}|{}|{}|{}",
        state.root_did,
        payload.subject_did,
        payload.role,
        operation,
        payload.issuance.idempotency_key
    );
    {
        let _guard = ROOT_CREDENTIAL_ISSUANCE_LOCK.lock().await;
        let authorization_state = current_authorization_state(state);
        if let Some(issuance) = authorization_state
            .credential_issuance
            .get(&payload.subject_did)
        {
            if let Some(result) = issuance.ledger.idempotency.get(&scope) {
                if result.request_digest != request_digest {
                    return Err(anyhow!("credential_issue_idempotency_conflict"));
                }
                let stored = issuance
                    .responses
                    .get(&scope)
                    .cloned()
                    .ok_or_else(|| anyhow!("credential_issue_result_missing"))?;
                let credential: OanInfrastructureAuthorizationCredential =
                    serde_json::from_value(stored).map_err(anyhow::Error::from)?;
                state.data.write(
                    root_authorization_vc_path(&payload.subject_did),
                    &credential,
                )?;
                return Ok(credential);
            }
        }
    }
    let issuance_fact_digest = root_credential_issuance_fact_digest(
        state,
        subject_type,
        payload,
        did_document_stable_hash,
    )
    .await?;
    let (intent_id, credential_id, status_id, issued_at) = {
        let _guard = ROOT_CREDENTIAL_ISSUANCE_LOCK.lock().await;
        let mut authorization_state = current_authorization_state(state);
        let issuance = root_issuance_state(state, &mut authorization_state, &payload.subject_did)?;
        if let Some(result) = issuance.ledger.idempotency.get(&scope) {
            if result.request_digest != request_digest {
                return Err(anyhow!("credential_issue_idempotency_conflict"));
            }
            let stored = issuance
                .responses
                .get(&scope)
                .cloned()
                .ok_or_else(|| anyhow!("credential_issue_result_missing"))?;
            let credential: OanInfrastructureAuthorizationCredential =
                serde_json::from_value(stored).map_err(anyhow::Error::from)?;
            state.data.write(
                root_authorization_vc_path(&payload.subject_did),
                &credential,
            )?;
            return Ok(credential);
        }
        if let Some(intent) = issuance.ledger.intents.values().find(|intent| {
            intent.status == CredentialIssuanceIntentStatus::Preparing
                && intent.idempotency_scope == scope
        }) {
            if intent.request_digest != request_digest {
                return Err(anyhow!("credential_issue_idempotency_conflict"));
            }
            (
                intent.intent_id.clone(),
                intent.credential_id.clone(),
                intent.status_id.clone(),
                intent.created_at,
            )
        } else {
            if issuance
                .ledger
                .intents
                .values()
                .any(|intent| intent.status == CredentialIssuanceIntentStatus::Preparing)
            {
                return Err(anyhow!("credential_issue_in_progress"));
            }
            issuance
                .ledger
                .validate_operation(&payload.issuance)
                .map_err(|error| anyhow!(error))?;
            let intent_id = request_id("root-credential-issue-intent");
            let credential_id = format!("urn:uuid:{}", random_uuid_v4());
            let status_id = random_opaque_status_id();
            let issued_at = Utc::now();
            let generation = issuance.ledger.generation + 1;
            issuance.ledger.intents.insert(
                intent_id.clone(),
                CredentialIssuanceIntent {
                    intent_id: intent_id.clone(),
                    operation: payload.issuance.operation,
                    idempotency_scope: scope.clone(),
                    request_digest: request_digest.clone(),
                    fact_digest: issuance_fact_digest.clone(),
                    generation,
                    credential_id: credential_id.clone(),
                    status_id: status_id.clone(),
                    status: CredentialIssuanceIntentStatus::Preparing,
                    created_at: issued_at,
                    completed_at: None,
                },
            );
            assert_credential_issuer_lease(state, issuer_lease).await?;
            persist_authorization_state(state, authorization_state)?;
            (intent_id, credential_id, status_id, issued_at)
        }
    };

    let credential = build_infrastructure_authorization_credential(
        state,
        subject_type,
        payload,
        did_document_stable_hash,
        credential_id,
        status_id,
        issued_at,
    )
    .await?;
    let credential_value = serde_json::to_value(&credential)?;
    let credential_digest = format!(
        "sha256:{}",
        hash_json_with_suite(state.signing_key.crypto_suite(), &credential_value)?
    );
    let response_digest = credential_digest.clone();
    let current_fact_digest = root_credential_issuance_fact_digest(
        state,
        subject_type,
        payload,
        did_document_stable_hash,
    )
    .await;
    {
        let _guard = ROOT_CREDENTIAL_ISSUANCE_LOCK.lock().await;
        let mut authorization_state = current_authorization_state(state);
        let issuance = authorization_state
            .credential_issuance
            .get_mut(&payload.subject_did)
            .ok_or_else(|| anyhow!("credential_issue_intent_missing"))?;
        let intent = issuance
            .ledger
            .intents
            .get(&intent_id)
            .ok_or_else(|| anyhow!("credential_issue_intent_missing"))?;
        if current_fact_digest
            .as_ref()
            .map(|digest| digest != &intent.fact_digest)
            .unwrap_or(true)
        {
            if let Some(intent) = issuance.ledger.intents.get_mut(&intent_id) {
                intent.status = CredentialIssuanceIntentStatus::Stale;
            }
            persist_authorization_state(state, authorization_state)?;
            return Err(anyhow!(
                "credential_issue_intent_stale:{}",
                current_fact_digest
                    .err()
                    .map(|error| error.to_string())
                    .unwrap_or_else(|| "governance_facts_changed".to_owned())
            ));
        }
        issuance
            .ledger
            .complete(&intent_id, credential_digest, response_digest, Utc::now())
            .map_err(|error| anyhow!(error))?;
        issuance.responses.insert(scope, credential_value);
        assert_credential_issuer_lease(state, issuer_lease).await?;
        persist_authorization_state(state, authorization_state)?;
    }
    state.data.write(
        root_authorization_vc_path(&payload.subject_did),
        &credential,
    )?;
    Ok(credential)
}

pub(crate) fn root_issuance_state<'a>(
    state: &AppState,
    authorization_state: &'a mut AuthorizationState,
    subject_did: &str,
) -> Result<&'a mut RootCredentialIssuanceState> {
    if !authorization_state
        .credential_issuance
        .contains_key(subject_did)
    {
        let mut issuance = RootCredentialIssuanceState::default();
        if let Ok(credential) = state
            .data
            .read::<Value>(root_authorization_vc_path(subject_did))
        {
            if oan_credentials::validate_current_credential_structure(&credential).is_ok() {
                let credential_id = credential
                    .get("id")
                    .and_then(Value::as_str)
                    .ok_or_else(|| anyhow!("current_credential_id_missing"))?
                    .to_owned();
                let status_url = credential
                    .pointer("/credentialStatus/id")
                    .and_then(Value::as_str)
                    .ok_or_else(|| anyhow!("current_credential_status_missing"))?;
                let status_id = status_url
                    .trim_end_matches('/')
                    .split('/')
                    .nth_back(1)
                    .ok_or_else(|| anyhow!("current_credential_status_invalid"))?
                    .to_owned();
                let issued_at = credential
                    .get("validFrom")
                    .and_then(Value::as_str)
                    .and_then(|value| DateTime::parse_from_rfc3339(value).ok())
                    .map(|value| value.with_timezone(&Utc))
                    .ok_or_else(|| anyhow!("current_credential_valid_from_invalid"))?;
                let digest = format!(
                    "sha256:{}",
                    hash_json_with_suite(state.signing_key.crypto_suite(), &credential)?
                );
                issuance.ledger.generation = 1;
                issuance.ledger.current_credential_id = Some(credential_id.clone());
                issuance.ledger.credentials.insert(
                    credential_id.clone(),
                    CredentialGenerationRecord {
                        generation: 1,
                        credential_id,
                        status_id,
                        status: CredentialGenerationStatus::Active,
                        reason: None,
                        previous_credential_id: None,
                        replacement_credential_id: None,
                        issued_at,
                        status_updated_at: Some(issued_at),
                        credential_digest: digest,
                    },
                );
            }
        }
        authorization_state
            .credential_issuance
            .insert(subject_did.to_owned(), issuance);
    }
    authorization_state
        .credential_issuance
        .get_mut(subject_did)
        .ok_or_else(|| anyhow!("credential_issue_state_missing"))
}

pub(crate) async fn build_infrastructure_authorization_credential(
    state: &AppState,
    subject_type: GovernanceSubjectType,
    payload: &InfrastructureAuthorizationVcIssuePayload,
    did_document_stable_hash: &str,
    credential_id: String,
    status_id: String,
    issuance_date: DateTime<Utc>,
) -> Result<OanInfrastructureAuthorizationCredential> {
    let verification_method = credential_signing_method(state)?;
    let credential_status = CredentialStatusReference {
        id: format!(
            "{}/credentials/{}/status",
            state
                .config
                .server
                .endpoint
                .as_deref()
                .unwrap_or("http://127.0.0.1:8000"),
            status_id
        ),
        status_type: VC_INFRASTRUCTURE_AUTHORIZATION_STATUS.to_owned(),
        credential_id: Some(credential_id.clone()),
        subject_did: Some(payload.subject_did.clone()),
        issuer_did: Some(state.root_did.clone()),
        extra: Default::default(),
    };
    let vc_issuer_policy = if subject_type == GovernanceSubjectType::VcIssuer {
        Some(
            payload
                .vc_issuer_policy
                .as_ref()
                .ok_or_else(|| anyhow!("vc_issuer_policy_required"))?,
        )
    } else {
        None
    };
    let governance_policy_hash = vc_issuer_policy
        .map(|policy| {
            hash_json_with_suite(CryptoSuite::Ed25519Sha256, policy)
                .map(|value| format!("sha256:{value}"))
        })
        .transpose()?;
    let subject = InfrastructureAuthorizationCredentialSubject {
        id: payload.subject_did.clone(),
        role: subject_type.label().to_owned(),
        subject_type: "infrastructure_node".to_owned(),
        resource_type: format!("{}_node", subject_type.label()),
        endpoint: payload.endpoint.clone(),
        authorized_domains: payload.authorized_domains.clone(),
        did_document_hash: did_document_stable_hash.to_owned(),
        authorized_credential_types: vc_issuer_policy
            .map(|policy| policy.authorized_credential_types.clone()),
        credential_status_endpoint: vc_issuer_policy
            .map(|policy| policy.credential_status_endpoint.clone()),
        governance_policy_hash,
    };
    let cryptosuite = match &state.credential_signing_key {
        CredentialSigningKey::Ed25519 => "eddsa-jcs-2022",
        CredentialSigningKey::MlDsa44(_) => "mldsa44-jcs-2024",
    };
    let unsigned = OanInfrastructureAuthorizationCredential {
        context: OAN_VC_CONTEXTS
            .iter()
            .map(|value| (*value).to_owned())
            .collect(),
        id: credential_id,
        credential_type: vec![
            "VerifiableCredential".to_owned(),
            if subject_type == GovernanceSubjectType::VcIssuer {
                VC_ISSUER_AUTHORIZATION.to_owned()
            } else {
                VC_INFRASTRUCTURE_AUTHORIZATION.to_owned()
            },
        ],
        issuer: state.root_did.clone(),
        valid_from: issuance_date,
        valid_until: Some(issuance_date + chrono::Duration::days(365)),
        credential_subject: subject,
        credential_status: Some(credential_status),
        credential_schema: Some(CredentialSchemaReference {
            id: if subject_type == GovernanceSubjectType::VcIssuer {
                VC_ISSUER_AUTHORIZATION_SCHEMA.to_owned()
            } else {
                format!("https://www.openagenet.xyz/schemas/credentials/{VC_INFRASTRUCTURE_AUTHORIZATION}.json")
            },
            schema_type: "JsonSchema".to_owned(),
        }),
        proof: CredentialProof {
            context: OAN_VC_CONTEXTS.map(str::to_owned).to_vec(),
            proof_type: "DataIntegrityProof".to_owned(),
            cryptosuite: cryptosuite.to_owned(),
            created: issuance_date,
            proof_purpose: "assertionMethod".to_owned(),
            proof_value: "z".to_owned(),
            verification_method: verification_method.clone(),
        },
    };
    let mut payload_without_proof = serde_json::to_value(&unsigned)?;
    payload_without_proof
        .as_object_mut()
        .expect("credential serializes as object")
        .remove("proof");
    let proof =
        match &state.credential_signing_key {
            CredentialSigningKey::Ed25519 => sign_eddsa_jcs_credential(
                &payload_without_proof,
                verification_method,
                issuance_date,
                &state.signing_key,
            )?,
            CredentialSigningKey::MlDsa44(key) => serde_json::from_value(
                sign_mldsa44_jcs_credential(&payload_without_proof, issuance_date, key)?,
            )?,
        };
    let credential = OanInfrastructureAuthorizationCredential { proof, ..unsigned };
    validate_infrastructure_authorization_credential(&credential)
        .map_err(|error| anyhow!("invalid infrastructure authorization credential: {error}"))?;
    Ok(credential)
}

pub(crate) fn random_uuid_v4() -> String {
    use rand::RngCore;
    let mut bytes = [0u8; 16];
    rand::rngs::OsRng.fill_bytes(&mut bytes);
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
        bytes[8], bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15]
    )
}

pub(crate) fn random_opaque_status_id() -> String {
    use rand::RngCore;
    let mut bytes = [0u8; 16];
    rand::rngs::OsRng.fill_bytes(&mut bytes);
    bytes.iter().map(|value| format!("{value:02x}")).collect()
}
