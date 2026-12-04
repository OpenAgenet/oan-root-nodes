// Copyright (c) 2026 OpenAgenet contributors
//
// Initial author: JINLIANG XU
// Email: jlxufly@gmail.com

use super::super::*;
use super::{AdmissionPresentationSubmission, AdmissionStatus, PendingAdmission};

pub(crate) async fn create_infrastructure_admission_challenge(
    State(state): State<AppState>,
    Json(request): Json<InfrastructureAdmissionChallengeRequest>,
) -> ApiResult<Value> {
    request.validate_shape().map_err(ApiError::bad_request)?;
    ensure_infrastructure_subject_authorized(&state, &request.subject_did, request.role)?;
    verify_challenge_signature(&state, &request)?;
    if !request
        .supported_vp_profiles
        .iter()
        .any(|value| value == "oan-vp")
        || !request
            .supported_protocol_versions
            .iter()
            .any(|value| value == "1.0")
    {
        return Err(ApiError::bad_request("admission_protocol_unsupported"));
    }
    if let Some(existing) = state
        .infrastructure_admission
        .pending_for_idempotency(&request.subject_did, &request.idempotency_key)
        .await
    {
        if existing.request != request {
            return Err(ApiError::bad_request("admission_idempotency_conflict"));
        }
        return Ok(Json(json!({
            "requestId": existing.request.request_id,
            "signedPresentationRequest": existing.signed_request,
        })));
    }
    let runtime = state
        .admission_runtime_client
        .as_ref()
        .ok_or_else(|| ApiError {
            status: StatusCode::SERVICE_UNAVAILABLE,
            message: "admission_runtime_unavailable".to_owned(),
        })?;
    let runtime_capabilities = runtime
        .capabilities(&format!("admission-capabilities-{}", request.request_id))
        .await
        .map_err(|error| ApiError {
            status: StatusCode::SERVICE_UNAVAILABLE,
            message: error,
        })?;
    let vp_cryptosuite = select_admission_cryptosuite(
        &request.supported_cryptosuites,
        &runtime_capabilities.cryptosuites,
    )
    .ok_or_else(|| ApiError::bad_request("admission_protocol_unsupported"))?;
    let credential_cryptosuites =
        select_admission_credential_cryptosuites(&runtime_capabilities.cryptosuites);
    let challenge_digest = sha256_json_digest(&request).map_err(ApiError::internal)?;
    let role = admission_role_label(request.role);
    let (credential_type, required_claims) = admission_credential_requirement(request.role);
    let frame_request_id = format!("admission-request-{}", request.request_id);
    let presentation_target = format!(
        "{}/root/infrastructure/admission/presentations",
        state
            .config
            .server
            .endpoint
            .as_deref()
            .ok_or_else(|| ApiError::internal(anyhow!("root_endpoint_unavailable")))?
            .trim_end_matches('/')
    );
    let request_binding = admission_request_binding(
        &presentation_target,
        &state.root_did,
        &request,
        &challenge_digest,
        role,
        &vp_cryptosuite,
        &credential_cryptosuites,
    );
    let response = runtime
        .call(json!({
            "schemaVersion": "1",
            "requestId": frame_request_id,
            "operation": "presentation.request.create",
            "input": {
                "context": {
                    "identityRef": "root",
                    "peerDid": request.subject_did,
                    "purpose": "infrastructure-node-admission",
                    "protocol": "oan-infrastructure-admission",
                    "protocolVersion": "1.0",
                    "operation": "infrastructure.admission.establish",
                    "sessionId": request.request_id,
                },
                "requiredCredentials": [{
                    "type": credential_type,
                    "trustedIssuers": [state.root_did],
                    "requiredClaims": required_claims
                }],
                "requestBinding": request_binding,
                "lifetimeMs": 60_000,
                "idempotencyKey": request.idempotency_key,
                "policyVersion": "infrastructure-v1",
                "cryptosuite": vp_cryptosuite
            }
        }))
        .await
        .map_err(|error| ApiError {
            status: StatusCode::SERVICE_UNAVAILABLE,
            message: error,
        })?;
    if response.get("decision").and_then(Value::as_str) != Some("allow") {
        return Err(ApiError::forbidden(
            response
                .get("errorCode")
                .and_then(Value::as_str)
                .unwrap_or("admission_runtime_unavailable"),
        ));
    }
    let signed_request = response
        .get("result")
        .cloned()
        .ok_or_else(|| ApiError::internal(anyhow!("admission_runtime_result_invalid")))?;
    state
        .infrastructure_admission
        .put_pending(PendingAdmission {
            request: request.clone(),
            signed_request: signed_request.clone(),
        })
        .await
        .map_err(ApiError::bad_request)?;
    Ok(Json(json!({
        "requestId": request.request_id,
        "signedPresentationRequest": signed_request,
    })))
}

fn admission_request_binding(
    presentation_target: &str,
    root_did: &str,
    request: &InfrastructureAdmissionChallengeRequest,
    challenge_digest: &str,
    role: &str,
    vp_cryptosuite: &str,
    credential_cryptosuites: &[String],
) -> Value {
    json!({
        "httpMethod": "POST",
        "target": presentation_target,
        "contentType": "application/vp",
        "businessPayloadDigest": challenge_digest,
        "serviceRef": format!("{root_did}#admission"),
        "infrastructureAdmission": {
            "profile": "oan-infrastructure-admission-request-binding-v1",
            "instanceId": request.instance_id,
            "bootId": request.boot_id,
            "verificationMethodId": request.verification_method_id,
            "role": role,
            "challengeRequestDigest": challenge_digest,
            "vpCryptosuite": vp_cryptosuite,
            "credentialCryptosuites": credential_cryptosuites,
            "maxPresentationBytes": 16 * 1024 * 1024,
            "maxCredentials": 64
        }
    })
}

fn select_admission_cryptosuite(
    requested: &[String],
    runtime_supported: &[String],
) -> Option<String> {
    admission_cryptosuite_priority()
        .into_iter()
        .find(|suite| {
            requested.iter().any(|value| value == suite)
                && runtime_supported.iter().any(|value| value == suite)
        })
        .map(str::to_owned)
}

fn select_admission_credential_cryptosuites(runtime_supported: &[String]) -> Vec<String> {
    admission_cryptosuite_priority()
        .into_iter()
        .filter(|suite| runtime_supported.iter().any(|value| value == suite))
        .map(str::to_owned)
        .collect()
}

fn admission_cryptosuite_priority() -> [&'static str; 3] {
    [
        ADMISSION_EDDSA_CRYPTOSUITE,
        ADMISSION_SM2_CRYPTOSUITE,
        ADMISSION_MLDSA44_CRYPTOSUITE,
    ]
}

fn admission_credential_requirement(
    role: InfrastructureNodeRole,
) -> (&'static str, Vec<&'static str>) {
    let mut claims = vec![
        "/credentialSubject/id",
        "/credentialSubject/role",
        "/credentialSubject/endpoint",
        "/credentialSubject/didDocumentHash",
    ];
    if role == InfrastructureNodeRole::VcIssuer {
        claims.extend([
            "/credentialSubject/authorizedCredentialTypes",
            "/credentialSubject/credentialStatusEndpoint",
            "/credentialSubject/governancePolicyHash",
        ]);
        (VC_ISSUER_AUTHORIZATION, claims)
    } else {
        claims.push("/credentialSubject/authorizedDomains");
        (VC_INFRASTRUCTURE_AUTHORIZATION, claims)
    }
}

fn admission_role_label(role: InfrastructureNodeRole) -> &'static str {
    match role {
        InfrastructureNodeRole::Registrar => "registrar",
        InfrastructureNodeRole::Discovery => "discovery",
        InfrastructureNodeRole::VcIssuer => "vc_issuer",
    }
}

fn validate_vc_issuer_verified_scope(
    claims: &serde_json::Map<String, Value>,
    authorized_credential_types: &[String],
    credential_status_endpoint: Option<&str>,
    governance_policy_hash: Option<&str>,
) -> std::result::Result<(Vec<String>, String), ApiError> {
    let claim_types: Vec<String> = claims
        .get("authorizedCredentialTypes")
        .and_then(Value::as_array)
        .ok_or_else(|| ApiError::forbidden("admission_role_scope_mismatch"))?
        .iter()
        .map(|value| {
            value
                .as_str()
                .map(str::to_owned)
                .ok_or_else(|| ApiError::forbidden("admission_role_scope_mismatch"))
        })
        .collect::<std::result::Result<_, _>>()?;
    let claim_status_endpoint = claims
        .get("credentialStatusEndpoint")
        .and_then(Value::as_str)
        .ok_or_else(|| ApiError::forbidden("admission_role_scope_mismatch"))?
        .to_owned();
    let claim_policy_hash = claims
        .get("governancePolicyHash")
        .and_then(Value::as_str)
        .ok_or_else(|| ApiError::forbidden("admission_role_scope_mismatch"))?;
    if authorized_credential_types != claim_types
        || credential_status_endpoint != Some(claim_status_endpoint.as_str())
        || governance_policy_hash != Some(claim_policy_hash)
    {
        return Err(ApiError::forbidden("admission_role_scope_mismatch"));
    }
    Ok((claim_types, claim_status_endpoint))
}


pub(crate) async fn submit_infrastructure_admission_presentation(
    State(state): State<AppState>,
    Json(submission): Json<AdmissionPresentationSubmission>,
) -> ApiResult<Value> {
    let submission_digest = sha256_json_digest(&submission).map_err(ApiError::internal)?;
    if let Some(existing) = state
        .infrastructure_admission
        .completed(&submission.request_id)
        .await
    {
        if existing.submission_digest != submission_digest {
            return Err(ApiError::bad_request("admission_idempotency_conflict"));
        }
        return Ok(Json(
            serde_json::to_value(existing.session.grant).map_err(ApiError::internal)?,
        ));
    }
    let pending = state
        .infrastructure_admission
        .pending(&submission.request_id)
        .await
        .ok_or_else(|| ApiError::bad_request("admission_challenge_expired"))?;
    if pending
        .signed_request
        .pointer("/request/requestId")
        .and_then(Value::as_str)
        != Some(submission.presentation_request_id.as_str())
    {
        return Err(ApiError::bad_request("admission_request_malformed"));
    }
    let runtime = state
        .admission_runtime_client
        .as_ref()
        .ok_or_else(|| ApiError {
            status: StatusCode::SERVICE_UNAVAILABLE,
            message: "admission_runtime_unavailable".to_owned(),
        })?;
    let frame_request_id = format!("admission-verify-{}", submission.request_id);
    let response = runtime
        .call(json!({
            "schemaVersion": "1",
            "requestId": frame_request_id,
            "operation": "presentation.verify",
            "input": {
                "context": {
                    "identityRef": "root",
                    "peerDid": pending.request.subject_did,
                    "purpose": "infrastructure-node-admission",
                    "protocol": "oan-infrastructure-admission",
                    "protocolVersion": "1.0",
                    "operation": "infrastructure.admission.establish",
                    "sessionId": pending.request.request_id,
                },
                "presentation": submission.presentation,
                "presentationRequestId": submission.presentation_request_id,
            }
        }))
        .await
        .map_err(ApiError::forbidden)?;
    if response.get("decision").and_then(Value::as_str) != Some("allow") {
        return Err(ApiError::forbidden(
            response
                .get("errorCode")
                .and_then(Value::as_str)
                .unwrap_or("admission_vp_invalid"),
        ));
    }
    let verified_result = response
        .get("result")
        .cloned()
        .ok_or_else(|| ApiError::internal(anyhow!("admission_runtime_result_invalid")))?;
    let receipt_id = verified_result
        .get("receiptId")
        .and_then(Value::as_str)
        .ok_or_else(|| ApiError::forbidden("admission_runtime_result_invalid"))?
        .to_owned();
    let request_value = pending
        .signed_request
        .get("request")
        .ok_or_else(|| ApiError::bad_request("admission_request_malformed"))?;
    let request_digest = sha256_json_digest(request_value).map_err(ApiError::internal)?;
    let inspected = runtime
        .call(json!({
            "schemaVersion": "1",
            "requestId": format!("admission-receipt-{}", submission.request_id),
            "operation": "presentation.receipt.inspect",
            "input": {
                "context": {
                    "identityRef": "root",
                    "peerDid": pending.request.subject_did,
                    "purpose": "infrastructure-node-admission",
                    "protocol": "oan-infrastructure-admission",
                    "protocolVersion": "1.0",
                    "operation": "infrastructure.admission.establish",
                    "sessionId": pending.request.request_id,
                },
                "receiptId": receipt_id,
                "requestDigest": request_digest,
            }
        }))
        .await
        .map_err(ApiError::forbidden)?;
    if inspected.get("decision").and_then(Value::as_str) != Some("allow") {
        return Err(ApiError::forbidden("admission_runtime_result_invalid"));
    }
    let result = inspected
        .get("result")
        .ok_or_else(|| ApiError::forbidden("admission_runtime_result_invalid"))?;
    let claims = result
        .get("effectiveClaims")
        .and_then(Value::as_object)
        .ok_or_else(|| ApiError::forbidden("admission_credential_invalid"))?;
    if claims.get("subjectDid").and_then(Value::as_str)
        != Some(pending.request.subject_did.as_str())
    {
        return Err(ApiError::forbidden("admission_role_scope_mismatch"));
    }
    let expected_role = admission_role_label(pending.request.role);
    let endpoint_matches = claims
        .get("endpoint")
        .and_then(Value::as_str)
        .and_then(|value| normalize_https_endpoint(value).ok())
        == normalize_https_endpoint(&pending.request.endpoint).ok();
    if claims.get("role").and_then(Value::as_str) != Some(expected_role)
        || !endpoint_matches
        || claims.get("didDocumentStableHash").and_then(Value::as_str)
            != Some(pending.request.did_document_stable_hash.as_str())
    {
        return Err(ApiError::forbidden("admission_role_scope_mismatch"));
    }
    if result.get("receiptId").and_then(Value::as_str) != Some(receipt_id.as_str()) {
        return Err(ApiError::forbidden("admission_runtime_result_invalid"));
    }
    let expires_at = result
        .get("expiresAt")
        .and_then(Value::as_str)
        .ok_or_else(|| ApiError::forbidden("admission_runtime_result_invalid"))?
        .to_owned();
    let expires = DateTime::parse_from_rfc3339(&expires_at)
        .map_err(|_| ApiError::forbidden("admission_runtime_result_invalid"))?
        .with_timezone(&Utc);
    let issued = Utc::now();
    if expires <= issued + chrono::Duration::seconds(2) {
        return Err(ApiError::forbidden("admission_session_expired"));
    }
    let reauthenticate = issued + (expires - issued) / 2;
    let allowed_operations = match pending.request.role {
        InfrastructureNodeRole::Registrar => {
            vec![InfrastructureOperation::RootResourcesVerifyAndPublish]
        }
        InfrastructureNodeRole::Discovery => vec![
            InfrastructureOperation::DiscoveryResourcesSyncAuthorized,
            InfrastructureOperation::DiscoveryResourcesSyncConfirm,
        ],
        InfrastructureNodeRole::VcIssuer => vec![InfrastructureOperation::VcIssuerCredentialsIssue],
    };
    let authorized_domains: Vec<String> = claims
        .get("authorizedDomains")
        .and_then(Value::as_array)
        .map(|values| {
            values
                .iter()
                .filter_map(Value::as_str)
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default();
    let (authorized_credential_types, credential_status_endpoint) =
        if pending.request.role == InfrastructureNodeRole::VcIssuer {
            let authorization = state
                .authorization_state
                .lock()
                .map_err(|_| ApiError::forbidden("admission_state_unavailable"))?;
            let trusted = authorization
                .vc_issuers
                .get(&pending.request.subject_did)
                .ok_or_else(|| ApiError::forbidden("admission_governance_inactive"))?;
            let (claim_types, claim_status_endpoint) = validate_vc_issuer_verified_scope(
                claims,
                &trusted.authorized_credential_types,
                trusted.credential_status_endpoint.as_deref(),
                trusted.governance_policy_hash.as_deref(),
            )?;
            (Some(claim_types), Some(claim_status_endpoint))
        } else {
            if claims.get("authorizedCredentialTypes").is_some()
                || claims.get("credentialStatusEndpoint").is_some()
                || claims.get("governancePolicyHash").is_some()
            {
                return Err(ApiError::forbidden("admission_role_scope_mismatch"));
            }
            (None, None)
        };
    let presentation_digest = result
        .get("presentationDigest")
        .and_then(Value::as_str)
        .ok_or_else(|| ApiError::forbidden("admission_runtime_result_invalid"))?
        .to_owned();
    let computed_presentation_digest =
        sha256_json_digest(&submission.presentation).map_err(ApiError::internal)?;
    if computed_presentation_digest != presentation_digest {
        return Err(ApiError::forbidden("admission_runtime_result_invalid"));
    }
    let credential_digests: Vec<String> = submission
        .presentation
        .get("verifiableCredential")
        .and_then(Value::as_array)
        .ok_or_else(|| ApiError::forbidden("admission_credential_invalid"))?
        .iter()
        .map(|credential| sha256_json_digest(credential).map_err(ApiError::internal))
        .collect::<std::result::Result<_, _>>()?;
    if credential_digests.is_empty() {
        return Err(ApiError::forbidden("admission_credential_invalid"));
    }
    let mut grant_value = json!({
        "profile": INFRASTRUCTURE_ADMISSION_GRANT_PROFILE,
        "grantId": request_id("admission-grant"),
        "sessionId": request_id("admission-session"),
        "subjectDid": pending.request.subject_did,
        "role": pending.request.role,
        "instanceId": pending.request.instance_id,
        "bootId": pending.request.boot_id,
        "verificationMethodId": pending.request.verification_method_id,
        "allowedOperations": allowed_operations,
        "authorizedDomains": authorized_domains,
        "endpoint": pending.request.endpoint,
        "credentialDigests": credential_digests,
        "governanceVersion": claims.get("governanceVersion").and_then(Value::as_str).unwrap_or("current"),
        "policyVersion": "infrastructure-v1",
        "credentialPolicyVersion": if pending.request.role == InfrastructureNodeRole::VcIssuer {
            "vc-issuer-authorization-v1"
        } else {
            "infrastructure-authorization-v1"
        },
        "admissionEpoch": issued.timestamp_millis().max(0) as u64,
        "issuedAt": issued.to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
        "expiresAt": expires.to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
        "reauthenticateAfter": reauthenticate.to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
        "rootDid": state.root_did,
    });
    if let Some(values) = authorized_credential_types {
        grant_value["authorizedCredentialTypes"] = json!(values);
    }
    if let Some(value) = credential_status_endpoint {
        grant_value["credentialStatusEndpoint"] = json!(value);
    }
    let signature_input = canonical_json_value(&json!({
        "profile": "oan-infrastructure-admission-signature-v1",
        "document": grant_value,
    }));
    let proof_value = sign_bytes_multibase(&state.signing_key, signature_input.as_bytes())
        .map_err(ApiError::internal)?;
    grant_value["proof"] = serde_json::to_value(InfrastructureAdmissionProof {
        proof_type: "DataIntegrityProof".to_owned(),
        cryptosuite: match state.signing_key.crypto_suite() {
            CryptoSuite::Sm2Sm3 => "oan-sm2-sm3-jcs-2026".to_owned(),
            _ => "eddsa-jcs-2022".to_owned(),
        },
        verification_method: format!("{}#key-1", state.root_did),
        proof_purpose: "assertionMethod".to_owned(),
        proof_value,
    })
    .map_err(ApiError::internal)?;
    let grant: InfrastructureAdmissionGrant =
        serde_json::from_value(grant_value).map_err(ApiError::internal)?;
    grant
        .validate_shape()
        .map_err(|error| ApiError::internal(anyhow!(error)))?;
    let grant_digest = sha256_json_digest(&grant).map_err(ApiError::internal)?;
    let session = AdmissionSession {
        grant: grant.clone(),
        grant_digest,
        receipt_id,
        status: AdmissionStatus::Active,
    };
    state
        .infrastructure_admission
        .restore(session.clone())
        .await
        .map_err(|error| ApiError::internal(anyhow!(error)))?;
    state
        .infrastructure_admission
        .complete(&submission.request_id, submission_digest, session)
        .await;
    Ok(Json(
        serde_json::to_value(grant).map_err(ApiError::internal)?,
    ))
}

fn ensure_infrastructure_subject_authorized(
    state: &AppState,
    subject_did: &str,
    role: InfrastructureNodeRole,
) -> std::result::Result<(), ApiError> {
    let authorization = state
        .authorization_state
        .lock()
        .map_err(|_| ApiError::internal(anyhow!("authorization_state_unavailable")))?;
    let active = match role {
        InfrastructureNodeRole::Registrar => authorization
            .registrars
            .get(subject_did)
            .is_some_and(|entry| entry.status == "active"),
        InfrastructureNodeRole::Discovery => authorization
            .discovery_nodes
            .get(subject_did)
            .is_some_and(|entry| entry.status == "active"),
        InfrastructureNodeRole::VcIssuer => authorization
            .vc_issuers
            .get(subject_did)
            .is_some_and(|entry| entry.status == "active"),
    };
    if active {
        Ok(())
    } else {
        Err(ApiError::forbidden("admission_governance_inactive"))
    }
}

fn verify_challenge_signature(
    state: &AppState,
    request: &InfrastructureAdmissionChallengeRequest,
) -> std::result::Result<(), ApiError> {
    let document = {
        let authorization = state
            .authorization_state
            .lock()
            .map_err(|_| ApiError::internal(anyhow!("authorization_state_unavailable")))?;
        match request.role {
            InfrastructureNodeRole::Registrar => authorization
                .registrars
                .get(&request.subject_did)
                .and_then(|entry| entry.did_document_snapshot.clone()),
            InfrastructureNodeRole::Discovery => authorization
                .discovery_nodes
                .get(&request.subject_did)
                .and_then(|entry| entry.did_document_snapshot.clone()),
            InfrastructureNodeRole::VcIssuer => authorization
                .vc_issuers
                .get(&request.subject_did)
                .and_then(|entry| entry.did_document_snapshot.clone()),
        }
    }
    .ok_or_else(|| ApiError::forbidden("admission_node_signature_invalid"))?;
    let document_hash = sha256_json_digest(&document).map_err(ApiError::internal)?;
    if document.id != request.subject_did || document_hash != request.did_document_stable_hash {
        return Err(ApiError::forbidden("admission_node_signature_invalid"));
    }
    let method = find_relationship_method(
        &document,
        VerificationRelationship::Authentication,
        Some(&request.verification_method_id),
    )
    .map_err(|_| ApiError::forbidden("admission_node_signature_invalid"))?;
    let key = verifying_key_from_method(method)
        .map_err(|_| ApiError::forbidden("admission_node_signature_invalid"))?;
    let mut unsigned = serde_json::to_value(request)
        .map_err(|_| ApiError::bad_request("admission_request_malformed"))?;
    unsigned
        .as_object_mut()
        .ok_or_else(|| ApiError::bad_request("admission_request_malformed"))?
        .remove("proof");
    let input = canonical_json_value(&json!({
        "profile": "oan-infrastructure-admission-signature-v1",
        "document": unsigned,
    }));
    verify_bytes_multibase(&key, input.as_bytes(), &request.proof.proof_value)
        .map_err(|_| ApiError::forbidden("admission_node_signature_invalid"))
}

pub(crate) fn build_root_discovery_binding(
    state: &AppState,
    session: &AdmissionSession,
    notification: &Value,
) -> Result<InfrastructureAdmissionBinding> {
    let notification_digest = sha256_json_digest(notification)?;
    let verification_method_id = format!("{}#key-1", state.root_did);
    let mut value = json!({
        "profile": INFRASTRUCTURE_ADMISSION_BINDING_PROFILE,
        "sessionId": session.grant.session_id,
        "grantDigest": session.grant_digest,
        "upstreamEnvelopeDigest": notification_digest,
        "method": "POST",
        "path": "/discovery/resources/sync-authorized",
        "signedAt": Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
        "verificationMethodId": verification_method_id,
    });
    let bytes = canonical_json_value(&json!({
        "profile": "oan-infrastructure-admission-signature-v1",
        "document": value,
    }));
    value["proof"] = serde_json::to_value(InfrastructureAdmissionProof {
        proof_type: "DataIntegrityProof".to_owned(),
        cryptosuite: match state.signing_key.crypto_suite() {
            CryptoSuite::Sm2Sm3 => "oan-sm2-sm3-jcs-2026".to_owned(),
            _ => "eddsa-jcs-2022".to_owned(),
        },
        verification_method: verification_method_id,
        proof_purpose: "authentication".to_owned(),
        proof_value: sign_bytes_multibase(&state.signing_key, bytes.as_bytes())?,
    })?;
    let binding = serde_json::from_value::<InfrastructureAdmissionBinding>(value)?;
    binding
        .validate_shape(&state.root_did)
        .map_err(|error| anyhow!(error))?;
    Ok(binding)
}

pub(crate) fn verify_discovery_sync_confirmation(
    state: &AppState,
    session: &AdmissionSession,
    response: &Value,
) -> Result<()> {
    let epoch = response
        .get("admissionEpoch")
        .and_then(Value::as_u64)
        .ok_or_else(|| anyhow!("admission_binding_invalid"))?;
    let binding: InfrastructureAdmissionBinding = serde_json::from_value(
        response
            .get("admissionConfirmation")
            .cloned()
            .ok_or_else(|| anyhow!("admission_binding_invalid"))?,
    )?;
    if epoch != session.grant.admission_epoch
        || binding.session_id != session.grant.session_id
        || binding.grant_digest != session.grant_digest
        || binding.method != "POST"
        || binding.path != "/discovery/resources/sync-confirm"
        || !session
            .grant
            .allowed_operations
            .contains(&InfrastructureOperation::DiscoveryResourcesSyncConfirm)
    {
        return Err(anyhow!("admission_binding_invalid"));
    }
    binding
        .validate_shape(&session.grant.subject_did)
        .map_err(|error| anyhow!(error))?;
    let signed_at = DateTime::parse_from_rfc3339(&binding.signed_at)?.with_timezone(&Utc);
    if (Utc::now() - signed_at).num_seconds().abs()
        > state
            .config
            .security
            .trusted_upstream
            .max_clock_skew_seconds
            .max(0)
    {
        return Err(anyhow!("admission_binding_invalid"));
    }
    let mut unsigned_response = response.clone();
    let object = unsigned_response
        .as_object_mut()
        .ok_or_else(|| anyhow!("admission_binding_invalid"))?;
    object.remove("admissionEpoch");
    object.remove("admissionConfirmation");
    let digest = sha256_json_digest(&unsigned_response)?;
    if digest != binding.upstream_envelope_digest {
        return Err(anyhow!("admission_binding_invalid"));
    }
    let document = state
        .authorization_state
        .lock()
        .map_err(|_| anyhow!("authorization_state_unavailable"))?
        .discovery_nodes
        .get(&session.grant.subject_did)
        .and_then(|entry| entry.did_document_snapshot.clone())
        .ok_or_else(|| anyhow!("admission_node_signature_invalid"))?;
    let method = find_relationship_method(
        &document,
        VerificationRelationship::Authentication,
        Some(&binding.verification_method_id),
    )
    .map_err(|_| anyhow!("admission_node_signature_invalid"))?;
    let key = verifying_key_from_method(method)
        .map_err(|_| anyhow!("admission_node_signature_invalid"))?;
    let mut unsigned_binding = serde_json::to_value(&binding)?;
    unsigned_binding
        .as_object_mut()
        .ok_or_else(|| anyhow!("admission_binding_invalid"))?
        .remove("proof");
    let bytes = canonical_json_value(&json!({
        "profile": "oan-infrastructure-admission-signature-v1",
        "document": unsigned_binding,
    }));
    verify_bytes_multibase(&key, bytes.as_bytes(), &binding.proof.proof_value)
        .map_err(|_| anyhow!("admission_node_signature_invalid"))?;
    Ok(())
}

fn sha256_json_digest<T: Serialize>(value: &T) -> Result<String> {
    Ok(format!(
        "sha256:{}",
        hash_json_with_suite(CryptoSuite::Ed25519Sha256, value)?
    ))
}
