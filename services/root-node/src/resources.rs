// Copyright (c) 2026 OpenAgenet contributors
//
// Initial author: JINLIANG XU
// Email: jlxufly@gmail.com

use super::*;


pub(super) async fn verify_resource_and_publish_raw(
    State(state): State<AppState>,
    Json(payload): Json<Value>,
) -> ApiResult<Value> {
    let raw_did_document = payload
        .get("didDocumentRaw")
        .cloned()
        .or_else(|| payload.pointer("/submission/didDocument").cloned())
        .ok_or_else(|| ApiError::bad_request("did_document_missing"))?;
    let verified_did_document = verify_resource_did_document_for_wire(raw_did_document).await?;
    let request: ResourceVerifyAndPublishRequest = serde_json::from_value(payload)
        .map_err(|error| ApiError::bad_request(error.to_string()))?;
    verify_resource_and_publish_with_raw_document(state, request, verified_did_document).await
}

pub(super) async fn verify_resource_did_document_for_wire(
    raw_did_document: Value,
) -> std::result::Result<VerifiedWireDidDocument, ApiError> {
    verify_did_document_proof_compatible_value_isolated(raw_did_document)
        .await
        .map_err(|error| ApiError::bad_request(error.to_string()))
}

pub(super) fn verify_did_document_for_wire_blocking(
    raw_did_document: Value,
) -> std::result::Result<(), ApiError> {
    match verify_did_document_proof_standard_value_blocking(raw_did_document.clone()) {
        Ok(()) => Ok(()),
        Err(standard_error) => {
            let did_document: DidDocument = serde_json::from_value(raw_did_document)
                .map_err(|error| ApiError::bad_request(error.to_string()))?;
            verify_did_document_proof(&did_document).map_err(|fallback_error| {
                ApiError::bad_request(format!(
                    "did_document_proof_invalid: {standard_error}; fallback: {fallback_error}"
                ))
            })
        }
    }
}

pub(super) async fn verify_resource_and_publish_with_raw_document(
    state: AppState,
    request: ResourceVerifyAndPublishRequest,
    verified_did_document: VerifiedWireDidDocument,
) -> ApiResult<Value> {
    ensure_controller_continuity_ready(&state)
        .await
        .map_err(ApiError::busy)?;
    let raw_did_document = verified_did_document.into_value();
    let admission_started = Instant::now();
    let _admission_permit = tokio::time::timeout(
        TokioDuration::from_secs(state.config.security.workers.http_timeout_seconds.max(1)),
        state.admission_semaphore.clone().acquire_owned(),
    )
    .await
    .map_err(|_| {
        record_admission_busy(&state, admission_started.elapsed().as_millis());
        ApiError::busy("root_admission_busy")
    })?
    .map_err(ApiError::internal)?;
    record_admission_accepted(&state, admission_started.elapsed().as_millis());
    verify_resource_request_with_nonce_store(&state, &request)
        .await
        .map_err(ApiError::bad_request)?;
    ensure_governance_active(
        &state,
        GovernanceSubjectType::Registrar,
        &request.registrar_did,
    )
    .await
    .map_err(ApiError::forbidden)?;
    let registrar_entry = load_authorized_registrar_entry(&state, &request.registrar_did)
        .map_err(ApiError::forbidden)?;

    let mut metadata = build_resource_metadata(&request.submission)
        .map_err(|err| ApiError::bad_request(err.to_string()))?;
    validate_resource_authorized_domains(
        &metadata.authorized_domains,
        &registrar_entry.authorized_domains,
    )
    .map_err(ApiError::bad_request)?;
    let root_suite = state.signing_key.crypto_suite();
    let did_document_hash =
        hash_json_with_suite(root_suite.clone(), &request.submission.did_document)
            .map(|hash| format_hash(&request.submission.hash_algorithm, &hash))
            .map_err(ApiError::internal)?;
    metadata.metadata_hash.clear();
    metadata.package_hash.clear();
    let metadata_hash = hash_resource_metadata_with_suite(root_suite.clone(), &metadata)
        .map(|hash| format_hash(&request.submission.hash_algorithm, &hash))
        .map_err(ApiError::internal)?;
    if did_document_hash != request.submission.did_document_hash {
        return Err(ApiError::bad_request("did_document_hash_mismatch"));
    }
    if metadata_hash != request.submission.metadata_hash {
        return Err(ApiError::bad_request("metadata_hash_mismatch"));
    }
    metadata.metadata_hash = metadata_hash.clone();
    metadata.package_hash = request.submission.package_hash.clone();
    let package_hash = hash_json_with_suite(
        root_suite.clone(),
        &json!({
            "packageVersion": request.submission.package_version,
            "resourceDid": request.submission.resource_did,
            "resourceType": request.submission.resource_type,
            "didDocumentHash": request.submission.did_document_hash,
            "metadataHash": request.submission.metadata_hash,
            "hashAlgorithm": request.submission.hash_algorithm,
        }),
    )
    .map(|hash| format_hash(&request.submission.hash_algorithm, &hash))
    .map_err(ApiError::internal)?;
    if package_hash != request.submission.package_hash {
        return Err(ApiError::bad_request("package_hash_mismatch"));
    }

    let current =
        repository::current_accepted_resource_state_impl(&state, &request.submission.resource_did)
            .await
            .map_err(|error| ApiError::bad_request(error.to_string()))?;
    if let Some(current) = current.as_ref() {
        if current.current_version == request.submission.package_version {
            if current.did_document_hash == request.submission.did_document_hash
                && current.metadata_hash == request.submission.metadata_hash
                && current.package.package_hash == request.submission.package_hash
            {
                return Ok(resource_accepted_response(&current.package));
            }
            return Err(ApiError::conflict("resource_version_conflict"));
        }
    }
    if current.is_some() && state.sqlite.is_none() && state.postgres.is_none() {
        return Err(ApiError::internal(anyhow!(
            "resource_update_requires_transactional_storage"
        )));
    }
    let package_info = request
        .submission
        .did_document
        .oan_metadata
        .as_ref()
        .and_then(|metadata| metadata.package_info.as_ref())
        .ok_or_else(|| ApiError::bad_request("package_info_required"))?;
    match current.as_ref() {
        None if package_info.previous_version.is_some() => {
            return Err(ApiError::conflict("resource_previous_state_conflict"));
        }
        Some(current)
            if package_info.previous_version.as_deref()
                != Some(current.current_version.as_str()) =>
        {
            return Err(ApiError::conflict("resource_previous_state_conflict"));
        }
        _ => {}
    }
    let transition = verify_resource_transition_authorization(&state, &request, current)
        .await
        .map_err(ApiError::bad_request)?;

    let package_claims = ResourcePackageClaims {
        resource_did: request.submission.resource_did.clone(),
        resource_type: request.submission.resource_type.clone(),
        version: request.submission.package_version.clone(),
        did_document_hash: request.submission.did_document_hash.clone(),
        metadata_hash: request.submission.metadata_hash.clone(),
        package_hash: request.submission.package_hash.clone(),
        hash_algorithm: request.submission.hash_algorithm.clone(),
        lifecycle_state: metadata.lifecycle_state.clone(),
        authorized_domains: metadata.authorized_domains.clone(),
        bulletin_ref: None,
    };
    let claims_value = serde_json::to_value(&package_claims).map_err(ApiError::internal)?;
    let package = ResourcePackage {
        package_version: request.submission.package_version.clone(),
        resource_did: request.submission.resource_did.clone(),
        resource_type: request.submission.resource_type.clone(),
        did_document: request.submission.did_document.clone(),
        did_document_raw: Some(raw_did_document.clone()),
        did_document_hash: request.submission.did_document_hash.clone(),
        metadata_hash: request.submission.metadata_hash.clone(),
        package_hash: request.submission.package_hash.clone(),
        hash_algorithm: request.submission.hash_algorithm.clone(),
        metadata,
        root_proof: RootProof {
            root_did: state.root_did.clone(),
            bulletin_event_hash: None,
            signature: None,
            package_claims: Some(claims_value.clone()),
            proof: Some(
                build_data_integrity_proof(
                    &claims_value,
                    format!("{}#key-1", state.root_did),
                    format!("{}#key-1", state.root_did),
                    &state.signing_key,
                )
                .map_err(ApiError::internal)?,
            ),
            crypto_suite: Some(state.signing_key.crypto_suite()),
            hash_algorithm: Some(state.signing_key.crypto_suite().hash_algorithm().to_owned()),
        },
        created_at: Utc::now(),
    };
    package
        .verify_resource_type_consistency()
        .and_then(|_| package.verify_metadata_consistency())
        .and_then(|_| package.verify_root_claim_binding())
        .map_err(|err| ApiError::bad_request(err.to_string()))?;

    archive_resource_verified(&state, &package).map_err(ApiError::internal)?;
    persist_resource_transition(&state, &package, &transition)
        .await
        .map_err(map_resource_acceptance_error)?;

    Ok(resource_accepted_response(&package))
}

pub(super) fn resource_accepted_response(package: &ResourcePackage) -> Json<Value> {
    Json(json!({
        "status": "resource-verified-and-queued",
        "resourceDid": package.resource_did,
        "resourceType": package.resource_type,
        "packageVersion": package.package_version,
        "didDocumentHash": package.did_document_hash,
        "metadataHash": package.metadata_hash,
        "packageHash": package.package_hash,
        "lifecycleState": package.metadata.lifecycle_state,
        "cdnDispatchStatus": "queued"
    }))
}

pub(super) fn map_resource_acceptance_error(error: anyhow::Error) -> ApiError {
    let message = error.to_string();
    match message.as_str() {
        "resource_previous_state_conflict"
        | "controller_state_changed"
        | "resource_version_conflict"
        | "proof_nonce_replayed" => ApiError::conflict(message),
        _ => ApiError::internal(error),
    }
}

pub(super) async fn ensure_controller_continuity_ready(
    state: &AppState,
) -> std::result::Result<(), String> {
    let status = if let Some(sqlite) = &state.sqlite {
        sqlx::query_scalar::<_, String>(&format!(
            "SELECT status FROM {ROOT_CONTINUITY_MIGRATION_TABLE} WHERE name = ?"
        ))
        .bind(ROOT_CONTINUITY_MIGRATION_NAME)
        .fetch_optional(sqlite.pool())
        .await
        .map_err(|error| error.to_string())?
    } else if let Some(postgres) = &state.postgres {
        sqlx::query_scalar::<_, String>(&format!(
            "SELECT status FROM {ROOT_CONTINUITY_MIGRATION_TABLE} WHERE name = $1"
        ))
        .bind(ROOT_CONTINUITY_MIGRATION_NAME)
        .fetch_optional(postgres.pool())
        .await
        .map_err(|error| error.to_string())?
    } else {
        Some("ready".to_owned())
    };
    if status.as_deref() == Some("ready") {
        Ok(())
    } else {
        Err("controller_continuity_migration_not_ready".to_owned())
    }
}

pub(super) async fn api_resource_versions(
    State(state): State<AppState>,
    AxumPath(did): AxumPath<String>,
    Query(query): Query<ResourceVersionsQuery>,
) -> ApiResult<Value> {
    let limit = query.limit.unwrap_or(ROOT_DEFAULT_PAGE_SIZE);
    if limit == 0 || limit > ROOT_MAX_PAGE_SIZE {
        return Err(ApiError::bad_request(
            "invalid_resource_versions_page_limit",
        ));
    }
    if state.sqlite.is_some() || state.postgres.is_some() {
        let page =
            repository::resource_versions_impl(&state, &did, query.after_version.as_deref(), limit)
                .await
                .map_err(ApiError::internal)?;
        return Ok(Json(json!({
            "did": did,
            "items": page.items,
            "count": page.items.len(),
            "nextVersion": page.next_version,
            "hasMore": page.has_more
        })));
    }
    let prefix = format!(
        "archive/{}",
        did_to_file_name(&did).trim_end_matches(".json")
    );
    let index = state
        .data
        .read::<Value>(format!("{prefix}/index.json"))
        .ok()
        .and_then(|value| value.as_array().cloned())
        .unwrap_or_default();
    let mut items = index;
    if let Some(after_version) = query.after_version.as_deref() {
        items.retain(|item| {
            item.get("packageVersion")
                .and_then(Value::as_str)
                .is_some_and(|version| version > after_version)
        });
    }
    let has_more = items.len() > limit as usize;
    items.truncate(limit as usize);
    let next_version = if has_more {
        items
            .last()
            .and_then(|item| item.get("packageVersion"))
            .cloned()
    } else {
        None
    };
    Ok(Json(json!({
        "did": did,
        "items": items,
        "count": items.len(),
        "nextVersion": next_version,
        "hasMore": has_more
    })))
}

pub(super) async fn api_resource_version_detail(
    State(state): State<AppState>,
    AxumPath((did, version)): AxumPath<(String, String)>,
) -> ApiResult<Value> {
    if state.sqlite.is_some() || state.postgres.is_some() {
        let row = repository::resource_version_detail_impl(&state, &did, &version)
            .await
            .map_err(ApiError::internal)?;
        let Some((package, accepted_at)) = row else {
            return Ok(Json(json!({
                "did": did,
                "version": version,
                "didDocument": Value::Null,
                "metadata": Value::Null,
                "package": Value::Null
            })));
        };
        return Ok(Json(json!({
            "did": did,
            "version": version,
            "acceptedAt": accepted_at,
            "didDocument": package.did_document,
            "metadata": package.metadata,
            "package": package
        })));
    }
    let prefix = format!(
        "resources/{}/{}",
        did_to_file_name(&did).trim_end_matches(".json"),
        version
    );
    let did_document: Option<DidDocument> =
        state.data.read(format!("{prefix}/did-document.json")).ok();
    let metadata: Option<ResourceMetadata> =
        state.data.read(format!("{prefix}/metadata.json")).ok();
    let package: Option<ResourcePackage> = state
        .data
        .read(format!("{prefix}/resource-package.json"))
        .ok();
    Ok(Json(json!({
        "did": did,
        "version": version,
        "didDocument": did_document,
        "metadata": metadata,
        "package": package
    })))
}

pub(super) fn validate_authorized_domain_list(
    domains: &[String],
) -> std::result::Result<(), String> {
    if domains.iter().any(|domain| domain == "*") {
        return if domains.len() == 1 {
            Ok(())
        } else {
            Err("invalid_authorized_domains".to_owned())
        };
    }
    for domain in domains {
        if domain.trim().is_empty()
            || domain != domain.trim()
            || domain.contains("..")
            || domain.starts_with('.')
            || domain.ends_with('.')
        {
            return Err("invalid_authorized_domains".to_owned());
        }
    }
    if domains.windows(2).any(|pair| pair[0] >= pair[1]) {
        return Err("invalid_authorized_domains".to_owned());
    }
    Ok(())
}

pub(super) fn authorized_domain_covers(granted: &str, requested: &str) -> bool {
    granted == requested
        || requested
            .strip_prefix(granted)
            .is_some_and(|suffix| suffix.starts_with('.'))
}

pub(super) fn authorized_domains_cover(granted: &[String], requested: &[String]) -> bool {
    if requested.is_empty() {
        return true;
    }
    if granted.iter().any(|domain| domain == "*") {
        return true;
    }
    if granted.is_empty() {
        return false;
    }
    requested.iter().all(|requested_domain| {
        granted
            .iter()
            .any(|granted_domain| authorized_domain_covers(granted_domain, requested_domain))
    })
}

pub(super) fn validate_resource_authorized_domains(
    resource_domains: &[String],
    registrar_domains: &[String],
) -> std::result::Result<(), String> {
    if resource_domains.is_empty() {
        return Err("resource_domains_required".to_owned());
    }
    validate_authorized_domain_list(resource_domains)?;
    validate_authorized_domain_list(registrar_domains)?;
    if !authorized_domains_cover(registrar_domains, resource_domains) {
        return Err("unauthorized_domains".to_owned());
    }
    Ok(())
}

pub(super) async fn api_resource_detail(
    State(state): State<AppState>,
    AxumPath(did): AxumPath<String>,
) -> ApiResult<Value> {
    if state.sqlite.is_some() || state.postgres.is_some() {
        let package = repository::latest_resource_detail_impl(&state, &did)
            .await
            .map_err(ApiError::internal)?;
        return Ok(Json(json!({ "resourceDid": did, "package": package })));
    }
    let package: Option<ResourcePackage> = state
        .data
        .read(format!("resource-packages/{}", did_to_file_name(&did)))
        .ok();
    Ok(Json(json!({ "resourceDid": did, "package": package })))
}


pub(super) fn load_verified_authority_bindings(
    state: &AppState,
) -> Result<BTreeMap<String, VerifiedAuthorityBinding>> {
    Ok(state
        .data
        .read("authority-bindings/verified-controller-bindings.json")
        .unwrap_or_default())
}

pub(super) async fn verify_resource_request_with_nonce_store(
    state: &AppState,
    request: &ResourceVerifyAndPublishRequest,
) -> std::result::Result<(), String> {
    let registrar_document = load_authorized_registrar_document(state, &request.registrar_did)
        .map_err(|_| "registrar_not_authorized".to_owned())?;
    let policy = trusted_upstream_policy(state, PATH_ROOT_RESOURCES_VERIFY_AND_PUBLISH);
    verify_trusted_upstream_envelope(
        state,
        &request.upstream_auth,
        &request.submission,
        &request.registrar_did,
        &registrar_document,
        &policy,
    )
    .await
    .map_err(|err| err.to_string())?;
    let admission_mode = state
        .config
        .security
        .infrastructure_admission
        .mode
        .parse::<AdmissionMode>()?;
    let upstream_envelope_digest = format!(
        "sha256:{}",
        hash_json_with_suite(CryptoSuite::Ed25519Sha256, &request.upstream_auth)
            .map_err(|error| error.to_string())?
    );
    if admission_mode != AdmissionMode::Disabled {
        if let Some(binding) = request.admission_binding.as_ref() {
            let proof_result = (|| {
                let method = find_relationship_method(
                    &registrar_document,
                    VerificationRelationship::Authentication,
                    Some(&binding.verification_method_id),
                )
                .map_err(|_| "admission_binding_invalid".to_owned())?;
                let verifying_key = verifying_key_from_method(method)
                    .map_err(|_| "admission_binding_invalid".to_owned())?;
                let mut unsigned = serde_json::to_value(binding)
                    .map_err(|_| "admission_binding_invalid".to_owned())?;
                unsigned
                    .as_object_mut()
                    .ok_or_else(|| "admission_binding_invalid".to_owned())?
                    .remove("proof");
                let input = canonical_json_value(&json!({
                    "profile": "oan-infrastructure-admission-signature-v1",
                    "document": unsigned,
                }));
                verify_bytes_multibase(&verifying_key, input.as_bytes(), &binding.proof.proof_value)
                    .map_err(|_| "admission_binding_invalid".to_owned())
            })();
            if admission_mode != AdmissionMode::Observe {
                proof_result?;
            }
        }
    }
    verify_business_binding(
        &state.infrastructure_admission,
        admission_mode,
        request.admission_binding.as_ref(),
        &request.registrar_did,
        &upstream_envelope_digest,
        state
            .config
            .security
            .infrastructure_admission
            .optional_legacy_subjects
            .contains(&request.registrar_did),
        state
            .config
            .security
            .trusted_upstream
            .max_clock_skew_seconds,
    )
    .await?;
    request.submission.validate_shape()?;
    validate_resource_routing_code(&request.submission.resource_did, &request.registrar_did)?;
    Ok(())
}





pub(super) async fn resolve_controller_state(
    state: &AppState,
    controller_did: &str,
    registrar_did: &str,
) -> std::result::Result<CurrentAcceptedResourceState, String> {
    validate_resource_routing_code(controller_did, registrar_did)?;
    let controller = repository::current_accepted_resource_state_impl(state, controller_did)
        .await
        .map_err(|error| error.to_string())?
        .ok_or_else(|| "controller_not_registered".to_owned())?;
    if controller.package.metadata.lifecycle_state != "active" {
        return Err("controller_inactive".to_owned());
    }
    let (declared_controller, _) = controller
        .package
        .did_document
        .registration_controller()
        .map_err(|error| error.to_string())?;
    if declared_controller != controller.current_controller_did {
        return Err("controller_continuity_state_mismatch".to_owned());
    }
    Ok(controller)
}

pub(super) fn dependency_from_state(
    state: &CurrentAcceptedResourceState,
) -> ControllerStateDependency {
    ControllerStateDependency {
        resource_did: state.resource_did.clone(),
        current_version: state.current_version.clone(),
        did_document_hash: state.did_document_hash.clone(),
        control_revision: state.control_revision,
    }
}

pub(super) fn authorization_from_verified(
    signer_did: String,
    proof_kind: &'static str,
    nonce: String,
    expires_at: DateTime<Utc>,
    verified: VerifiedProof,
) -> VerifiedTransitionAuthorization {
    VerifiedTransitionAuthorization {
        authorizer_did: signer_did,
        verification_method: verified.verification_method,
        proof_hash: verified.proof_hash,
        proof_nonce: nonce,
        proof_kind,
        expires_at,
        verified_at: verified.verified_at,
    }
}

pub(super) fn canonical_controller_method(
    document: &DidDocument,
) -> std::result::Result<&VerificationMethod, String> {
    find_relationship_method(
        document,
        VerificationRelationship::CapabilityInvocation,
        None,
    )
    .or_else(|_| {
        find_relationship_method(document, VerificationRelationship::AssertionMethod, None)
    })
    .map_err(|error| error.to_string())
}

pub(super) async fn verify_resource_transition_authorization(
    state: &AppState,
    request: &ResourceVerifyAndPublishRequest,
    current: Option<CurrentAcceptedResourceState>,
) -> std::result::Result<ResourceAcceptanceTransition, String> {
    let submission = &request.submission;
    let (next_controller_did, next_is_external) = submission
        .did_document
        .registration_controller()
        .map_err(|error| error.to_string())?;
    let current_is_self = current
        .as_ref()
        .map(|value| value.current_controller_did == submission.resource_did)
        .unwrap_or(false);
    if let Some(current) = current.as_ref() {
        let (controller, _) = current
            .package
            .did_document
            .registration_controller()
            .map_err(|error| error.to_string())?;
        if controller != current.current_controller_did {
            return Err("resource_continuity_state_mismatch".to_owned());
        }
    }

    let subject_document = if current_is_self {
        &current
            .as_ref()
            .expect("current self-controlled state exists")
            .package
            .did_document
    } else {
        &submission.did_document
    };
    let subject_verified = verify_subject_control_proof_with_clock_skew(
        &submission.subject_control_proof,
        subject_document,
        &DidControlVerificationContext {
            expected_subject_did: &submission.resource_did,
            expected_did_document_hash: &submission.did_document_hash,
            expected_registrar_did: &request.registrar_did,
            expected_purpose: PURPOSE_RESOURCE_REGISTRATION,
            now: Utc::now(),
        },
        60,
    )
    .map_err(|error| error.to_string())?;
    let subject_authorization = authorization_from_verified(
        submission.resource_did.clone(),
        "subject-control",
        submission.subject_control_proof.challenge.nonce.clone(),
        submission.subject_control_proof.challenge.expires_at,
        subject_verified,
    );
    let mut authorizations = vec![subject_authorization.clone()];
    let mut dependencies = Vec::new();
    let mut transition_authorizer = subject_authorization;

    let required_external_authorizer = match current.as_ref() {
        Some(value) if value.current_controller_did != submission.resource_did => {
            Some(value.current_controller_did.clone())
        }
        None if next_is_external => Some(next_controller_did.clone()),
        _ => None,
    };
    if let Some(authorizer_did) = required_external_authorizer {
        let bundle = submission
            .controller_authorization_proof
            .as_ref()
            .ok_or_else(|| "controller_authorization_proof_required".to_owned())?;
        let controller_state =
            resolve_controller_state(state, &authorizer_did, &request.registrar_did).await?;
        let verified = verify_controller_authorization_proof_with_document(
            bundle,
            &controller_state.package.did_document,
            &ControllerAuthorizationVerificationContext {
                expected_resource_did: &submission.resource_did,
                expected_controller_did: &authorizer_did,
                expected_publisher_did: submission
                    .did_document
                    .oan_metadata
                    .as_ref()
                    .and_then(|metadata| metadata.publisher_did.as_deref()),
                expected_did_document_hash: &submission.did_document_hash,
                expected_metadata_hash: &submission.metadata_hash,
                expected_registrar_did: &request.registrar_did,
                expected_purpose: PURPOSE_CONTROLLER_AUTHORIZATION_REGISTRATION,
                max_clock_skew_seconds: 60,
                now: Utc::now(),
            },
        )
        .map_err(|error| error.to_string())?;
        transition_authorizer = authorization_from_verified(
            authorizer_did,
            "controller-authorization",
            bundle.challenge.nonce.clone(),
            bundle.challenge.expires_at,
            verified,
        );
        authorizations.push(transition_authorizer.clone());
        dependencies.push(dependency_from_state(&controller_state));
    }

    let next_controller_state = if next_is_external {
        let next =
            resolve_controller_state(state, &next_controller_did, &request.registrar_did).await?;
        dependencies.push(dependency_from_state(&next));
        Some(next)
    } else {
        None
    };

    if let Some(next) = next_controller_state.as_ref() {
        let mut visited = std::collections::BTreeSet::new();
        let mut cursor = next.clone();
        for _ in 0..MAX_CONTROLLER_CHAIN_DEPTH {
            if !visited.insert(cursor.resource_did.clone()) {
                return Err("controller_cycle_detected".to_owned());
            }
            if cursor.current_controller_did == cursor.resource_did {
                break;
            }
            if cursor.current_controller_did == submission.resource_did {
                return Err("controller_cycle_detected".to_owned());
            }
            cursor = resolve_controller_state(
                state,
                &cursor.current_controller_did,
                &request.registrar_did,
            )
            .await?;
            dependencies.push(dependency_from_state(&cursor));
        }
        if cursor.current_controller_did != cursor.resource_did {
            return Err("controller_chain_depth_exceeded".to_owned());
        }
    }

    dependencies.sort_by(|left, right| left.resource_did.cmp(&right.resource_did));
    dependencies.dedup_by(|left, right| left.resource_did == right.resource_did);

    let next_binding = if let Some(next) = next_controller_state.as_ref() {
        let method = canonical_controller_method(&next.package.did_document)?;
        Some(VerifiedAuthorityBinding {
            controller_did: next_controller_did.clone(),
            publisher_did: submission
                .did_document
                .oan_metadata
                .as_ref()
                .and_then(|metadata| metadata.publisher_did.clone()),
            resource_did: submission.resource_did.clone(),
            resource_type: submission.resource_type.clone(),
            package_version: submission.package_version.clone(),
            did_document_hash: submission.did_document_hash.clone(),
            metadata_hash: submission.metadata_hash.clone(),
            verification_method: method.id.clone(),
            public_key_jwk: method.public_key_jwk.clone(),
            public_key_multibase: method.public_key_multibase.clone(),
            proof_hash: transition_authorizer.proof_hash.clone(),
            verified_at: transition_authorizer.verified_at,
            accepted_at: Utc::now(),
            status: "active".to_owned(),
        })
    } else {
        None
    };

    Ok(ResourceAcceptanceTransition {
        expected_current: current,
        dependencies,
        authorizations,
        next_controller_did,
        next_binding,
        request_id: request.upstream_auth.request_id.clone(),
    })
}

pub(super) fn build_resource_metadata(
    submission: &oan_protocol::ResourceRegistrationSubmission,
) -> Result<ResourceMetadata> {
    let oan_metadata = submission
        .did_document
        .oan_metadata
        .as_ref()
        .ok_or_else(|| anyhow!("missing_oan_metadata"))?;
    let description = oan_metadata.resource_description.as_ref();
    let metadata_value = &submission.metadata;
    let name = metadata_value["name"]
        .as_str()
        .map(ToOwned::to_owned)
        .or_else(|| description.and_then(|value| value.name.clone()))
        .unwrap_or_else(|| submission.resource_did.clone());
    let description_text = metadata_value["description"]
        .as_str()
        .map(ToOwned::to_owned)
        .or_else(|| description.and_then(|value| value.description.clone()))
        .unwrap_or_default();
    let capability_tags = if let Some(tags) = metadata_value["capabilityTags"].as_array() {
        tags.iter()
            .filter_map(|value| value.as_str().map(ToOwned::to_owned))
            .collect::<Vec<_>>()
    } else if !oan_metadata.capability_tags.is_empty() {
        oan_metadata.capability_tags.clone()
    } else {
        description
            .map(|value| value.capability_tags.clone())
            .unwrap_or_default()
    };
    let authorized_domains = if let Some(domains) = metadata_value["authorizedDomains"].as_array() {
        let domains = domains
            .iter()
            .filter_map(|value| value.as_str().map(ToOwned::to_owned))
            .collect::<Vec<_>>();
        if domains != oan_metadata.authorized_domains {
            return Err(anyhow!("authorized_domains_mismatch"));
        }
        domains
    } else {
        oan_metadata.authorized_domains.clone()
    };
    let lifecycle_state = metadata_value["lifecycleState"]
        .as_str()
        .unwrap_or_else(|| oan_metadata.lifecycle_state.as_deref().unwrap_or("active"))
        .to_owned();
    // `verifiedAt` is client-supplied metadata. Use the signed challenge time;
    // server verification time is recorded separately in transition audit data.
    let updated_at = submission.subject_control_proof.challenge.issued_at;
    Ok(ResourceMetadata {
        resource_did: submission.resource_did.clone(),
        resource_type: submission.resource_type.clone(),
        subject_type: oan_metadata.subject_type.clone(),
        publisher_did: oan_metadata.publisher_did.clone(),
        subject_did: Some(submission.resource_did.clone()),
        name,
        description: description_text,
        capability_tags,
        authorized_domains,
        protocol_bindings: oan_metadata
            .protocol_bindings
            .iter()
            .map(serde_json::to_value)
            .collect::<std::result::Result<Vec<_>, _>>()?,
        services: submission.did_document.service.clone(),
        lifecycle_state,
        package_version: submission.package_version.clone(),
        package_hash: submission.package_hash.clone(),
        metadata_hash: submission.metadata_hash.clone(),
        hash_algorithm: submission.hash_algorithm.clone(),
        updated_at,
    })
}

pub(super) fn format_hash(algorithm: &str, hash: &str) -> String {
    if hash.starts_with(&format!("{algorithm}:")) {
        hash.to_owned()
    } else {
        format!("{algorithm}:{hash}")
    }
}

pub(super) fn archive_resource_verified(state: &AppState, package: &ResourcePackage) -> Result<()> {
    if state.sqlite.is_some() || state.postgres.is_some() {
        return Ok(());
    }
    let name = did_to_file_name(&package.resource_did);
    let archive_root = format!("archive/{}", name.trim_end_matches(".json"));
    let prefix = format!(
        "resources/{}/{}",
        name.trim_end_matches(".json"),
        package.package_version
    );
    if let Ok(existing) = state
        .data
        .read::<ResourcePackage>(format!("{prefix}/resource-package.json"))
    {
        if existing.did_document_hash != package.did_document_hash {
            return Err(anyhow!("resource_version_conflict"));
        }
    }
    state
        .data
        .write(format!("{prefix}/did-document.json"), &package.did_document)?;
    state
        .data
        .write(format!("{prefix}/metadata.json"), &package.metadata)?;
    state
        .data
        .write(format!("{prefix}/resource-package.json"), package)?;
    state
        .data
        .write(format!("resource-packages/{name}"), package)?;
    let mut index = state
        .data
        .read::<BTreeMap<String, ResourcePackage>>("resource-packages/index.json")
        .unwrap_or_default();
    index.insert(package.resource_did.clone(), package.clone());
    state.data.write("resource-packages/index.json", &index)?;

    let mut version_index = state
        .data
        .read::<Vec<Value>>(format!("{archive_root}/index.json"))
        .unwrap_or_default();
    version_index.retain(|item| {
        item.get("packageVersion").and_then(Value::as_str) != Some(package.package_version.as_str())
    });
    version_index.push(json!({
        "packageVersion": package.package_version,
        "didDocumentHash": package.did_document_hash,
        "metadataHash": package.metadata_hash,
        "packageHash": package.package_hash,
        "acceptedAt": package.created_at,
    }));
    state
        .data
        .write(format!("{archive_root}/index.json"), &version_index)?;
    Ok(())
}

pub(super) async fn persist_resource_transition(
    state: &AppState,
    package: &ResourcePackage,
    transition: &ResourceAcceptanceTransition,
) -> Result<()> {
    repository::persist_resource_transition_impl(state, package, transition).await?;
    if let Err(err) = upsert_identity_resource_projection(state, package).await {
        eprintln!(
            "identity directory resource projection skipped for {}: {err}",
            package.resource_did
        );
    }
    invalidate_status_counts_cache(state);
    signal_worker_event(state, true);
    Ok(())
}


pub(super) fn read_latest_versions(state: &AppState) -> Result<BTreeMap<String, Value>> {
    repository::read_latest_versions_impl(state)
}
