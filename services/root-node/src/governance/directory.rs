// Copyright (c) 2026 OpenAgenet contributors
//
// Initial author: JINLIANG XU
// Email: jlxufly@gmail.com

use super::*;

pub(crate) async fn api_registrars(State(state): State<AppState>) -> ApiResult<Value> {
    let authorization_state = current_authorization_state(&state);
    let items: Vec<Value> = authorization_state
        .registrars
        .into_iter()
        .map(|(did, entry)| {
            json!({
                "did": did,
                "status": entry.status,
                "didDocumentHash": entry.did_document_hash,
                "authorizedDomains": entry.authorized_domains,
                "updatedAt": entry.updated_at
            })
        })
        .collect();
    let items = if items.is_empty() {
        let bulletin = read_bulletin(&state).map_err(ApiError::internal)?;
        bulletin
            .events
            .iter()
            .filter(|event| {
                matches!(
                    event.core.event_type,
                    BulletinEventType::RegistrarAuthorized | BulletinEventType::RegistrarRevoked
                )
            })
            .map(|event| {
                json!({
                    "did": event.core.subject_did,
                    "eventType": event.core.event_type,
                    "sequence": event.core.sequence,
                    "payload": event.core.payload
                })
            })
            .collect::<Vec<_>>()
    } else {
        items
    };
    Ok(Json(json!({ "items": items })))
}

pub(crate) async fn api_registrar_detail(
    State(state): State<AppState>,
    AxumPath(did): AxumPath<String>,
) -> ApiResult<Value> {
    let bulletin = read_bulletin(&state).map_err(ApiError::internal)?;
    let events: Vec<Value> = bulletin
        .events
        .iter()
        .filter(|event| event.core.subject_did == did)
        .map(|event| {
            json!({
                "sequence": event.core.sequence,
                "eventType": event.core.event_type,
                "payload": event.core.payload
            })
        })
        .collect();
    Ok(Json(json!({ "did": did, "events": events })))
}

pub(crate) async fn api_credential_status(
    State(state): State<AppState>,
    Query(query): Query<CredentialStatusQuery>,
) -> ApiResult<Value> {
    let subject_did = query.subject_did.clone().unwrap_or_default();
    let credential_id = query.credential_id.clone();
    if subject_did.is_empty() {
        return Ok(Json(json!({
            "issuerDid": state.root_did,
            "credentialId": credential_id,
            "subjectDid": subject_did,
            "status": "unknown",
            "reason": "subject_did_required",
            "observedAt": Utc::now(),
        })));
    }
    let authorization_state = current_authorization_state(&state);
    let entry = authorization_state
        .registrars
        .get(&subject_did)
        .map(|value| {
            (
                &value.status,
                &value.updated_at,
                &value.did_document_hash,
                None,
            )
        })
        .or_else(|| {
            authorization_state
                .discovery_nodes
                .get(&subject_did)
                .map(|value| {
                    (
                        &value.status,
                        &value.updated_at,
                        &value.did_document_hash,
                        None,
                    )
                })
        })
        .or_else(|| {
            authorization_state
                .vc_issuers
                .get(&subject_did)
                .map(|value| {
                    (
                        &value.status,
                        &value.updated_at,
                        &value.did_document_hash,
                        Some(value),
                    )
                })
        });
    let Some((status, updated_at, did_document_hash, vc_issuer)) = entry else {
        return Ok(Json(json!({
            "issuerDid": state.root_did,
            "credentialId": credential_id,
            "subjectDid": subject_did,
            "status": "unknown",
            "reason": "not_found",
            "observedAt": Utc::now(),
        })));
    };
    let bulletin = read_bulletin(&state).map_err(ApiError::internal)?;
    let event_sequence = bulletin
        .events
        .iter()
        .rev()
        .find(|event| event.core.subject_did == subject_did)
        .map(|event| event.core.sequence);
    let mut response = json!({
        "issuerDid": state.root_did,
        "credentialId": credential_id,
        "subjectDid": subject_did,
        "status": status,
        "observedAt": updated_at,
        "didDocumentHash": did_document_hash,
        "eventSequence": event_sequence,
    });
    if let Some(value) = vc_issuer {
        response["vcIssuerAuthorization"] = json!({
            "authorizedCredentialTypes": value.authorized_credential_types,
            "credentialStatusEndpoint": value.credential_status_endpoint,
            "governancePolicyHash": value.governance_policy_hash,
        });
    }
    Ok(Json(response))
}

pub(crate) async fn api_credential_status_by_id(
    State(state): State<AppState>,
    AxumPath(status_id): AxumPath<String>,
) -> ApiResult<Value> {
    if status_id.len() != 32 || !status_id.bytes().all(|value| value.is_ascii_hexdigit()) {
        return Err(ApiError::not_found("credential_status_not_found"));
    }
    let authorization_state = current_authorization_state(&state);
    for (subject_did, issuance) in &authorization_state.credential_issuance {
        if let Some(generation) = issuance
            .ledger
            .credentials
            .values()
            .find(|generation| generation.status_id == status_id)
        {
            let effective_state = if generation.status == CredentialGenerationStatus::Revoked {
                "revoked"
            } else if state.config.security.credential_revocation.enabled {
                authorization_credential_governance_state(
                    &authorization_state,
                    subject_did,
                    state.config.security.trust_indexer.enabled,
                )
            } else {
                "active"
            };
            let updated_at = generation.status_updated_at.unwrap_or(generation.issued_at);
            return Ok(Json(json!({
                "issuerDid": state.root_did,
                "credentialId": generation.credential_id,
                "subjectDid": subject_did,
                "state": effective_state,
                "reasonCode": generation.reason,
                "replacementCredentialId": generation.replacement_credential_id,
                "updatedAt": updated_at,
                "nextUpdate": Utc::now() + chrono::Duration::seconds(30),
            })));
        }
    }
    Err(ApiError::not_found("credential_status_not_found"))
}

pub(crate) fn authorization_credential_governance_state<'a>(
    authorization_state: &'a AuthorizationState,
    subject_did: &str,
    require_projection: bool,
) -> &'a str {
    let key_suffix = format!(":{subject_did}");
    if let Some(projection) = authorization_state
        .governance_projections
        .iter()
        .find_map(|(key, projection)| key.ends_with(&key_suffix).then_some(projection))
    {
        return match projection.status {
            1 => "active",
            2 => "suspended",
            3 => "revoked",
            _ => "unknown",
        };
    }
    if require_projection {
        return "unknown";
    }
    let local = authorization_state
        .registrars
        .get(subject_did)
        .map(|entry| entry.status.as_str())
        .or_else(|| {
            authorization_state
                .discovery_nodes
                .get(subject_did)
                .map(|entry| entry.status.as_str())
        })
        .or_else(|| {
            authorization_state
                .vc_issuers
                .get(subject_did)
                .map(|entry| entry.status.as_str())
        });
    match local {
        Some("active") => "active",
        Some("suspended") => "suspended",
        Some("revoked") => "revoked",
        _ => "unknown",
    }
}

pub(crate) async fn api_discovery_nodes(State(state): State<AppState>) -> ApiResult<Value> {
    let authorization_state = current_authorization_state(&state);
    let items: Vec<Value> = authorization_state
        .discovery_nodes
        .into_iter()
        .map(|(did, entry)| {
            json!({
                "did": did,
                "status": entry.status,
                "didDocumentHash": entry.did_document_hash,
                "authorizedDomains": entry.authorized_domains,
                "tagTreeVersion": entry.tag_tree_version,
                "updatedAt": entry.updated_at
            })
        })
        .collect();
    let items = if items.is_empty() {
        let bulletin = read_bulletin(&state).map_err(ApiError::internal)?;
        bulletin
            .events
            .iter()
            .filter(|event| {
                matches!(
                    event.core.event_type,
                    BulletinEventType::DiscoveryNodeAuthorized
                        | BulletinEventType::DiscoveryNodeDomainsUpdated
                        | BulletinEventType::DiscoveryNodeRevoked
                )
            })
            .map(|event| {
                json!({
                    "did": event.core.subject_did,
                    "eventType": event.core.event_type,
                    "sequence": event.core.sequence,
                    "payload": event.core.payload
                })
            })
            .collect::<Vec<_>>()
    } else {
        items
    };
    Ok(Json(json!({ "items": items })))
}

pub(crate) async fn api_discovery_detail(
    State(state): State<AppState>,
    AxumPath(did): AxumPath<String>,
) -> ApiResult<Value> {
    let bulletin = read_bulletin(&state).map_err(ApiError::internal)?;
    let latest_domains = bulletin
        .events
        .iter()
        .rev()
        .find(|event| {
            event.core.subject_did == did
                && matches!(
                    event.core.event_type,
                    BulletinEventType::DiscoveryNodeDomainsUpdated
                )
        })
        .map(|event| event.core.payload.clone())
        .unwrap_or_else(|| json!({"authorizedDomains": []}));
    Ok(Json(json!({
        "did": did,
        "status": latest_node_status(&bulletin, &did),
        "latestDomains": latest_domains,
        "events": bulletin.events.iter().filter(|event| event.core.subject_did == did).map(|event| json!({
            "sequence": event.core.sequence,
            "eventType": event.core.event_type,
            "payload": event.core.payload
        })).collect::<Vec<_>>()
    })))
}

pub(crate) fn load_authorized_registrar_entry(
    state: &AppState,
    did: &str,
) -> std::result::Result<NodeAuthorizationState, String> {
    let authorization_state = current_authorization_state(state);
    let entry = authorization_state
        .registrars
        .get(did)
        .cloned()
        .ok_or_else(|| "registrar_not_authorized".to_owned())?;
    if entry.status != "active" {
        return Err("registrar_not_authorized".to_owned());
    }
    Ok(entry)
}

pub(crate) fn load_authorized_registrar_document(
    state: &AppState,
    did: &str,
) -> Result<DidDocument> {
    let entry = load_authorized_registrar_entry(state, did).map_err(|err| anyhow!(err))?;
    entry
        .did_document_snapshot
        .ok_or_else(|| anyhow!("authorized_registrar_document_missing"))
}
