// Copyright (c) 2026 OpenAgenet contributors
//
// Initial author: JINLIANG XU
// Email: jlxufly@gmail.com

use super::*;

pub(super) fn admin_auth_config(state: &AppState) -> AdminAuthConfig {
    match state.config.security.admin.mode.as_str() {
        "static-token" => AdminAuthConfig {
            mode: AdminAuthMode::StaticToken {
                tokens: state.config.security.admin.static_tokens.clone(),
            },
        },
        _ => AdminAuthConfig {
            mode: AdminAuthMode::StaticToken {
                tokens: state.config.security.admin.static_tokens.clone(),
            },
        },
    }
}

pub(super) fn require_admin(
    headers: &HeaderMap,
    state: &AppState,
) -> std::result::Result<AdminPrincipal, ApiError> {
    let config = admin_auth_config(state);
    let token = headers
        .get("authorization")
        .and_then(|value| value.to_str().ok())
        .and_then(|value| bearer_token_from_header(Some(value)));
    verify_admin_token(token, &config).map_err(|err| ApiError {
        status: StatusCode::UNAUTHORIZED,
        message: err.to_string(),
    })
}

pub(super) fn load_trusted_root_document(
    state: &AppState,
) -> std::result::Result<DidDocument, ApiError> {
    let did_document: DidDocument = state
        .data
        .read(
            &state
                .config
                .security
                .trusted_upstream
                .root_did_document_file,
        )
        .or_else(|_| {
            JsonStore::new(".").read(
                &state
                    .config
                    .security
                    .trusted_upstream
                    .root_did_document_file,
            )
        })
        .map_err(|err| ApiError::internal(err.into()))?;
    if did_document.id != state.config.security.trusted_upstream.root_did {
        return Err(ApiError::bad_request("trusted_root_document_id_mismatch"));
    }
    Ok(did_document)
}

pub(super) fn trusted_resource_upstream_policy(
    state: &AppState,
    expected_path: &str,
) -> TrustedUpstreamPolicy {
    TrustedUpstreamPolicy {
        expected_purpose: PURPOSE_CDN_PUBLISH.to_owned(),
        expected_method: "POST".to_owned(),
        expected_path: expected_path.to_owned(),
        expected_audience: state.config.security.trusted_upstream.root_did.clone(),
        max_clock_skew_seconds: state
            .config
            .security
            .trusted_upstream
            .max_clock_skew_seconds,
        nonce_ttl_seconds: state.config.security.trusted_upstream.nonce_ttl_seconds,
        nonce_store_path: state
            .config
            .security
            .trusted_upstream
            .nonce_store_file
            .clone(),
    }
}
