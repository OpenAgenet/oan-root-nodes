// Copyright (c) 2026 OpenAgenet contributors
//
// Initial author: JINLIANG XU
// Email: jlxufly@gmail.com

use super::*;

pub(super) fn admin_auth_config(state: &AppState) -> AdminAuthConfig {
    match state.config.security.admin.mode.as_str() {
        "signed-did" => {
            let trusted_admin_documents = state
                .config
                .security
                .admin
                .trusted_admin_dids
                .iter()
                .filter_map(|did| load_authorized_registrar_document(state, did).ok())
                .collect::<Vec<_>>();
            AdminAuthConfig {
                mode: AdminAuthMode::SignedDid {
                    trusted_admin_documents,
                    max_clock_skew_seconds: state.config.security.admin.max_clock_skew_seconds,
                    nonce_ttl_seconds: state.config.security.admin.nonce_ttl_seconds,
                    nonce_store_path: state.config.security.admin.nonce_store_file.clone(),
                    audience: state.root_did.clone(),
                },
            }
        }
        _ => AdminAuthConfig {
            mode: AdminAuthMode::StaticToken {
                tokens: state.config.security.admin.static_tokens.clone(),
            },
        },
    }
}

pub(super) fn trusted_upstream_policy(
    state: &AppState,
    expected_path: &str,
) -> TrustedUpstreamPolicy {
    TrustedUpstreamPolicy {
        expected_purpose: PURPOSE_VERIFY_AND_PUBLISH.to_owned(),
        expected_method: "POST".to_owned(),
        expected_path: expected_path.to_owned(),
        expected_audience: state.root_did.clone(),
        max_clock_skew_seconds: state
            .config
            .security
            .trusted_upstream
            .max_clock_skew_seconds,
        nonce_ttl_seconds: state.config.security.trusted_upstream.nonce_ttl_seconds,
        nonce_store_path: state.config.paths.request_nonce_file.clone(),
    }
}

pub(super) async fn verify_trusted_upstream_envelope<T: Serialize>(
    state: &AppState,
    envelope: &oan_protocol::SignedRequestEnvelope,
    payload: &T,
    signer_did: &str,
    signer_document: &DidDocument,
    policy: &TrustedUpstreamPolicy,
) -> std::result::Result<TrustedUpstreamContext, SecurityError> {
    let now = Utc::now();
    validate_signed_request_envelope_before_nonce(envelope, policy, now)?;
    state
        .request_nonce_store
        .claim(
            &envelope.request_nonce,
            envelope.request_timestamp,
            now,
            policy.nonce_ttl_seconds,
        )
        .await?;
    verify_signed_request_envelope_after_nonce(envelope, payload, signer_did, signer_document)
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
