// Copyright (c) 2026 OpenAgenet contributors
//
// Initial author: JINLIANG XU
// Email: jlxufly@gmail.com

use super::*;

pub(crate) fn build_router(state: &AppState) -> Result<Router> {
    let public_routes = Router::new()
        .route("/health", get(health))
        .route("/ready", get(ready))
        .route("/root/did", get(root_did_document))
        .route("/bulletin", get(bulletin))
        .route("/root/status", get(api_status))
        .route("/v1/credentials/status", get(api_credential_status))
        .route(
            "/credentials/{status_id}/status",
            get(api_credential_status_by_id),
        )
        .route("/root/registrars", get(api_registrars))
        .route("/root/registrars/{did}", get(api_registrar_detail))
        .route("/root/discovery-nodes", get(api_discovery_nodes))
        .route("/root/discovery-nodes/{did}", get(api_discovery_detail))
        .route("/root/identity-directory", get(api_identity_directory))
        .route(
            "/root/infrastructure/authorization-vcs/issue",
            post(issue_infrastructure_authorization_vc),
        )
        .route(
            "/root/infrastructure/admission/challenges",
            post(create_infrastructure_admission_challenge),
        )
        .route(
            "/root/infrastructure/admission/presentations",
            post(submit_infrastructure_admission_presentation).layer(DefaultBodyLimit::max(
                MAX_ADMISSION_PRESENTATION_BYTES as usize + 64 * 1024,
            )),
        )
        .route(
            oan_protocol::PATH_ROOT_CREDENTIAL_REVOCATIONS_PUBLISH,
            post(credential_revocation::publish_revocation),
        )
        .route(
            "/root/credential-revocations/{request_id}",
            get(credential_revocation::revocation_result),
        )
        .route("/root/resources/{did}", get(api_resource_detail))
        .route("/root/resources/{did}/versions", get(api_resource_versions))
        .route(
            "/root/resources/{did}/versions/{version}",
            get(api_resource_version_detail),
        )
        .route(
            "/root/internal/cdn-publication-jobs/mark-published",
            post(api_mark_cdn_publication_jobs_published),
        )
        .route(
            "/root/internal/cdn-publication-jobs/packages",
            post(api_cdn_publication_jobs_packages),
        )
        .route("/root/queues/cdn-publish", get(api_cdn_publish_queue))
        .route(
            "/root/queues/discovery-notify",
            get(api_discovery_notify_queue),
        )
        .route("/root/capability-tree", get(api_capability_tree))
        .route(
            "/root/capability-tree/validate-tags",
            post(api_validate_tags),
        )
        .route("/root/bulletin/events", get(api_bulletin_events))
        .route(
            "/root/bulletin/events/{sequence}",
            get(api_bulletin_event_detail),
        )
        .layer(build_cors_layer(&state.config.cors)?);

    let admin_routes = Router::new()
        .route("/root/registrars/authorize", post(authorize_registrar))
        .route("/root/discovery-nodes/authorize", post(authorize_discovery))
        .route(
            "/root/discovery-nodes/{did}/domains",
            post(update_discovery_domains),
        )
        .route("/root/nodes/{did}/revoke", post(revoke_node))
        .route(
            "/root/resources/verify-and-publish",
            post(verify_resource_and_publish_raw),
        );

    Ok(Router::new()
        .merge(public_routes)
        .merge(admin_routes)
        .layer(middleware::from_fn_with_state(
            state.clone(),
            credential_write_fence,
        ))
        .with_state(state.clone()))
}
