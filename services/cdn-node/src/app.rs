// Copyright (c) 2026 OpenAgenet contributors
//
// Initial author: JINLIANG XU
// Email: jlxufly@gmail.com

use super::*;

pub(crate) fn build_router(state: &AppState) -> Result<Router> {
    let public_routes = Router::new()
        .route("/health", get(health))
        .route("/cdn/resources/{did}", get(get_resource_package))
        .route(
            "/cdn/resources/batch-get",
            post(api_get_resource_packages_batch),
        )
        .route("/cdn/resources/index", get(api_resource_index))
        .route("/cdn/documents/{did}", get(get_document))
        .route("/cdn/metadata/{did}", get(get_metadata))
        .route("/cdn/status", get(api_status))
        .route("/cdn/catalog/resources", get(api_resources_catalog))
        .route(
            "/cdn/catalog/resources/{did}",
            get(api_resource_catalog_detail),
        )
        .route("/cdn/catalog/documents/{did}", get(api_document_detail))
        .route("/cdn/catalog/metadata/{did}", get(api_metadata_detail))
        .route(
            "/cdn/catalog/resources/stats",
            get(api_resource_catalog_stats),
        )
        .route("/cdn/catalog/publish/history", get(api_publish_history))
        .layer(build_cors_layer(&state.config.cors)?);

    let admin_routes = Router::new()
        .route("/cdn/resources", post(publish_resource))
        .route("/cdn/resources/batch", post(publish_resources_batch))
        .route("/cdn/purge", post(api_purge));

    Ok(Router::new()
        .merge(public_routes)
        .merge(admin_routes)
        .layer(DefaultBodyLimit::max(MAX_BATCH_PUBLISH_BODY_BYTES))
        .with_state(state.clone()))
}
