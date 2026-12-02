// Copyright (c) 2026 OpenAgenet contributors
//
// Initial author: JINLIANG XU
// Email: jlxufly@gmail.com

use super::*;

pub(super) async fn health() -> Json<serde_json::Value> {
    Json(json!({"status": "ok", "nodeType": "cdn-service", "did": null}))
}

pub(super) async fn resource_count(state: &AppState) -> Result<i64> {
    if let Some(sqlite) = &state.sqlite {
        return Ok(sqlx::query_scalar(&format!(
            "SELECT COUNT(*) FROM {CDN_RESOURCE_PACKAGE_TABLE}"
        ))
        .fetch_one(sqlite.pool())
        .await?);
    }
    if let Some(postgres) = &state.postgres {
        return Ok(sqlx::query_scalar(&format!(
            "SELECT COUNT(*) FROM {CDN_RESOURCE_PACKAGE_TABLE}"
        ))
        .fetch_one(postgres.pool())
        .await?);
    }
    Ok(read_resource_index(state).await?.len() as i64)
}

pub(super) async fn api_status(State(state): State<AppState>) -> ApiResult<serde_json::Value> {
    let resource_count = resource_count(&state).await.map_err(ApiError::internal)?;
    Ok(Json(json!({
        "status": "ok",
        "resourceCount": resource_count,
        "rootDid": read_root_meta(&state, "root_did").await.map_err(ApiError::internal)?,
        "generatedAt": read_root_meta(&state, "generated_at").await.map_err(ApiError::internal)?
    })))
}

pub(super) async fn cdn_debug_export_loop(state: AppState) {
    loop {
        if let Err(err) = export_cdn_debug_snapshot(&state).await {
            eprintln!("cdn debug export failed: {err}");
        }
        sleep(TokioDuration::from_millis(
            state.config.debug.export_interval_ms.max(100),
        ))
        .await;
    }
}

pub(super) async fn export_cdn_debug_snapshot(state: &AppState) -> Result<()> {
    if state.sqlite.is_none() && state.postgres.is_none() {
        return Ok(());
    }
    let mut after_cursor = 0;
    let mut index = BTreeMap::new();
    loop {
        let page = read_resource_index_page(state, after_cursor, CDN_DEFAULT_PAGE_SIZE).await?;
        let next = page.next_cursor;
        for item in page.items {
            index.insert(item.package.resource_did.clone(), item.package);
        }
        if !page.has_more {
            break;
        }
        after_cursor = next;
    }
    state.data.write("resources/index.json", &index)?;
    let mut after_key = None;
    let mut history = Vec::new();
    loop {
        let (items, next, has_more) =
            read_publish_history_page(state, after_key.as_deref(), CDN_DEFAULT_PAGE_SIZE).await?;
        history.extend(items);
        if !has_more {
            break;
        }
        after_key = next;
    }
    state.data.write("publish-history.json", &history)?;
    Ok(())
}
