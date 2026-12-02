// Copyright (c) 2026 OpenAgenet contributors
//
// Initial author: JINLIANG XU
// Email: jlxufly@gmail.com

use super::*;

pub(super) async fn api_purge(
    headers: HeaderMap,
    State(state): State<AppState>,
    Json(payload): Json<Value>,
) -> ApiResult<serde_json::Value> {
    let _principal = require_admin(&headers, &state)?;
    if let Some(did) = payload
        .get("resourceDid")
        .or_else(|| payload.get("did"))
        .and_then(|value| value.as_str())
    {
        let _ = state
            .data
            .resolve(format!("resources/{}", did_to_file_name(did)));
    }
    Ok(Json(json!({
        "status": "accepted",
        "note": "resource purge is advisory only"
    })))
}
