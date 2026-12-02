// Copyright (c) 2026 OpenAgenet contributors
//
// Initial author: JINLIANG XU
// Email: jlxufly@gmail.com

use super::*;

pub(super) async fn get_resource_package(
    State(state): State<AppState>,
    AxumPath(did): AxumPath<String>,
) -> ApiResult<ResourcePackage> {
    read_by_did(&state, "resources", &did).await
}

pub(super) async fn api_get_resource_packages_batch(
    State(state): State<AppState>,
    Json(request): Json<ResourceBatchGetRequest>,
) -> ApiResult<serde_json::Value> {
    if request.resource_dids.is_empty() {
        return Err(ApiError::bad_request("empty_resource_dids"));
    }
    if request.resource_dids.len() > MAX_BATCH_GET_DIDS {
        return Err(ApiError::bad_request("too_many_resource_dids"));
    }
    let packages = read_resource_packages_by_dids(&state, &request.resource_dids)
        .await
        .map_err(|err| match err.to_string().as_str() {
            "resource_package_too_large" | "batch_response_too_large" => {
                ApiError::bad_request(err.to_string())
            }
            _ => ApiError::internal(err),
        })?;
    let mut response_bytes = 0_usize;
    let mut items = Vec::new();
    for did in &request.resource_dids {
        let Some(package) = packages.get(did) else {
            continue;
        };
        let package_value = json!({
            "resourceDid": did,
            "package": package
        });
        let package_bytes = serde_json::to_vec(&package_value)
            .map_err(|err| ApiError::internal(err.into()))?
            .len();
        if package_bytes > MAX_BATCH_GET_PACKAGE_BYTES {
            return Err(ApiError::bad_request("resource_package_too_large"));
        }
        if response_bytes.saturating_add(package_bytes) > MAX_BATCH_GET_RESPONSE_BYTES {
            return Err(ApiError::bad_request("batch_response_too_large"));
        }
        response_bytes = response_bytes.saturating_add(package_bytes);
        items.push(package_value);
    }
    Ok(Json(json!({
        "requestedCount": request.resource_dids.len(),
        "foundCount": items.len(),
        "items": items
    })))
}

pub(super) async fn get_document(
    State(state): State<AppState>,
    AxumPath(did): AxumPath<String>,
) -> ApiResult<oan_core::DidDocument> {
    read_by_did(&state, "documents", &did).await
}

pub(super) async fn get_metadata(
    State(state): State<AppState>,
    AxumPath(did): AxumPath<String>,
) -> ApiResult<Value> {
    read_by_did(&state, "metadata", &did).await
}

pub(super) async fn api_resources_catalog(
    State(state): State<AppState>,
    Query(query): Query<ResourceIndexQuery>,
) -> ApiResult<serde_json::Value> {
    let limit = validated_resource_index_limit(query.limit)?;
    let after_cursor = query.after_cursor.unwrap_or(0).max(0);
    let page = read_resource_index_page(&state, after_cursor, limit)
        .await
        .map_err(|err| match err.to_string().as_str() {
            "resource_index_package_too_large" | "resource_index_page_too_large" => {
                ApiError::bad_request(err.to_string())
            }
            _ => ApiError::internal(err),
        })?;
    let items = page
        .items
        .into_iter()
        .map(|item| item.package)
        .collect::<Vec<_>>();
    Ok(Json(json!({
        "items": items,
        "count": items.len(),
        "afterCursor": after_cursor,
        "nextCursor": page.next_cursor,
        "hasMore": page.has_more
    })))
}

pub(super) async fn api_resource_catalog_detail(
    State(state): State<AppState>,
    AxumPath(did): AxumPath<String>,
) -> ApiResult<serde_json::Value> {
    let package: Option<ResourcePackage> = state
        .data
        .read(format!("resources/{}", did_to_file_name(&did)))
        .ok();
    Ok(Json(json!({ "resourceDid": did, "package": package })))
}

pub(super) async fn api_document_detail(
    State(state): State<AppState>,
    AxumPath(did): AxumPath<String>,
) -> ApiResult<serde_json::Value> {
    let document: Option<oan_core::DidDocument> = state
        .data
        .read(format!("documents/{}", did_to_file_name(&did)))
        .ok();
    Ok(Json(json!({ "did": did, "document": document })))
}

pub(super) async fn api_metadata_detail(
    State(state): State<AppState>,
    AxumPath(did): AxumPath<String>,
) -> ApiResult<serde_json::Value> {
    let metadata: Option<oan_package::ResourceMetadata> = state
        .data
        .read(format!("metadata/{}", did_to_file_name(&did)))
        .ok();
    Ok(Json(json!({ "resourceDid": did, "metadata": metadata })))
}

pub(super) async fn api_resource_catalog_stats(
    State(state): State<AppState>,
) -> ApiResult<serde_json::Value> {
    let mut resource_type_counts = serde_json::Map::new();
    let resource_count = if let Some(sqlite) = &state.sqlite {
        let rows = sqlx::query(&format!(
            "SELECT resource_type, COUNT(*) FROM {CDN_RESOURCE_PACKAGE_TABLE} GROUP BY resource_type"
        ))
        .fetch_all(sqlite.pool())
        .await
        .map_err(|err| ApiError::internal(err.into()))?;
        let mut total = 0_i64;
        for row in rows {
            let count = row.get::<i64, _>(1);
            total += count;
            resource_type_counts.insert(row.get::<String, _>(0), json!(count));
        }
        total
    } else if let Some(postgres) = &state.postgres {
        let rows = sqlx::query(&format!(
            "SELECT resource_type, COUNT(*) FROM {CDN_RESOURCE_PACKAGE_TABLE} GROUP BY resource_type"
        ))
        .fetch_all(postgres.pool())
        .await
        .map_err(|err| ApiError::internal(err.into()))?;
        let mut total = 0_i64;
        for row in rows {
            let count = row.get::<i64, _>(1);
            total += count;
            resource_type_counts.insert(row.get::<String, _>(0), json!(count));
        }
        total
    } else {
        let resources = read_resource_index(&state)
            .await
            .map_err(ApiError::internal)?;
        for package in &resources {
            let key = package.resource_type.as_str();
            let count = resource_type_counts
                .get(key)
                .and_then(Value::as_u64)
                .unwrap_or(0)
                + 1;
            resource_type_counts.insert(key.to_owned(), json!(count));
        }
        resources.len() as i64
    };
    Ok(Json(json!({
        "resourceCount": resource_count,
        "resourceTypeCounts": resource_type_counts,
        "version": OAN_RESOURCE_PROTOCOL_VERSION
    })))
}

pub(super) async fn api_publish_history(
    State(state): State<AppState>,
    Query(query): Query<PublishHistoryQuery>,
) -> ApiResult<serde_json::Value> {
    let limit = validated_publish_history_limit(query.limit)?;
    let (items, next_key, has_more) =
        read_publish_history_page(&state, query.after_key.as_deref(), limit)
            .await
            .map_err(ApiError::internal)?;
    Ok(Json(json!({
        "items": items,
        "count": items.len(),
        "afterKey": query.after_key,
        "nextKey": if has_more { next_key } else { None::<String> },
        "hasMore": has_more
    })))
}

pub(super) fn validated_publish_history_limit(limit: Option<u32>) -> Result<i64, ApiError> {
    let limit = limit.unwrap_or(CDN_DEFAULT_PAGE_SIZE as u32);
    if !(1..=CDN_MAX_PAGE_SIZE as u32).contains(&limit) {
        return Err(ApiError::bad_request("invalid_publish_history_page_limit"));
    }
    Ok(i64::from(limit))
}

pub(super) async fn api_resource_index(
    State(state): State<AppState>,
    Query(query): Query<ResourceIndexQuery>,
) -> ApiResult<serde_json::Value> {
    let limit = validated_resource_index_limit(query.limit)?;
    let after_cursor = query.after_cursor.unwrap_or(0).max(0);
    let page = read_resource_index_page(&state, after_cursor, limit)
        .await
        .map_err(|err| match err.to_string().as_str() {
            "resource_index_package_too_large" | "resource_index_page_too_large" => {
                ApiError::bad_request(err.to_string())
            }
            _ => ApiError::internal(err),
        })?;
    Ok(Json(
        serde_json::to_value(page).map_err(|err| ApiError::internal(err.into()))?,
    ))
}

pub(super) fn validated_resource_index_limit(limit: Option<i64>) -> Result<i64, ApiError> {
    let limit = limit.unwrap_or(CDN_DEFAULT_PAGE_SIZE);
    if !(1..=CDN_MAX_PAGE_SIZE).contains(&limit) {
        return Err(ApiError::bad_request("invalid_resource_index_page_limit"));
    }
    Ok(limit)
}

pub(super) async fn read_resource_index_page(
    state: &AppState,
    after_cursor: i64,
    limit: i64,
) -> Result<ResourceCdnIndexResponse> {
    let page_limit = limit.max(1);
    let mut rows = Vec::<ResourceCdnIndexItem>::new();
    let mut page_bytes = 0_usize;
    let has_more;
    if let Some(sqlite) = &state.sqlite {
        let query = format!(
            r#"
            SELECT publication_cursor, package_json
            FROM {CDN_RESOURCE_PACKAGE_TABLE}
            WHERE publication_cursor > ?
            ORDER BY publication_cursor, resource_did
            LIMIT ?
            "#
        );
        let mut db_rows = sqlx::query(&query)
            .bind(after_cursor)
            .bind(page_limit)
            .fetch(sqlite.pool());
        while let Some(row) = db_rows.try_next().await? {
            let package_json = row.get::<String, _>(1);
            push_resource_index_item(
                &mut rows,
                &mut page_bytes,
                row.get::<i64, _>(0),
                &package_json,
            )?;
        }
        let probe_cursor = rows.last().map(|item| item.cursor).unwrap_or(after_cursor);
        has_more = sqlx::query(&format!(
            "SELECT 1 FROM {CDN_RESOURCE_PACKAGE_TABLE}
             WHERE publication_cursor > ?
             LIMIT 1"
        ))
        .bind(probe_cursor)
        .fetch_optional(sqlite.pool())
        .await?
        .is_some();
    } else if let Some(postgres) = &state.postgres {
        let query = format!(
            r#"
            SELECT publication_cursor, package_json::text
            FROM {CDN_RESOURCE_PACKAGE_TABLE}
            WHERE publication_cursor > $1
            ORDER BY publication_cursor, resource_did
            LIMIT $2
            "#
        );
        let mut db_rows = sqlx::query(&query)
            .bind(after_cursor)
            .bind(page_limit)
            .fetch(postgres.pool());
        while let Some(row) = db_rows.try_next().await? {
            let package_json = row.get::<String, _>(1);
            push_resource_index_item(
                &mut rows,
                &mut page_bytes,
                row.get::<i64, _>(0),
                &package_json,
            )?;
        }
        let probe_cursor = rows.last().map(|item| item.cursor).unwrap_or(after_cursor);
        has_more = sqlx::query(&format!(
            "SELECT 1 FROM {CDN_RESOURCE_PACKAGE_TABLE}
             WHERE publication_cursor > $1
             LIMIT 1"
        ))
        .bind(probe_cursor)
        .fetch_optional(postgres.pool())
        .await?
        .is_some();
    } else {
        let mut indexed = state
            .data
            .read::<BTreeMap<String, ResourcePackage>>("resources/index.json")
            .unwrap_or_default()
            .into_values()
            .enumerate()
            .map(|(index, package)| ResourceCdnIndexItem {
                cursor: index as i64 + 1,
                package,
            })
            .filter(|item| item.cursor > after_cursor)
            .collect::<Vec<_>>();
        indexed.sort_by(|a, b| {
            a.cursor
                .cmp(&b.cursor)
                .then(a.package.resource_did.cmp(&b.package.resource_did))
        });
        has_more = indexed.len() > page_limit as usize;
        for item in indexed.into_iter().take(page_limit as usize) {
            let package_bytes = serde_json::to_vec(&item.package)?.len();
            if package_bytes > MAX_INDEX_PACKAGE_BYTES {
                return Err(anyhow::anyhow!("resource_index_package_too_large"));
            }
            page_bytes = page_bytes.saturating_add(package_bytes);
            if page_bytes > MAX_INDEX_PAGE_BYTES {
                return Err(anyhow::anyhow!("resource_index_page_too_large"));
            }
            rows.push(ResourceCdnIndexItem {
                cursor: item.cursor,
                package: item.package,
            });
        }
    }
    let next_cursor = rows.last().map(|item| item.cursor).unwrap_or(after_cursor);
    Ok(ResourceCdnIndexResponse {
        count: rows.len(),
        items: rows,
        after_cursor,
        next_cursor,
        has_more,
    })
}

pub(super) fn push_resource_index_item(
    rows: &mut Vec<ResourceCdnIndexItem>,
    page_bytes: &mut usize,
    cursor: i64,
    package_json: &str,
) -> Result<()> {
    let package_bytes = package_json.len();
    if package_bytes > MAX_INDEX_PACKAGE_BYTES {
        return Err(anyhow::anyhow!("resource_index_package_too_large"));
    }
    *page_bytes = page_bytes.saturating_add(package_bytes);
    if *page_bytes > MAX_INDEX_PAGE_BYTES {
        return Err(anyhow::anyhow!("resource_index_page_too_large"));
    }
    rows.push(ResourceCdnIndexItem {
        cursor,
        package: serde_json::from_str(package_json)?,
    });
    Ok(())
}

pub(super) async fn read_resource_index(state: &AppState) -> Result<Vec<ResourcePackage>> {
    if let Some(sqlite) = &state.sqlite {
        let rows = sqlx::query(&format!(
            "SELECT package_json FROM {CDN_RESOURCE_PACKAGE_TABLE} ORDER BY updated_at, resource_did"
        ))
        .fetch_all(sqlite.pool())
        .await?;
        return rows
            .into_iter()
            .map(|row| {
                serde_json::from_str::<ResourcePackage>(&row.get::<String, _>(0))
                    .map_err(anyhow::Error::from)
            })
            .collect();
    }
    if let Some(postgres) = &state.postgres {
        let rows = sqlx::query(&format!(
            "SELECT package_json::text FROM {CDN_RESOURCE_PACKAGE_TABLE} ORDER BY updated_at, resource_did"
        ))
        .fetch_all(postgres.pool())
        .await?;
        return rows
            .into_iter()
            .map(|row| {
                serde_json::from_str::<ResourcePackage>(&row.get::<String, _>(0))
                    .map_err(anyhow::Error::from)
            })
            .collect();
    }
    Ok(state
        .data
        .read::<BTreeMap<String, ResourcePackage>>("resources/index.json")
        .unwrap_or_default()
        .into_values()
        .collect())
}


pub(super) async fn read_publish_history_page(
    state: &AppState,
    after_key: Option<&str>,
    limit: i64,
) -> Result<(Vec<Value>, Option<String>, bool)> {
    let fetch_limit = limit.saturating_add(1);
    if let Some(sqlite) = &state.sqlite {
        let rows = sqlx::query(&format!(
            "SELECT history_key, item_json
             FROM {CDN_PUBLISH_HISTORY_TABLE}
             WHERE (? IS NULL OR history_key > ?)
             ORDER BY history_key
             LIMIT ?"
        ))
        .bind(after_key)
        .bind(after_key)
        .bind(fetch_limit)
        .fetch_all(sqlite.pool())
        .await?;
        let fetched_len = rows.len();
        let mut items = Vec::new();
        let mut next_key = None;
        for row in rows.into_iter().take(limit as usize) {
            next_key = Some(row.get::<String, _>(0));
            items.push(serde_json::from_str::<Value>(&row.get::<String, _>(1))?);
        }
        let has_more = fetched_len > limit as usize;
        return Ok((items, next_key, has_more));
    }
    if let Some(postgres) = &state.postgres {
        let rows = sqlx::query(&format!(
            "SELECT history_key, item_json::text
             FROM {CDN_PUBLISH_HISTORY_TABLE}
             WHERE ($1::text IS NULL OR history_key > $1)
             ORDER BY history_key
             LIMIT $2"
        ))
        .bind(after_key)
        .bind(fetch_limit)
        .fetch_all(postgres.pool())
        .await?;
        let fetched_len = rows.len();
        let mut items = Vec::new();
        let mut next_key = None;
        for row in rows.into_iter().take(limit as usize) {
            next_key = Some(row.get::<String, _>(0));
            items.push(serde_json::from_str::<Value>(&row.get::<String, _>(1))?);
        }
        let has_more = fetched_len > limit as usize;
        return Ok((items, next_key, has_more));
    }
    let history: Vec<Value> = state.data.read("publish-history.json").unwrap_or_default();
    let start = after_key
        .and_then(|key| key.parse::<usize>().ok())
        .unwrap_or(0);
    let mut items = history
        .into_iter()
        .skip(start)
        .take(limit as usize + 1)
        .collect::<Vec<_>>();
    let has_more = items.len() > limit as usize;
    if has_more {
        items.truncate(limit as usize);
    }
    let next_key = if has_more {
        Some((start + items.len()).to_string())
    } else {
        None
    };
    Ok((std::mem::take(&mut items), next_key, has_more))
}

pub(super) async fn read_resource_package_by_did(
    state: &AppState,
    did: &str,
) -> Result<Option<ResourcePackage>> {
    if let Some(sqlite) = &state.sqlite {
        let row = sqlx::query(&format!(
            "SELECT package_json FROM {CDN_RESOURCE_PACKAGE_TABLE} WHERE resource_did = ?"
        ))
        .bind(did)
        .fetch_optional(sqlite.pool())
        .await?;
        return row
            .map(|row| serde_json::from_str::<ResourcePackage>(&row.get::<String, _>(0)))
            .transpose()
            .map_err(Into::into);
    }
    if let Some(postgres) = &state.postgres {
        let row = sqlx::query(&format!(
            "SELECT package_json::text FROM {CDN_RESOURCE_PACKAGE_TABLE} WHERE resource_did = $1"
        ))
        .bind(did)
        .fetch_optional(postgres.pool())
        .await?;
        return row
            .map(|row| serde_json::from_str::<ResourcePackage>(&row.get::<String, _>(0)))
            .transpose()
            .map_err(Into::into);
    }
    Ok(None)
}

pub(super) async fn read_resource_packages_by_dids(
    state: &AppState,
    dids: &[String],
) -> Result<BTreeMap<String, ResourcePackage>> {
    if dids.is_empty() {
        return Ok(BTreeMap::new());
    }
    if let Some(sqlite) = &state.sqlite {
        let mut packages = BTreeMap::new();
        let mut response_bytes = 0_usize;
        for did in dids {
            let row = sqlx::query(&format!(
                "SELECT package_json FROM {CDN_RESOURCE_PACKAGE_TABLE} WHERE resource_did = ?"
            ))
            .bind(did)
            .fetch_optional(sqlite.pool())
            .await?;
            let Some(row) = row else {
                continue;
            };
            let package_json = row.get::<String, _>(0);
            if package_json.len() > MAX_BATCH_GET_PACKAGE_BYTES {
                return Err(anyhow::anyhow!("resource_package_too_large"));
            }
            response_bytes = response_bytes.saturating_add(package_json.len());
            if response_bytes > MAX_BATCH_GET_RESPONSE_BYTES {
                return Err(anyhow::anyhow!("batch_response_too_large"));
            }
            packages.insert(
                did.clone(),
                serde_json::from_str::<ResourcePackage>(&package_json)?,
            );
        }
        return Ok(packages);
    }
    if let Some(postgres) = &state.postgres {
        let mut packages = BTreeMap::new();
        let mut response_bytes = 0_usize;
        for did in dids {
            let row = sqlx::query(&format!(
                "SELECT package_json::text FROM {CDN_RESOURCE_PACKAGE_TABLE} WHERE resource_did = $1"
            ))
            .bind(did)
            .fetch_optional(postgres.pool())
            .await?;
            let Some(row) = row else {
                continue;
            };
            let package_json = row.get::<String, _>(0);
            let package_bytes = package_json.len();
            if package_bytes > MAX_BATCH_GET_PACKAGE_BYTES {
                return Err(anyhow::anyhow!("resource_package_too_large"));
            }
            response_bytes = response_bytes.saturating_add(package_bytes);
            if response_bytes > MAX_BATCH_GET_RESPONSE_BYTES {
                return Err(anyhow::anyhow!("batch_response_too_large"));
            }
            packages.insert(
                did.clone(),
                serde_json::from_str::<ResourcePackage>(&package_json)?,
            );
        }
        return Ok(packages);
    }
    let index = state
        .data
        .read::<BTreeMap<String, ResourcePackage>>("resources/index.json")
        .unwrap_or_default();
    Ok(dids
        .iter()
        .filter_map(|did| index.get(did).map(|package| (did.clone(), package.clone())))
        .collect())
}

pub(super) async fn read_by_did<T: serde::de::DeserializeOwned>(
    state: &AppState,
    kind: &str,
    did: &str,
) -> ApiResult<T> {
    if state.sqlite.is_some() || state.postgres.is_some() {
        let package = read_resource_package_by_did(state, did)
            .await
            .map_err(ApiError::internal)?;
        if let Some(package) = package {
            let value = match kind {
                "resources" => serde_json::to_value(package),
                "documents" => serde_json::to_value(package.did_document),
                "metadata" => serde_json::to_value(package.metadata),
                _ => Err(serde_json::Error::io(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "unsupported CDN resource kind",
                ))),
            }
            .map_err(|err| ApiError::internal(err.into()))?;
            return serde_json::from_value(value)
                .map(Json)
                .map_err(|err| ApiError::internal(err.into()));
        }
    }
    state
        .data
        .read(format!("{kind}/{}", did_to_file_name(did)))
        .map(Json)
        .map_err(|_| ApiError::not_found(format!("{kind} not found for {did}")))
}

