// Copyright (c) 2026 OpenAgenet contributors
//
// Initial author: JINLIANG XU
// Email: jlxufly@gmail.com

use super::*;

pub(super) async fn publish_resource(
    State(state): State<AppState>,
    Json(request): Json<ResourceCdnPublishRequest>,
) -> ApiResult<serde_json::Value> {
    let root_document = load_trusted_root_document(&state)?;
    verify_signed_request_envelope(
        &request.upstream_auth,
        &request.package,
        &state.config.security.trusted_upstream.root_did,
        &root_document,
        &trusted_resource_upstream_policy(&state, PATH_CDN_RESOURCES),
        Utc::now(),
    )
    .map_err(|err| {
        eprintln!("cdn trusted upstream verification failed: {err}");
        ApiError::bad_request(err.to_string())
    })?;
    let package = request.package;
    validate_publishable_resource(&state, &package)?;
    persist_published_resource(&state, &package)
        .await
        .map_err(ApiError::internal)?;
    let publication_cursor = next_publication_cursor(&state)
        .await
        .map_err(ApiError::internal)?;
    upsert_resource_index(&state, publication_cursor, &package)
        .await
        .map_err(ApiError::internal)?;
    let history_item = json!({
        "resourceDid": package.resource_did,
        "resourceType": package.resource_type,
        "version": package.package_version,
        "publicationCursor": publication_cursor,
        "requestId": request.upstream_auth.request_id,
        "publishedAt": Utc::now()
    });
    append_publish_history(&state, history_item)
        .await
        .map_err(ApiError::internal)?;
    Ok(Json(json!({
        "status": "published",
        "resourceDid": package.resource_did,
        "resourceType": package.resource_type,
        "packageVersion": package.package_version,
        "publicationCursor": publication_cursor
    })))
}

pub(super) async fn publish_resources_batch(
    State(state): State<AppState>,
    Json(request): Json<ResourceCdnBatchPublishRequest>,
) -> ApiResult<serde_json::Value> {
    if request.items.is_empty() {
        return Err(ApiError::bad_request("empty_batch"));
    }
    let root_document = load_trusted_root_document(&state)?;
    verify_signed_request_envelope(
        &request.upstream_auth,
        &request.items,
        &state.config.security.trusted_upstream.root_did,
        &root_document,
        &trusted_resource_upstream_policy(&state, PATH_CDN_RESOURCES_BATCH),
        Utc::now(),
    )
    .map_err(|err| {
        eprintln!("cdn trusted upstream batch verification failed: {err}");
        ApiError::bad_request(err.to_string())
    })?;

    let mut accepted = Vec::with_capacity(request.items.len());
    let mut failed = Vec::new();
    for item in request.items {
        match validate_publishable_resource(&state, &item.package) {
            Ok(()) => accepted.push(item),
            Err(err) => failed.push(json!({
                "resourceDid": item.package.resource_did,
                "publicationCursor": item.publication_cursor,
                "error": err.message
            })),
        }
    }
    persist_published_resources_batch(&state, &accepted)
        .await
        .map_err(ApiError::internal)?;
    append_publish_history_batch(&state, &accepted, &request.upstream_auth.request_id)
        .await
        .map_err(ApiError::internal)?;

    Ok(Json(json!({
        "status": if failed.is_empty() { "published" } else { "partial" },
        "acceptedCount": accepted.len(),
        "failedCount": failed.len(),
        "items": accepted.iter().map(|item| json!({
            "resourceDid": item.package.resource_did,
            "resourceType": item.package.resource_type,
            "packageVersion": item.package.package_version,
            "publicationCursor": item.publication_cursor,
            "status": "published"
        })).collect::<Vec<_>>(),
        "failed": failed
    })))
}

pub(super) fn validate_publishable_resource(
    state: &AppState,
    package: &ResourcePackage,
) -> std::result::Result<(), ApiError> {
    package
        .verify_did_document_hash()
        .and_then(|_| package.verify_metadata_hash())
        .and_then(|_| package.verify_package_hash())
        .and_then(|_| package.verify_resource_type_consistency())
        .and_then(|_| package.verify_metadata_consistency())
        .and_then(|_| package.verify_root_claim_binding())
        .map_err(|err| ApiError::bad_request(err.to_string()))?;
    if package.root_proof.root_did != state.config.security.trusted_upstream.root_did {
        return Err(ApiError::bad_request("trusted_upstream_root_did_mismatch"));
    }
    Ok(())
}

pub(super) async fn persist_published_resource(
    state: &AppState,
    package: &ResourcePackage,
) -> Result<()> {
    let file = did_to_file_name(&package.resource_did);
    state
        .data
        .write(format!("documents/{file}"), &package.did_document)?;
    state
        .data
        .write(format!("metadata/{file}"), &package.metadata)?;
    state.data.write(format!("resources/{file}"), package)?;
    Ok(())
}

pub(super) async fn persist_published_resources_batch(
    state: &AppState,
    items: &[ResourceCdnPublishBatchItem],
) -> Result<()> {
    let items = dedupe_publish_items_by_did(items);
    if state.sqlite.is_none() && state.postgres.is_none() {
        for item in &items {
            let package = &item.package;
            let file = did_to_file_name(&package.resource_did);
            state
                .data
                .write(format!("documents/{file}"), &package.did_document)?;
            state
                .data
                .write(format!("metadata/{file}"), &package.metadata)?;
            state.data.write(format!("resources/{file}"), package)?;
        }
    }
    upsert_resource_index_batch(state, &items).await
}

pub(super) fn dedupe_publish_items_by_did(
    items: &[ResourceCdnPublishBatchItem],
) -> Vec<ResourceCdnPublishBatchItem> {
    let mut deduped = BTreeMap::<String, ResourceCdnPublishBatchItem>::new();
    for item in items {
        let did = item.package.resource_did.clone();
        match deduped.get(&did) {
            Some(existing) if existing.publication_cursor >= item.publication_cursor => {}
            _ => {
                deduped.insert(did, item.clone());
            }
        }
    }
    deduped.into_values().collect()
}

pub(super) async fn next_publication_cursor(state: &AppState) -> Result<i64> {
    if let Some(sqlite) = &state.sqlite {
        let row = sqlx::query(&format!(
            "SELECT COALESCE(MAX(publication_cursor), 0) + 1 FROM {CDN_RESOURCE_PACKAGE_TABLE}"
        ))
        .fetch_one(sqlite.pool())
        .await?;
        return Ok(row.get::<i64, _>(0));
    }
    if let Some(postgres) = &state.postgres {
        let row = sqlx::query(&format!(
            "SELECT COALESCE(MAX(publication_cursor), 0) + 1 FROM {CDN_RESOURCE_PACKAGE_TABLE}"
        ))
        .fetch_one(postgres.pool())
        .await?;
        return Ok(row.get::<i64, _>(0));
    }
    let count = state
        .data
        .read::<BTreeMap<String, ResourcePackage>>("resources/index.json")
        .unwrap_or_default()
        .len();
    Ok(count as i64 + 1)
}

pub(super) async fn upsert_resource_index(
    state: &AppState,
    publication_cursor: i64,
    package: &ResourcePackage,
) -> Result<()> {
    upsert_resource_index_batch(
        state,
        &[ResourceCdnPublishBatchItem {
            publication_cursor,
            package: package.clone(),
        }],
    )
    .await
}

pub(super) async fn upsert_resource_index_batch(
    state: &AppState,
    items: &[ResourceCdnPublishBatchItem],
) -> Result<()> {
    if items.is_empty() {
        return Ok(());
    }
    let updated_at = Utc::now();
    let updated_at_text = updated_at.to_rfc3339();
    if let Some(sqlite) = &state.sqlite {
        let rows = items
            .iter()
            .map(|item| {
                Ok::<_, anyhow::Error>((
                    item.package.resource_did.clone(),
                    item.publication_cursor,
                    item.package.resource_type.as_str().to_owned(),
                    item.package.package_version.clone(),
                    serde_json::to_string(&item.package)?,
                ))
            })
            .collect::<Result<Vec<_>>>()?;
        let mut tx = sqlite.pool().begin().await?;
        for chunk in rows.chunks(250) {
            let mut builder = QueryBuilder::<Sqlite>::new(format!(
                "INSERT INTO {CDN_RESOURCE_PACKAGE_TABLE}(resource_did, publication_cursor, resource_type, package_version, package_json, updated_at) "
            ));
            builder.push_values(
                chunk,
                |mut row,
                 (
                    resource_did,
                    publication_cursor,
                    resource_type,
                    package_version,
                    package_json,
                )| {
                    row.push_bind(resource_did)
                        .push_bind(publication_cursor)
                        .push_bind(resource_type)
                        .push_bind(package_version)
                        .push_bind(package_json)
                        .push_bind(&updated_at_text);
                },
            );
            builder.push(
                r#"
                ON CONFLICT(resource_did)
                DO UPDATE SET
                    publication_cursor = MAX(cdn_resource_packages.publication_cursor, excluded.publication_cursor),
                    resource_type = excluded.resource_type,
                    package_version = excluded.package_version,
                    package_json = excluded.package_json,
                    updated_at = excluded.updated_at
                "#,
            );
            builder.build().execute(&mut *tx).await?;
        }
        tx.commit().await?;
        upsert_root_meta(state, "root_did", &items[0].package.root_proof.root_did).await?;
        upsert_root_meta(state, "generated_at", &updated_at_text).await?;
        return Ok(());
    }
    if let Some(postgres) = &state.postgres {
        let rows = items
            .iter()
            .map(|item| {
                Ok::<_, anyhow::Error>((
                    item.package.resource_did.clone(),
                    item.publication_cursor,
                    item.package.resource_type.as_str().to_owned(),
                    item.package.package_version.clone(),
                    serde_json::to_value(&item.package)?,
                ))
            })
            .collect::<Result<Vec<_>>>()?;
        let mut tx = postgres.pool().begin().await?;
        for chunk in rows.chunks(250) {
            let mut builder = QueryBuilder::<Postgres>::new(format!(
                "INSERT INTO {CDN_RESOURCE_PACKAGE_TABLE}(resource_did, publication_cursor, resource_type, package_version, package_json, updated_at) "
            ));
            builder.push_values(
                chunk,
                |mut row,
                 (
                    resource_did,
                    publication_cursor,
                    resource_type,
                    package_version,
                    package_json,
                )| {
                    row.push_bind(resource_did)
                        .push_bind(publication_cursor)
                        .push_bind(resource_type)
                        .push_bind(package_version)
                        .push_bind(package_json)
                        .push_bind(updated_at);
                },
            );
            builder.push(format!(
                r#"
                ON CONFLICT(resource_did)
                DO UPDATE SET
                    publication_cursor = GREATEST({CDN_RESOURCE_PACKAGE_TABLE}.publication_cursor, excluded.publication_cursor),
                    resource_type = excluded.resource_type,
                    package_version = excluded.package_version,
                    package_json = excluded.package_json,
                    updated_at = excluded.updated_at
                "#
            ));
            builder.build().execute(&mut *tx).await?;
        }
        tx.commit().await?;
        upsert_root_meta(state, "root_did", &items[0].package.root_proof.root_did).await?;
        upsert_root_meta(state, "generated_at", &updated_at_text).await?;
        return Ok(());
    }
    let mut index = state
        .data
        .read::<BTreeMap<String, ResourcePackage>>("resources/index.json")
        .unwrap_or_default();
    for item in items {
        index.insert(item.package.resource_did.clone(), item.package.clone());
    }
    state.data.write("resources/index.json", &index)?;
    upsert_root_meta(state, "root_did", &items[0].package.root_proof.root_did).await?;
    upsert_root_meta(state, "generated_at", &Utc::now().to_rfc3339()).await?;
    Ok(())
}

pub(super) async fn read_root_meta(state: &AppState, key: &str) -> Result<Option<String>> {
    if let Some(sqlite) = &state.sqlite {
        return Ok(sqlx::query(&format!(
            "SELECT meta_value FROM {CDN_ROOT_META_TABLE} WHERE meta_key = ?"
        ))
        .bind(key)
        .fetch_optional(sqlite.pool())
        .await?
        .map(|row| row.get::<String, _>(0)));
    }
    if let Some(postgres) = &state.postgres {
        return Ok(sqlx::query(&format!(
            "SELECT meta_value FROM {CDN_ROOT_META_TABLE} WHERE meta_key = $1"
        ))
        .bind(key)
        .fetch_optional(postgres.pool())
        .await?
        .map(|row| row.get::<String, _>(0)));
    }
    Ok(None)
}

pub(super) async fn upsert_root_meta(state: &AppState, key: &str, value: &str) -> Result<()> {
    if let Some(sqlite) = &state.sqlite {
        sqlx::query(&format!(
            r#"
            INSERT INTO {CDN_ROOT_META_TABLE}(meta_key, meta_value, updated_at)
            VALUES (?, ?, ?)
            ON CONFLICT(meta_key)
            DO UPDATE SET meta_value = excluded.meta_value, updated_at = excluded.updated_at
            "#
        ))
        .bind(key)
        .bind(value)
        .bind(Utc::now().to_rfc3339())
        .execute(sqlite.pool())
        .await?;
        return Ok(());
    }
    if let Some(postgres) = &state.postgres {
        sqlx::query(&format!(
            r#"
            INSERT INTO {CDN_ROOT_META_TABLE}(meta_key, meta_value, updated_at)
            VALUES ($1, $2, $3::timestamptz)
            ON CONFLICT(meta_key)
            DO UPDATE SET meta_value = excluded.meta_value, updated_at = excluded.updated_at
            "#
        ))
        .bind(key)
        .bind(value)
        .bind(Utc::now())
        .execute(postgres.pool())
        .await?;
    }
    Ok(())
}

pub(super) async fn append_publish_history(state: &AppState, item: Value) -> Result<()> {
    append_publish_history_values(state, &[item]).await
}

pub(super) async fn append_publish_history_batch(
    state: &AppState,
    items: &[ResourceCdnPublishBatchItem],
    request_id: &str,
) -> Result<()> {
    let now = Utc::now();
    let history = items
        .iter()
        .map(|item| {
            json!({
                "resourceDid": item.package.resource_did,
                "resourceType": item.package.resource_type,
                "version": item.package.package_version,
                "publicationCursor": item.publication_cursor,
                "requestId": request_id,
                "publishedAt": now
            })
        })
        .collect::<Vec<_>>();
    append_publish_history_values(state, &history).await
}

pub(super) async fn append_publish_history_values(state: &AppState, items: &[Value]) -> Result<()> {
    if items.is_empty() {
        return Ok(());
    }
    if let Some(sqlite) = &state.sqlite {
        let mut tx = sqlite.pool().begin().await?;
        for (offset, item) in items.iter().enumerate() {
            sqlx::query(&format!(
                "INSERT INTO {CDN_PUBLISH_HISTORY_TABLE}(history_key, item_json, published_at) VALUES (?, ?, ?)"
            ))
            .bind(format!(
                "{}-{offset}",
                Utc::now().timestamp_nanos_opt().unwrap_or_default()
            ))
            .bind(serde_json::to_string(item)?)
            .bind(Utc::now())
            .execute(&mut *tx)
            .await?;
        }
        tx.commit().await?;
        return Ok(());
    }
    if let Some(postgres) = &state.postgres {
        let mut tx = postgres.pool().begin().await?;
        for (offset, item) in items.iter().enumerate() {
            sqlx::query(&format!(
                "INSERT INTO {CDN_PUBLISH_HISTORY_TABLE}(history_key, item_json, published_at) VALUES ($1, $2::jsonb, $3::timestamptz)"
            ))
            .bind(format!(
                "{}-{offset}",
                Utc::now().timestamp_nanos_opt().unwrap_or_default()
            ))
            .bind(serde_json::to_string(item)?)
            .bind(Utc::now().to_rfc3339())
            .execute(&mut *tx)
            .await?;
        }
        tx.commit().await?;
        return Ok(());
    }
    let mut history: Vec<Value> = state.data.read("publish-history.json").unwrap_or_default();
    history.extend(items.iter().cloned());
    state.data.write("publish-history.json", &history)?;
    Ok(())
}
