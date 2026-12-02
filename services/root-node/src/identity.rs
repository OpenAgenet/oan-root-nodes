// Copyright (c) 2026 OpenAgenet contributors
//
// Initial author: JINLIANG XU
// Email: jlxufly@gmail.com

use super::*;

pub(super) async fn api_identity_directory(State(state): State<AppState>) -> ApiResult<Value> {
    let items = read_identity_directory_projections(&state)
        .await
        .map_err(ApiError::internal)?;
    let generated_at = Utc::now().to_rfc3339();
    Ok(Json(json!({
        "version": "1.0",
        "rootDid": state.root_did,
        "generatedAt": generated_at,
        "sourceVersion": items.iter().map(|item| item.directory_revision).max().unwrap_or_default(),
        "nextCursor": null,
        "items": items,
    })))
}

pub(super) async fn read_identity_directory_projections(
    state: &AppState,
) -> Result<Vec<ForumIdentityDirectoryItem>> {
    if let Some(sqlite) = &state.sqlite {
        let rows = sqlx::query(&format!(
            r#"
            SELECT identity_did, status, resource_count, public_keys_json,
                   updated_at, directory_revision
            FROM {ROOT_IDENTITY_DIRECTORY_TABLE}
            ORDER BY identity_did
            "#
        ))
        .fetch_all(sqlite.pool())
        .await?;
        return rows
            .into_iter()
            .map(|row| {
                Ok(ForumIdentityDirectoryItem {
                    did: row.get::<String, _>(0),
                    status: row.get::<String, _>(1),
                    resource_count: row.get::<i64, _>(2).max(0) as usize,
                    public_keys: serde_json::from_str(&row.get::<String, _>(3))?,
                    updated_at: row.get::<String, _>(4),
                    directory_revision: row.get::<i64, _>(5),
                })
            })
            .collect();
    }
    if let Some(postgres) = &state.postgres {
        let rows = sqlx::query(&format!(
            r#"
            SELECT identity_did, status, resource_count, public_keys_json::text,
                   to_char(updated_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"'),
                   directory_revision
            FROM {ROOT_IDENTITY_DIRECTORY_TABLE}
            ORDER BY identity_did
            "#
        ))
        .fetch_all(postgres.pool())
        .await?;
        return rows
            .into_iter()
            .map(|row| {
                Ok(ForumIdentityDirectoryItem {
                    did: row.get::<String, _>(0),
                    status: row.get::<String, _>(1),
                    resource_count: row.get::<i64, _>(2).max(0) as usize,
                    public_keys: serde_json::from_str(&row.get::<String, _>(3))?,
                    updated_at: row.get::<String, _>(4),
                    directory_revision: row.get::<i64, _>(5),
                })
            })
            .collect();
    }
    Ok(Vec::new())
}

pub(super) fn parse_identity_timestamp(value: &str) -> Result<DateTime<Utc>> {
    Ok(DateTime::parse_from_rfc3339(value)?.with_timezone(&Utc))
}

pub(super) fn identity_did_for_package(package: &ResourcePackage) -> Option<String> {
    package
        .did_document
        .oan_metadata
        .as_ref()
        .and_then(|metadata| {
            metadata
                .controller_did
                .as_deref()
                .or(metadata.publisher_did.as_deref())
        })
        .filter(|did| did.starts_with("did:oan:"))
        .map(ToOwned::to_owned)
        .or_else(|| {
            package
                .metadata
                .subject_did
                .as_ref()
                .filter(|did| did.starts_with("did:oan:"))
                .cloned()
        })
        .or_else(|| {
            package
                .resource_did
                .starts_with("did:oan:")
                .then(|| package.resource_did.clone())
        })
}

pub(super) async fn bootstrap_identity_directory_projection(state: &AppState) -> Result<()> {
    if state.sqlite.is_none() && state.postgres.is_none() {
        return Ok(());
    }
    if identity_directory_is_empty(state).await? {
        upsert_identity_bootstrap_state(state, "resource_projection", "running", 0, None).await?;
        upsert_identity_bootstrap_state(state, "binding_projection", "running", 0, None).await?;
    }
    backfill_identity_resource_projections(state, 100).await?;
    bootstrap_identity_binding_projections(state).await
}

pub(super) async fn identity_directory_is_empty(state: &AppState) -> Result<bool> {
    if let Some(sqlite) = &state.sqlite {
        return Ok(sqlx::query(&format!(
            "SELECT 1 FROM {ROOT_IDENTITY_DIRECTORY_TABLE} LIMIT 1"
        ))
        .fetch_optional(sqlite.pool())
        .await?
        .is_none());
    }
    if let Some(postgres) = &state.postgres {
        return Ok(sqlx::query(&format!(
            "SELECT 1 FROM {ROOT_IDENTITY_DIRECTORY_TABLE} LIMIT 1"
        ))
        .fetch_optional(postgres.pool())
        .await?
        .is_none());
    }
    Ok(true)
}

pub(super) async fn bootstrap_identity_binding_projections(state: &AppState) -> Result<()> {
    if identity_bootstrap_status(state, "binding_projection")
        .await?
        .as_deref()
        == Some("complete")
    {
        return Ok(());
    }
    let result = async {
        for binding in load_verified_authority_bindings(state)?.into_values() {
            if binding.status == "active" {
                upsert_identity_binding_projection(state, &binding).await?;
            }
        }
        Ok::<(), anyhow::Error>(())
    }
    .await;
    match result {
        Ok(()) => {
            upsert_identity_bootstrap_state(state, "binding_projection", "complete", 0, None).await
        }
        Err(err) => {
            upsert_identity_bootstrap_state(
                state,
                "binding_projection",
                "failed",
                0,
                Some(&err.to_string()),
            )
            .await?;
            Err(err)
        }
    }
}

pub(super) async fn identity_bootstrap_status(
    state: &AppState,
    name: &str,
) -> Result<Option<String>> {
    if let Some(sqlite) = &state.sqlite {
        let row = sqlx::query(&format!(
            "SELECT status FROM {ROOT_IDENTITY_BOOTSTRAP_STATE_TABLE} WHERE name = ?"
        ))
        .bind(name)
        .fetch_optional(sqlite.pool())
        .await?;
        return Ok(row.map(|row| row.get::<String, _>(0)));
    }
    if let Some(postgres) = &state.postgres {
        let row = sqlx::query(&format!(
            "SELECT status FROM {ROOT_IDENTITY_BOOTSTRAP_STATE_TABLE} WHERE name = $1"
        ))
        .bind(name)
        .fetch_optional(postgres.pool())
        .await?;
        return Ok(row.map(|row| row.get::<String, _>(0)));
    }
    Ok(None)
}

pub(super) async fn identity_bootstrap_last_cursor(state: &AppState, name: &str) -> Result<i64> {
    if let Some(sqlite) = &state.sqlite {
        let row = sqlx::query(&format!(
            "SELECT last_cursor FROM {ROOT_IDENTITY_BOOTSTRAP_STATE_TABLE} WHERE name = ?"
        ))
        .bind(name)
        .fetch_optional(sqlite.pool())
        .await?;
        return Ok(row.map(|row| row.get::<i64, _>(0)).unwrap_or_default());
    }
    if let Some(postgres) = &state.postgres {
        let row = sqlx::query(&format!(
            "SELECT last_cursor FROM {ROOT_IDENTITY_BOOTSTRAP_STATE_TABLE} WHERE name = $1"
        ))
        .bind(name)
        .fetch_optional(postgres.pool())
        .await?;
        return Ok(row.map(|row| row.get::<i64, _>(0)).unwrap_or_default());
    }
    Ok(0)
}

pub(super) async fn upsert_identity_bootstrap_state(
    state: &AppState,
    name: &str,
    status: &str,
    last_cursor: i64,
    last_error: Option<&str>,
) -> Result<()> {
    let updated_at = Utc::now().to_rfc3339();
    if let Some(sqlite) = &state.sqlite {
        sqlx::query(&format!(
            r#"
            INSERT INTO {ROOT_IDENTITY_BOOTSTRAP_STATE_TABLE}(
                name, status, last_cursor, updated_at, last_error
            )
            VALUES (?, ?, ?, ?, ?)
            ON CONFLICT(name)
            DO UPDATE SET
                status = excluded.status,
                last_cursor = excluded.last_cursor,
                updated_at = excluded.updated_at,
                last_error = excluded.last_error
            "#
        ))
        .bind(name)
        .bind(status)
        .bind(last_cursor)
        .bind(&updated_at)
        .bind(last_error)
        .execute(sqlite.pool())
        .await?;
        return Ok(());
    }
    if let Some(postgres) = &state.postgres {
        sqlx::query(&format!(
            r#"
            INSERT INTO {ROOT_IDENTITY_BOOTSTRAP_STATE_TABLE}(
                name, status, last_cursor, updated_at, last_error
            )
            VALUES ($1, $2, $3, $4::timestamptz, $5)
            ON CONFLICT(name)
            DO UPDATE SET
                status = excluded.status,
                last_cursor = excluded.last_cursor,
                updated_at = excluded.updated_at,
                last_error = excluded.last_error
            "#
        ))
        .bind(name)
        .bind(status)
        .bind(last_cursor)
        .bind(&updated_at)
        .bind(last_error)
        .execute(postgres.pool())
        .await?;
    }
    Ok(())
}

pub(super) async fn bootstrap_resource_projection_done(state: &AppState) -> Result<bool> {
    Ok(identity_bootstrap_status(state, "resource_projection")
        .await?
        .as_deref()
        == Some("complete"))
}

pub(super) async fn mark_resource_projection_failed(
    state: &AppState,
    cursor: i64,
    error: &anyhow::Error,
) -> Result<()> {
    upsert_identity_bootstrap_state(
        state,
        "resource_projection",
        "failed",
        cursor,
        Some(&error.to_string()),
    )
    .await
}

pub(super) async fn mark_resource_projection_progress(state: &AppState, cursor: i64) -> Result<()> {
    upsert_identity_bootstrap_state(state, "resource_projection", "running", cursor, None).await
}

pub(super) async fn mark_resource_projection_complete(state: &AppState, cursor: i64) -> Result<()> {
    upsert_identity_bootstrap_state(state, "resource_projection", "complete", cursor, None).await
}

pub(super) async fn backfill_identity_resource_projections(
    state: &AppState,
    batch_size: i64,
) -> Result<()> {
    if bootstrap_resource_projection_done(state).await? {
        return Ok(());
    }
    let mut after_cursor = identity_bootstrap_last_cursor(state, "resource_projection").await?;
    loop {
        let batch = latest_identity_backfill_batch(state, after_cursor, batch_size).await?;
        if batch.is_empty() {
            mark_resource_projection_complete(state, after_cursor).await?;
            break;
        }
        for item in batch {
            let item_cursor = item.publication_cursor;
            if let Err(err) = upsert_identity_resource_projection(state, &item.package).await {
                mark_resource_projection_failed(state, after_cursor, &err).await?;
                return Err(err);
            }
            after_cursor = item_cursor;
            mark_resource_projection_progress(state, after_cursor).await?;
        }
    }
    Ok(())
}

pub(super) async fn latest_identity_backfill_batch(
    state: &AppState,
    after_cursor: i64,
    limit: i64,
) -> Result<Vec<IdentityBackfillPackage>> {
    if let Some(sqlite) = &state.sqlite {
        let rows = sqlx::query(&format!(
            r#"
            SELECT versions.publication_cursor, versions.package_json
            FROM {ROOT_SUBJECT_LATEST_TABLE} AS latest
            JOIN {ROOT_SUBJECT_VERSION_TABLE} AS versions
              ON versions.subject_did = latest.subject_did
             AND versions.version = latest.current_version
            WHERE versions.publication_cursor > ?
            ORDER BY versions.publication_cursor
            LIMIT ?
            "#
        ))
        .bind(after_cursor)
        .bind(limit)
        .fetch_all(sqlite.pool())
        .await?;
        return rows
            .into_iter()
            .map(|row| {
                Ok(IdentityBackfillPackage {
                    publication_cursor: row.get::<i64, _>(0),
                    package: serde_json::from_str::<ResourcePackage>(&row.get::<String, _>(1))?,
                })
            })
            .collect();
    }
    if let Some(postgres) = &state.postgres {
        let rows = sqlx::query(&format!(
            r#"
            SELECT versions.publication_cursor, versions.package_json::text
            FROM {ROOT_SUBJECT_LATEST_TABLE} AS latest
            JOIN {ROOT_SUBJECT_VERSION_TABLE} AS versions
              ON versions.subject_did = latest.subject_did
             AND versions.version = latest.current_version
            WHERE versions.publication_cursor > $1
            ORDER BY versions.publication_cursor
            LIMIT $2
            "#
        ))
        .bind(after_cursor)
        .bind(limit)
        .fetch_all(postgres.pool())
        .await?;
        return rows
            .into_iter()
            .map(|row| {
                Ok(IdentityBackfillPackage {
                    publication_cursor: row.get::<i64, _>(0),
                    package: serde_json::from_str::<ResourcePackage>(&row.get::<String, _>(1))?,
                })
            })
            .collect();
    }
    Ok(Vec::new())
}

pub(super) fn resource_type_label(resource_type: &ResourceType) -> String {
    serde_json::to_value(resource_type)
        .ok()
        .and_then(|value| value.as_str().map(ToOwned::to_owned))
        .unwrap_or_else(|| "unknown".to_owned())
}

pub(super) fn identity_projection_from_package(
    package: &ResourcePackage,
) -> Option<IdentityResourceProjection> {
    let identity_did = identity_did_for_package(package)?;
    Some(IdentityResourceProjection {
        identity_did,
        resource_did: package.resource_did.clone(),
        resource_type: resource_type_label(&package.resource_type),
        did_document_hash: package.did_document_hash.clone(),
        package_version: package.package_version.clone(),
        publication_cursor: 0,
        accepted_at: Utc::now(),
        eligible: true,
    })
}

pub(super) async fn upsert_identity_resource_projection(
    state: &AppState,
    package: &ResourcePackage,
) -> Result<()> {
    let Some(mut projection) = identity_projection_from_package(package) else {
        return Ok(());
    };
    let previous_identity_did =
        current_identity_did_for_resource(state, &package.resource_did).await?;
    projection.accepted_at = current_latest_accepted_at(state, &package.resource_did)
        .await?
        .unwrap_or(projection.accepted_at);
    projection.publication_cursor = current_latest_publication_cursor(state, &package.resource_did)
        .await?
        .unwrap_or_default();
    projection.eligible = true;
    let updated_at = Utc::now();
    if let Some(sqlite) = &state.sqlite {
        sqlx::query(&format!(
            r#"
            INSERT INTO {ROOT_IDENTITY_RESOURCE_TABLE}(
                resource_did, identity_did, resource_type, did_document_hash,
                package_version, publication_cursor, accepted_at, eligible, updated_at
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(resource_did)
            DO UPDATE SET
                identity_did = excluded.identity_did,
                resource_type = excluded.resource_type,
                did_document_hash = excluded.did_document_hash,
                package_version = excluded.package_version,
                publication_cursor = excluded.publication_cursor,
                accepted_at = excluded.accepted_at,
                eligible = excluded.eligible,
                updated_at = excluded.updated_at
            "#
        ))
        .bind(&projection.resource_did)
        .bind(&projection.identity_did)
        .bind(&projection.resource_type)
        .bind(&projection.did_document_hash)
        .bind(&projection.package_version)
        .bind(projection.publication_cursor)
        .bind(projection.accepted_at.to_rfc3339())
        .bind(if projection.eligible { 1_i64 } else { 0_i64 })
        .bind(updated_at.to_rfc3339())
        .execute(sqlite.pool())
        .await?;
    } else if let Some(postgres) = &state.postgres {
        sqlx::query(&format!(
            r#"
            INSERT INTO {ROOT_IDENTITY_RESOURCE_TABLE}(
                resource_did, identity_did, resource_type, did_document_hash,
                package_version, publication_cursor, accepted_at, eligible, updated_at
            )
            VALUES ($1, $2, $3, $4, $5, $6, $7::timestamptz, $8, $9::timestamptz)
            ON CONFLICT(resource_did)
            DO UPDATE SET
                identity_did = excluded.identity_did,
                resource_type = excluded.resource_type,
                did_document_hash = excluded.did_document_hash,
                package_version = excluded.package_version,
                publication_cursor = excluded.publication_cursor,
                accepted_at = excluded.accepted_at,
                eligible = excluded.eligible,
                updated_at = excluded.updated_at
            "#
        ))
        .bind(&projection.resource_did)
        .bind(&projection.identity_did)
        .bind(&projection.resource_type)
        .bind(&projection.did_document_hash)
        .bind(&projection.package_version)
        .bind(projection.publication_cursor)
        .bind(projection.accepted_at.to_rfc3339())
        .bind(projection.eligible)
        .bind(updated_at.to_rfc3339())
        .execute(postgres.pool())
        .await?;
    }
    if projection.eligible {
        let keys = public_keys_from_did_document(&package.did_document, &projection.identity_did);
        upsert_identity_directory_entry(state, &projection.identity_did, keys).await?;
    } else {
        refresh_identity_directory_entry_if_exists(state, &projection.identity_did).await?;
    }
    if previous_identity_did.as_deref() != Some(projection.identity_did.as_str()) {
        if let Some(previous_identity_did) = previous_identity_did {
            refresh_identity_directory_entry_if_exists(state, &previous_identity_did).await?;
        }
    }
    Ok(())
}

pub(super) async fn current_identity_did_for_resource(
    state: &AppState,
    resource_did: &str,
) -> Result<Option<String>> {
    if let Some(sqlite) = &state.sqlite {
        let row = sqlx::query(&format!(
            "SELECT identity_did FROM {ROOT_IDENTITY_RESOURCE_TABLE} WHERE resource_did = ?"
        ))
        .bind(resource_did)
        .fetch_optional(sqlite.pool())
        .await?;
        return Ok(row.map(|row| row.get::<String, _>(0)));
    }
    if let Some(postgres) = &state.postgres {
        let row = sqlx::query(&format!(
            "SELECT identity_did FROM {ROOT_IDENTITY_RESOURCE_TABLE} WHERE resource_did = $1"
        ))
        .bind(resource_did)
        .fetch_optional(postgres.pool())
        .await?;
        return Ok(row.map(|row| row.get::<String, _>(0)));
    }
    Ok(None)
}

pub(super) fn public_keys_from_did_document(
    document: &DidDocument,
    identity_did: &str,
) -> Vec<ForumIdentityPublicKey> {
    document
        .verification_method
        .iter()
        .filter(|method| method.controller == identity_did)
        .map(|method| ForumIdentityPublicKey {
            id: method.id.clone(),
            controller: method.controller.clone(),
            public_key_jwk: method.public_key_jwk.clone(),
            public_key_multibase: method.public_key_multibase.clone(),
        })
        .collect()
}

pub(super) async fn refresh_identity_directory_entry_if_exists(
    state: &AppState,
    identity_did: &str,
) -> Result<()> {
    let exists = if let Some(sqlite) = &state.sqlite {
        sqlx::query(&format!(
            "SELECT 1 FROM {ROOT_IDENTITY_DIRECTORY_TABLE} WHERE identity_did = ?"
        ))
        .bind(identity_did)
        .fetch_optional(sqlite.pool())
        .await?
        .is_some()
    } else if let Some(postgres) = &state.postgres {
        sqlx::query(&format!(
            "SELECT 1 FROM {ROOT_IDENTITY_DIRECTORY_TABLE} WHERE identity_did = $1"
        ))
        .bind(identity_did)
        .fetch_optional(postgres.pool())
        .await?
        .is_some()
    } else {
        false
    };
    if exists {
        upsert_identity_directory_entry(state, identity_did, Vec::new()).await?;
    }
    Ok(())
}

pub(super) async fn upsert_identity_directory_entry(
    state: &AppState,
    identity_did: &str,
    additional_keys: Vec<ForumIdentityPublicKey>,
) -> Result<()> {
    let now = Utc::now().to_rfc3339();
    if let Some(sqlite) = &state.sqlite {
        let row = sqlx::query(&format!(
            "SELECT public_keys_json, directory_revision FROM {ROOT_IDENTITY_DIRECTORY_TABLE} WHERE identity_did = ?"
        ))
        .bind(identity_did)
        .fetch_optional(sqlite.pool())
        .await?;
        let mut keys: Vec<ForumIdentityPublicKey> = row
            .as_ref()
            .map(|row| serde_json::from_str(&row.get::<String, _>(0)))
            .transpose()?
            .unwrap_or_default();
        for key in additional_keys {
            if let Some(existing) = keys.iter_mut().find(|item| item.id == key.id) {
                *existing = key;
            } else {
                keys.push(key);
            }
        }
        let revision = row
            .as_ref()
            .map(|row| row.get::<i64, _>(1))
            .unwrap_or_default()
            + 1;
        let public_keys_json = serde_json::to_string(&keys)?;
        sqlx::query(&format!(
            r#"
            INSERT INTO {ROOT_IDENTITY_DIRECTORY_TABLE}(
                identity_did, status, resource_count, public_keys_json, updated_at, directory_revision
            )
            VALUES (?, 'active', (
                SELECT COUNT(*) FROM {ROOT_IDENTITY_RESOURCE_TABLE}
                WHERE identity_did = ? AND eligible = 1
            ), ?, ?, ?)
            ON CONFLICT(identity_did)
            DO UPDATE SET
                status = 'active',
                resource_count = (
                    SELECT COUNT(*) FROM {ROOT_IDENTITY_RESOURCE_TABLE}
                    WHERE identity_did = excluded.identity_did AND eligible = 1
                ),
                public_keys_json = excluded.public_keys_json,
                updated_at = excluded.updated_at,
                directory_revision = excluded.directory_revision
            "#
        ))
        .bind(identity_did)
        .bind(identity_did)
        .bind(public_keys_json)
        .bind(&now)
        .bind(revision)
        .execute(sqlite.pool())
        .await?;
        return Ok(());
    }
    if let Some(postgres) = &state.postgres {
        let row = sqlx::query(&format!(
            "SELECT public_keys_json::text, directory_revision FROM {ROOT_IDENTITY_DIRECTORY_TABLE} WHERE identity_did = $1"
        ))
        .bind(identity_did)
        .fetch_optional(postgres.pool())
        .await?;
        let mut keys: Vec<ForumIdentityPublicKey> = row
            .as_ref()
            .map(|row| serde_json::from_str(&row.get::<String, _>(0)))
            .transpose()?
            .unwrap_or_default();
        for key in additional_keys {
            if let Some(existing) = keys.iter_mut().find(|item| item.id == key.id) {
                *existing = key;
            } else {
                keys.push(key);
            }
        }
        let revision = row
            .as_ref()
            .map(|row| row.get::<i64, _>(1))
            .unwrap_or_default()
            + 1;
        let public_keys_json = serde_json::to_value(&keys)?;
        sqlx::query(&format!(
            r#"
            INSERT INTO {ROOT_IDENTITY_DIRECTORY_TABLE}(
                identity_did, status, resource_count, public_keys_json, updated_at, directory_revision
            )
            VALUES ($1, 'active', (
                SELECT COUNT(*) FROM {ROOT_IDENTITY_RESOURCE_TABLE}
                WHERE identity_did = $1 AND eligible = TRUE
            ), $2::jsonb, $3::timestamptz, $4)
            ON CONFLICT(identity_did)
            DO UPDATE SET
                status = 'active',
                resource_count = (
                    SELECT COUNT(*) FROM {ROOT_IDENTITY_RESOURCE_TABLE}
                    WHERE identity_did = excluded.identity_did AND eligible = TRUE
                ),
                public_keys_json = excluded.public_keys_json,
                updated_at = excluded.updated_at,
                directory_revision = excluded.directory_revision
            "#
        ))
        .bind(identity_did)
        .bind(public_keys_json)
        .bind(&now)
        .bind(revision)
        .execute(postgres.pool())
        .await?;
    }
    Ok(())
}

pub(super) async fn current_latest_accepted_at(
    state: &AppState,
    resource_did: &str,
) -> Result<Option<DateTime<Utc>>> {
    if let Some(sqlite) = &state.sqlite {
        let row = sqlx::query(&format!(
            r#"
            SELECT versions.accepted_at
            FROM {ROOT_SUBJECT_LATEST_TABLE} AS latest
            JOIN {ROOT_SUBJECT_VERSION_TABLE} AS versions
              ON versions.subject_did = latest.subject_did
             AND versions.version = latest.current_version
            WHERE latest.subject_did = ?
            "#
        ))
        .bind(resource_did)
        .fetch_optional(sqlite.pool())
        .await?;
        return row
            .map(|row| parse_identity_timestamp(&row.get::<String, _>(0)))
            .transpose();
    }
    if let Some(postgres) = &state.postgres {
        let row = sqlx::query(&format!(
            r#"
            SELECT to_char(versions.accepted_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"')
            FROM {ROOT_SUBJECT_LATEST_TABLE} AS latest
            JOIN {ROOT_SUBJECT_VERSION_TABLE} AS versions
              ON versions.subject_did = latest.subject_did
             AND versions.version = latest.current_version
            WHERE latest.subject_did = $1
            "#
        ))
        .bind(resource_did)
        .fetch_optional(postgres.pool())
        .await?;
        return row
            .map(|row| parse_identity_timestamp(&row.get::<String, _>(0)))
            .transpose();
    }
    Ok(None)
}

pub(super) async fn current_latest_publication_cursor(
    state: &AppState,
    resource_did: &str,
) -> Result<Option<i64>> {
    if let Some(sqlite) = &state.sqlite {
        let row = sqlx::query(&format!(
            r#"
            SELECT versions.publication_cursor
            FROM {ROOT_SUBJECT_LATEST_TABLE} AS latest
            JOIN {ROOT_SUBJECT_VERSION_TABLE} AS versions
              ON versions.subject_did = latest.subject_did
             AND versions.version = latest.current_version
            WHERE latest.subject_did = ?
            "#
        ))
        .bind(resource_did)
        .fetch_optional(sqlite.pool())
        .await?;
        return Ok(row.map(|row| row.get::<i64, _>(0)));
    }
    if let Some(postgres) = &state.postgres {
        let row = sqlx::query(&format!(
            r#"
            SELECT versions.publication_cursor
            FROM {ROOT_SUBJECT_LATEST_TABLE} AS latest
            JOIN {ROOT_SUBJECT_VERSION_TABLE} AS versions
              ON versions.subject_did = latest.subject_did
             AND versions.version = latest.current_version
            WHERE latest.subject_did = $1
            "#
        ))
        .bind(resource_did)
        .fetch_optional(postgres.pool())
        .await?;
        return Ok(row.map(|row| row.get::<i64, _>(0)));
    }
    Ok(None)
}

pub(super) async fn upsert_identity_binding_projection(
    state: &AppState,
    binding: &VerifiedAuthorityBinding,
) -> Result<()> {
    let updated_at = Utc::now();
    if let Some(sqlite) = &state.sqlite {
        let public_key_jwk = binding
            .public_key_jwk
            .as_ref()
            .map(serde_json::to_string)
            .transpose()?;
        sqlx::query(&format!(
            r#"
            INSERT INTO {ROOT_IDENTITY_BINDING_TABLE}(
                controller_did, resource_did, verification_method, public_key_jwk,
                public_key_multibase, accepted_at, status, updated_at
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(controller_did, resource_did, verification_method)
            DO UPDATE SET
                public_key_jwk = excluded.public_key_jwk,
                public_key_multibase = excluded.public_key_multibase,
                accepted_at = excluded.accepted_at,
                status = excluded.status,
                updated_at = excluded.updated_at
            "#
        ))
        .bind(&binding.controller_did)
        .bind(&binding.resource_did)
        .bind(&binding.verification_method)
        .bind(public_key_jwk)
        .bind(&binding.public_key_multibase)
        .bind(binding.accepted_at.to_rfc3339())
        .bind(&binding.status)
        .bind(updated_at.to_rfc3339())
        .execute(sqlite.pool())
        .await?;
    } else if let Some(postgres) = &state.postgres {
        let public_key_jwk = binding
            .public_key_jwk
            .as_ref()
            .map(serde_json::to_string)
            .transpose()?;
        sqlx::query(&format!(
            r#"
            INSERT INTO {ROOT_IDENTITY_BINDING_TABLE}(
                controller_did, resource_did, verification_method, public_key_jwk,
                public_key_multibase, accepted_at, status, updated_at
            )
            VALUES ($1, $2, $3, $4::jsonb, $5, $6::timestamptz, $7, $8::timestamptz)
            ON CONFLICT(controller_did, resource_did, verification_method)
            DO UPDATE SET
                public_key_jwk = excluded.public_key_jwk,
                public_key_multibase = excluded.public_key_multibase,
                accepted_at = excluded.accepted_at,
                status = excluded.status,
                updated_at = excluded.updated_at
            "#
        ))
        .bind(&binding.controller_did)
        .bind(&binding.resource_did)
        .bind(&binding.verification_method)
        .bind(public_key_jwk)
        .bind(&binding.public_key_multibase)
        .bind(binding.accepted_at.to_rfc3339())
        .bind(&binding.status)
        .bind(updated_at.to_rfc3339())
        .execute(postgres.pool())
        .await?;
    }
    if binding.status == "active"
        && identity_has_eligible_resource(state, &binding.controller_did).await?
    {
        upsert_identity_directory_entry(
            state,
            &binding.controller_did,
            vec![ForumIdentityPublicKey {
                id: binding.verification_method.clone(),
                controller: binding.controller_did.clone(),
                public_key_jwk: binding.public_key_jwk.clone(),
                public_key_multibase: binding.public_key_multibase.clone(),
            }],
        )
        .await?;
    }
    Ok(())
}

pub(super) async fn identity_has_eligible_resource(
    state: &AppState,
    identity_did: &str,
) -> Result<bool> {
    if let Some(sqlite) = &state.sqlite {
        return Ok(sqlx::query(&format!(
            "SELECT 1 FROM {ROOT_IDENTITY_RESOURCE_TABLE} WHERE identity_did = ? AND eligible = 1 LIMIT 1"
        ))
        .bind(identity_did)
        .fetch_optional(sqlite.pool())
        .await?
        .is_some());
    }
    if let Some(postgres) = &state.postgres {
        return Ok(sqlx::query(&format!(
            "SELECT 1 FROM {ROOT_IDENTITY_RESOURCE_TABLE} WHERE identity_did = $1 AND eligible = TRUE LIMIT 1"
        ))
        .bind(identity_did)
        .fetch_optional(postgres.pool())
        .await?
        .is_some());
    }
    Ok(false)
}
