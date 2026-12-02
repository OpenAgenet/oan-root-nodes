// Copyright (c) 2026 OpenAgenet contributors
//
// Initial author: JINLIANG XU
// Email: jlxufly@gmail.com

use super::*;

pub(crate) async fn complete_cdn_publication_jobs_impl(
    state: &AppState,
    jobs: &[CdnPublicationJobCompletionRef],
    discovery_nodes: &BTreeMap<String, DiscoveryAuthorizationState>,
    tag_tree: &CapabilityTagTree,
) -> Result<CdnPublicationBatchCompletion> {
    if jobs.is_empty() {
        return Ok(CdnPublicationBatchCompletion::default());
    }
    let job_keys = jobs
        .iter()
        .map(|job| job.job_key.clone())
        .collect::<Vec<_>>();
    let fetch_started = Instant::now();
    let (notification_items, target_cursors, fetch_sql_elapsed_ms) = if state.postgres.is_some() {
        let sql_started = Instant::now();
        let projections = postgres_publication_projections_for_jobs(state, &job_keys).await?;
        let fetch_sql_elapsed_ms = sql_started.elapsed().as_millis();
        let ordered = job_keys
            .iter()
            .map(|job_key| {
                projections
                    .get(job_key)
                    .cloned()
                    .ok_or_else(|| anyhow!("unknown_cdn_publication_job"))
            })
            .collect::<Result<Vec<_>>>()?;
        validate_completion_refs(jobs, &ordered)?;
        let already_published = ordered
            .iter()
            .all(|row| row.status.eq_ignore_ascii_case("published"));
        if already_published {
            (Vec::new(), BTreeMap::new(), fetch_sql_elapsed_ms)
        } else {
            let (items, cursors) = discovery_notification_targets_for_projection_rows(
                &ordered,
                discovery_nodes,
                tag_tree,
            );
            (items, cursors, fetch_sql_elapsed_ms)
        }
    } else {
        if let Some(sqlite) = &state.sqlite {
            let already_published = sqlite_cdn_jobs_all_published(state, &job_keys).await?;
            if already_published {
                let packages = resource_packages_for_jobs_impl(state, &job_keys).await?;
                if packages.len() != job_keys.len() {
                    return Err(anyhow!("unknown_cdn_publication_job"));
                }
                let rows = job_keys
                    .iter()
                    .map(|job_key| {
                        packages
                            .get(job_key)
                            .cloned()
                            .ok_or_else(|| anyhow!("unknown_cdn_publication_job"))
                    })
                    .collect::<Result<Vec<_>>>()?;
                validate_completion_refs_against_rows(jobs, &rows)?;
                let _ = sqlite;
                return Ok(CdnPublicationBatchCompletion {
                    marked_count: job_keys.len(),
                    stored_notification_count: 0,
                    advanced_discovery_count: 0,
                    fetch_elapsed_ms: fetch_started.elapsed().as_millis(),
                    fetch_sql_elapsed_ms: 0,
                    watermark_match_elapsed_ms: 0,
                    update_elapsed_ms: 0,
                    watermark_elapsed_ms: 0,
                    store_items_elapsed_ms: 0,
                    upsert_targets_elapsed_ms: 0,
                    delete_jobs_elapsed_ms: 0,
                });
            }
        }
        let packages = resource_packages_for_jobs_impl(state, &job_keys).await?;
        if packages.len() != job_keys.len() {
            return Err(anyhow!("unknown_cdn_publication_job"));
        }
        let rows = job_keys
            .iter()
            .map(|job_key| {
                packages
                    .get(job_key)
                    .cloned()
                    .ok_or_else(|| anyhow!("unknown_cdn_publication_job"))
            })
            .collect::<Result<Vec<_>>>()?;
        validate_completion_refs_against_rows(jobs, &rows)?;
        let items =
            discovery_notification_targets_for_authorized_rows(&rows, discovery_nodes, tag_tree);
        let cursors = discovery_target_cursors_from_items(&items);
        (items, cursors, 0)
    };
    let fetch_elapsed_ms = fetch_started.elapsed().as_millis();

    let watermark_started = Instant::now();
    let watermark_match_elapsed_ms = watermark_started.elapsed().as_millis();
    let watermark_elapsed_ms = watermark_started.elapsed().as_millis();

    let update_started = Instant::now();
    let stored_notification_count;
    let advanced_discovery_count = target_cursors.len();
    let mut store_items_elapsed_ms = 0;
    let mut upsert_targets_elapsed_ms = 0;
    let mut delete_jobs_elapsed_ms = 0;
    if let Some(sqlite) = &state.sqlite {
        let now_text = Utc::now().to_rfc3339();
        let mut tx = sqlite.pool().begin().await?;
        if !notification_items.is_empty() {
            let stage_started = Instant::now();
            for chunk in notification_items.chunks(250) {
                let mut builder = QueryBuilder::<Sqlite>::new(format!(
                    r#"
                    INSERT INTO {ROOT_DISCOVERY_ITEM_TABLE}(
                        discovery_did, publication_cursor, resource_did, package_version,
                        package_hash, metadata_hash, did_document_hash, resource_type,
                        capability_tags_json, authorized_domains_json, status, attempt_count,
                        lease_owner, lease_expires_at, next_attempt_at, last_error
                    )
                    "#
                ));
                builder.push_values(chunk, |mut row, item| {
                    row.push_bind(&item.discovery_did)
                        .push_bind(item.item.publication_cursor)
                        .push_bind(&item.item.resource_did)
                        .push_bind(&item.item.package_version)
                        .push_bind(&item.item.package_hash)
                        .push_bind(&item.item.metadata_hash)
                        .push_bind(&item.item.did_document_hash)
                        .push_bind(&item.item.resource_type)
                        .push_bind(
                            serde_json::to_string(&item.item.capability_tags)
                                .unwrap_or_else(|_| "[]".to_owned()),
                        )
                        .push_bind(
                            serde_json::to_string(&item.item.authorized_domains)
                                .unwrap_or_else(|_| "[]".to_owned()),
                        )
                        .push("'pending'")
                        .push("0")
                        .push("NULL")
                        .push("NULL")
                        .push_bind(&now_text)
                        .push("NULL");
                });
                builder.push(" ON CONFLICT(discovery_did, publication_cursor) DO NOTHING");
                builder.build().execute(&mut *tx).await?;
            }
            store_items_elapsed_ms = stage_started.elapsed().as_millis();
        }
        stored_notification_count = notification_items.len();
        if !target_cursors.is_empty() {
            let stage_started = Instant::now();
            let rows = target_cursors.iter().collect::<Vec<_>>();
            for chunk in rows.chunks(250) {
                let mut builder = QueryBuilder::<Sqlite>::new(format!(
                    r#"
                    INSERT INTO {ROOT_DISCOVERY_TARGET_TABLE}(
                        discovery_did, pending_cursor, delivered_cursor, status, attempt_count,
                        lease_owner, lease_expires_at, next_attempt_at, last_error, updated_at
                    )
                    "#
                ));
                builder.push_values(chunk, |mut row, (discovery_did, publication_cursor)| {
                    row.push_bind(*discovery_did)
                        .push_bind(*publication_cursor)
                        .push("0")
                        .push("'active'")
                        .push("0")
                        .push("NULL")
                        .push("NULL")
                        .push_bind(&now_text)
                        .push("NULL")
                        .push_bind(&now_text);
                });
                builder.push(format!(
                    r#"
                    ON CONFLICT(discovery_did)
                    DO UPDATE SET
                        pending_cursor = MAX({ROOT_DISCOVERY_TARGET_TABLE}.pending_cursor, excluded.pending_cursor),
                        status = 'active',
                        next_attempt_at = CASE
                            WHEN {ROOT_DISCOVERY_TARGET_TABLE}.pending_cursor < excluded.pending_cursor
                            THEN excluded.next_attempt_at
                            ELSE {ROOT_DISCOVERY_TARGET_TABLE}.next_attempt_at
                        END,
                        updated_at = excluded.updated_at
                    "#
                ));
                builder.build().execute(&mut *tx).await?;
            }
            upsert_targets_elapsed_ms = stage_started.elapsed().as_millis();
        }
        let stage_started = Instant::now();
        for chunk in job_keys.chunks(500) {
            let mut builder = QueryBuilder::<Sqlite>::new(format!(
                r#"
                UPDATE {ROOT_CDN_JOB_TABLE}
                SET status = 'published',
                    lease_owner = NULL,
                    lease_expires_at = NULL,
                    next_attempt_at = CURRENT_TIMESTAMP,
                    last_error = NULL
                WHERE job_key IN (
                "#
            ));
            let mut separated = builder.separated(", ");
            for job_key in chunk {
                separated.push_bind(job_key);
            }
            separated.push_unseparated(")");
            builder.build().execute(&mut *tx).await?;
        }
        delete_jobs_elapsed_ms = stage_started.elapsed().as_millis();
        tx.commit().await?;
    } else if let Some(postgres) = &state.postgres {
        let now = Utc::now();
        let mut tx = postgres.pool().begin().await?;
        if !notification_items.is_empty() {
            let stage_started = Instant::now();
            let rows = notification_items
                .iter()
                .map(|item| PostgresDiscoveryNotificationItemRow {
                    discovery_did: &item.discovery_did,
                    publication_cursor: item.item.publication_cursor,
                    resource_did: &item.item.resource_did,
                    package_version: &item.item.package_version,
                    package_hash: &item.item.package_hash,
                    metadata_hash: &item.item.metadata_hash,
                    did_document_hash: &item.item.did_document_hash,
                    resource_type: &item.item.resource_type,
                    capability_tags_json: item.item.capability_tags.clone(),
                    authorized_domains_json: item.item.authorized_domains.clone(),
                })
                .collect::<Vec<_>>();
            let payload = serde_json::to_value(&rows)?;
            sqlx::query(&format!(
                r#"
                INSERT INTO {ROOT_DISCOVERY_ITEM_TABLE}(
                    discovery_did,
                    publication_cursor,
                    resource_did,
                    package_version,
                    package_hash,
                    metadata_hash,
                    did_document_hash,
                    resource_type,
                    capability_tags_json,
                    authorized_domains_json,
                    status,
                    attempt_count,
                    lease_owner,
                    lease_expires_at,
                    next_attempt_at,
                    last_error
                )
                SELECT
                    entry.discovery_did,
                    entry.publication_cursor,
                    entry.resource_did,
                    entry.package_version,
                    entry.package_hash,
                    entry.metadata_hash,
                    entry.did_document_hash,
                    entry.resource_type,
                    entry.capability_tags_json,
                    entry.authorized_domains_json,
                    'pending',
                    0,
                    NULL,
                    NULL,
                    $2::timestamptz,
                    NULL
                FROM jsonb_to_recordset($1::jsonb) AS entry(
                    discovery_did text,
                    publication_cursor bigint,
                    resource_did text,
                    package_version text,
                    package_hash text,
                    metadata_hash text,
                    did_document_hash text,
                    resource_type text,
                    capability_tags_json jsonb,
                    authorized_domains_json jsonb
                )
                ON CONFLICT(discovery_did, publication_cursor) DO NOTHING
                "#
            ))
            .bind(payload)
            .bind(Utc::now().to_rfc3339())
            .execute(&mut *tx)
            .await?;
            store_items_elapsed_ms = stage_started.elapsed().as_millis();
        }
        stored_notification_count = notification_items.len();
        if !target_cursors.is_empty() {
            let stage_started = Instant::now();
            let rows = target_cursors
                .iter()
                .map(
                    |(discovery_did, publication_cursor)| PostgresDiscoveryTargetCursorRow {
                        discovery_did,
                        pending_cursor: *publication_cursor,
                    },
                )
                .collect::<Vec<_>>();
            let payload = serde_json::to_value(&rows)?;
            sqlx::query(&format!(
                r#"
                INSERT INTO {ROOT_DISCOVERY_TARGET_TABLE}(
                    discovery_did,
                    pending_cursor,
                    delivered_cursor,
                    status,
                    attempt_count,
                    lease_owner,
                    lease_expires_at,
                    next_attempt_at,
                    last_error,
                    updated_at
                )
                SELECT
                    entry.discovery_did,
                    entry.pending_cursor,
                    0,
                    'active',
                    0,
                    NULL,
                    NULL,
                    $2::timestamptz,
                    NULL,
                    $2::timestamptz
                FROM jsonb_to_recordset($1::jsonb) AS entry(
                    discovery_did text,
                    pending_cursor bigint
                )
                ON CONFLICT(discovery_did)
                DO UPDATE SET
                    pending_cursor = GREATEST({ROOT_DISCOVERY_TARGET_TABLE}.pending_cursor, excluded.pending_cursor),
                    status = 'active',
                    next_attempt_at = CASE
                        WHEN {ROOT_DISCOVERY_TARGET_TABLE}.pending_cursor < excluded.pending_cursor
                        THEN excluded.next_attempt_at
                        ELSE {ROOT_DISCOVERY_TARGET_TABLE}.next_attempt_at
                    END,
                    updated_at = excluded.updated_at
                "#
            ))
            .bind(payload)
            .bind(now)
            .execute(&mut *tx)
            .await?;
            upsert_targets_elapsed_ms = stage_started.elapsed().as_millis();
        }
        let stage_started = Instant::now();
        sqlx::query(&format!(
            r#"
            UPDATE {ROOT_CDN_JOB_TABLE}
            SET status = 'published',
                lease_owner = NULL,
                lease_expires_at = NULL,
                next_attempt_at = $2::timestamptz,
                last_error = NULL
            WHERE job_key = ANY($1)
            "#
        ))
        .bind(&job_keys)
        .bind(now)
        .execute(&mut *tx)
        .await?;
        delete_jobs_elapsed_ms = stage_started.elapsed().as_millis();
        tx.commit().await?;
    } else {
        stored_notification_count = 0;
    }
    let update_elapsed_ms = update_started.elapsed().as_millis();

    Ok(CdnPublicationBatchCompletion {
        marked_count: job_keys.len(),
        stored_notification_count,
        advanced_discovery_count,
        fetch_elapsed_ms,
        fetch_sql_elapsed_ms,
        watermark_match_elapsed_ms,
        update_elapsed_ms,
        watermark_elapsed_ms,
        store_items_elapsed_ms,
        upsert_targets_elapsed_ms,
        delete_jobs_elapsed_ms,
    })
}

fn validate_completion_refs(
    jobs: &[CdnPublicationJobCompletionRef],
    rows: &[PublicationProjectionRow],
) -> Result<()> {
    for (job, row) in jobs.iter().zip(rows.iter()) {
        validate_completion_ref(
            job,
            &row.resource_did,
            &row.package_version,
            row.publication_cursor,
            &row.package_hash,
        )?;
    }
    Ok(())
}

fn validate_completion_refs_against_rows(
    jobs: &[CdnPublicationJobCompletionRef],
    rows: &[(ResourcePackage, i64)],
) -> Result<()> {
    for (job, (package, publication_cursor)) in jobs.iter().zip(rows.iter()) {
        validate_completion_ref(
            job,
            &package.resource_did,
            &package.package_version,
            *publication_cursor,
            &package.package_hash,
        )?;
    }
    Ok(())
}

fn validate_completion_ref(
    job: &CdnPublicationJobCompletionRef,
    resource_did: &str,
    package_version: &str,
    publication_cursor: i64,
    package_hash: &str,
) -> Result<()> {
    if let Some(cursor) = job.publication_cursor {
        if cursor != publication_cursor {
            return Err(anyhow!("cdn_publication_cursor_mismatch"));
        }
    }
    if let Some(value) = job.resource_did.as_deref() {
        if value != resource_did {
            return Err(anyhow!("cdn_publication_resource_did_mismatch"));
        }
    }
    if let Some(value) = job.package_version.as_deref() {
        if value != package_version {
            return Err(anyhow!("cdn_publication_package_version_mismatch"));
        }
    }
    if let Some(value) = job.package_hash.as_deref() {
        if value != package_hash {
            return Err(anyhow!("cdn_publication_package_hash_mismatch"));
        }
    }
    Ok(())
}

async fn postgres_publication_projections_for_jobs(
    state: &AppState,
    job_keys: &[String],
) -> Result<BTreeMap<String, PublicationProjectionRow>> {
    let Some(postgres) = &state.postgres else {
        return Ok(BTreeMap::new());
    };
    if job_keys.is_empty() {
        return Ok(BTreeMap::new());
    }
    let pairs = job_keys
        .iter()
        .filter_map(|job_key| {
            job_key.rsplit_once(':').map(|(subject_did, version)| {
                (job_key.clone(), subject_did.to_owned(), version.to_owned())
            })
        })
        .collect::<Vec<_>>();
    if pairs.len() != job_keys.len() {
        return Ok(BTreeMap::new());
    }
    let mut builder =
        QueryBuilder::<Postgres>::new("WITH requested(job_key, subject_did, version) AS (");
    builder.push_values(pairs.iter(), |mut row, (job_key, subject_did, version)| {
        row.push_bind(job_key)
            .push_bind(subject_did)
            .push_bind(version);
    });
    builder.push(format!(
        r#")
        SELECT requested.job_key,
               COALESCE(jobs.status, 'published') AS status,
               COALESCE(jobs.publication_cursor, versions.publication_cursor) AS publication_cursor,
               COALESCE(jobs.resource_did, versions.subject_did) AS resource_did,
               COALESCE(jobs.package_version, versions.version) AS package_version,
               COALESCE(jobs.package_hash, versions.package_hash) AS package_hash,
               COALESCE(jobs.metadata_hash, versions.metadata_hash) AS metadata_hash,
               COALESCE(jobs.did_document_hash, versions.did_document_hash) AS did_document_hash,
               COALESCE(jobs.resource_type, versions.resource_type) AS resource_type,
               COALESCE(jobs.capability_tags_json::text, versions.capability_tags_json::text, '[]'),
               COALESCE(jobs.authorized_domains_json::text, versions.authorized_domains_json::text, '[]')
        FROM requested
        LEFT JOIN {ROOT_CDN_JOB_TABLE} AS jobs
          ON jobs.job_key = requested.job_key
        LEFT JOIN {ROOT_SUBJECT_VERSION_TABLE} AS versions
          ON versions.subject_did = requested.subject_did
         AND versions.version = requested.version
        "#
    ));
    let rows = builder.build().fetch_all(postgres.pool()).await?;
    let mut items = BTreeMap::new();
    for row in rows {
        let job_key = row.get::<String, _>(0);
        let publication_cursor = row
            .try_get::<Option<i64>, _>(2)?
            .ok_or_else(|| anyhow!("missing_publication_projection:{job_key}"))?;
        let resource_did = row
            .try_get::<Option<String>, _>(3)?
            .ok_or_else(|| anyhow!("missing_publication_projection:{job_key}"))?;
        let package_version = row
            .try_get::<Option<String>, _>(4)?
            .ok_or_else(|| anyhow!("missing_publication_projection:{job_key}"))?;
        let package_hash = row
            .try_get::<Option<String>, _>(5)?
            .ok_or_else(|| anyhow!("missing_publication_projection:{job_key}"))?;
        let metadata_hash = row
            .try_get::<Option<String>, _>(6)?
            .ok_or_else(|| anyhow!("missing_publication_projection:{job_key}"))?;
        let did_document_hash = row
            .try_get::<Option<String>, _>(7)?
            .ok_or_else(|| anyhow!("missing_publication_projection:{job_key}"))?;
        let resource_type = row
            .try_get::<Option<String>, _>(8)?
            .unwrap_or_else(|| "unknown".to_owned());
        let capability_tags = row
            .try_get::<Option<String>, _>(9)?
            .map(|value| serde_json::from_str::<Vec<String>>(&value))
            .transpose()?
            .unwrap_or_default();
        let authorized_domains = row
            .try_get::<Option<String>, _>(10)?
            .map(|value| serde_json::from_str::<Vec<String>>(&value))
            .transpose()?
            .unwrap_or_default();
        items.insert(
            job_key,
            PublicationProjectionRow {
                status: row
                    .try_get::<Option<String>, _>(1)?
                    .unwrap_or_else(|| "unknown".to_owned()),
                resource_did,
                package_version,
                publication_cursor,
                package_hash,
                metadata_hash,
                did_document_hash,
                resource_type,
                capability_tags,
                authorized_domains,
            },
        );
    }
    Ok(items)
}

pub(super) async fn postgres_publication_projection_rows_by_cursor_range(
    state: &AppState,
    delivered_cursor: i64,
    target_cursor: i64,
    max_items: usize,
) -> Result<Vec<PublicationProjectionRow>> {
    let Some(postgres) = &state.postgres else {
        return Ok(Vec::new());
    };
    let rows = sqlx::query(&format!(
        r#"
        SELECT versions.publication_cursor, versions.subject_did, versions.version,
               versions.package_hash, versions.metadata_hash, versions.did_document_hash,
               versions.resource_type, versions.capability_tags_json::text,
               versions.authorized_domains_json::text
        FROM {ROOT_SUBJECT_VERSION_TABLE} AS versions
        JOIN {ROOT_CDN_JOB_TABLE} AS jobs
          ON jobs.job_key = versions.subject_did || ':' || versions.version
        WHERE versions.publication_cursor > $1 AND versions.publication_cursor <= $2
          AND jobs.status = 'published'
        ORDER BY versions.publication_cursor
        LIMIT $3
        "#
    ))
    .bind(delivered_cursor)
    .bind(target_cursor)
    .bind(max_items as i64)
    .fetch_all(postgres.pool())
    .await?;
    rows.into_iter()
        .map(|row| {
            Ok(PublicationProjectionRow {
                status: "published".to_owned(),
                publication_cursor: row.get::<i64, _>(0),
                resource_did: row.get::<String, _>(1),
                package_version: row.get::<String, _>(2),
                package_hash: row.get::<String, _>(3),
                metadata_hash: row.get::<String, _>(4),
                did_document_hash: row.get::<String, _>(5),
                resource_type: row.get::<String, _>(6),
                capability_tags: serde_json::from_str::<Vec<String>>(&row.get::<String, _>(7))?,
                authorized_domains: serde_json::from_str::<Vec<String>>(&row.get::<String, _>(8))?,
            })
        })
        .collect()
}

pub(super) async fn first_unpublished_publication_cursor(
    state: &AppState,
    authorized_domains: &[String],
    delivered_cursor: i64,
    target_cursor: i64,
) -> Result<Option<i64>> {
    if let Some(sqlite) = &state.sqlite {
        let rows = sqlx::query(&format!(
            r#"
            SELECT versions.publication_cursor, versions.package_json
            FROM {ROOT_SUBJECT_VERSION_TABLE} AS versions
            LEFT JOIN {ROOT_CDN_JOB_TABLE} AS jobs
              ON jobs.job_key = versions.subject_did || ':' || versions.version
            WHERE versions.publication_cursor > ? AND versions.publication_cursor <= ?
              AND COALESCE(jobs.status, 'ready') <> 'published'
            ORDER BY versions.publication_cursor
            "#
        ))
        .bind(delivered_cursor)
        .bind(target_cursor)
        .fetch_all(sqlite.pool())
        .await?;
        for row in rows {
            let package_json = row.get::<String, _>(1);
            let matches = serde_json::from_str::<ResourcePackage>(&package_json)
                .map(|package| {
                    authorized_domains_match(
                        &package.metadata.authorized_domains,
                        authorized_domains,
                    )
                })
                .unwrap_or(true);
            if matches {
                return Ok(Some(row.get::<i64, _>(0)));
            }
        }
        return Ok(None);
    }
    if let Some(postgres) = &state.postgres {
        let rows = sqlx::query(&format!(
            r#"
            SELECT versions.publication_cursor, versions.package_json::text
            FROM {ROOT_SUBJECT_VERSION_TABLE} AS versions
            LEFT JOIN {ROOT_CDN_JOB_TABLE} AS jobs
              ON jobs.job_key = versions.subject_did || ':' || versions.version
            WHERE versions.publication_cursor > $1 AND versions.publication_cursor <= $2
              AND COALESCE(jobs.status, 'ready') <> 'published'
            ORDER BY versions.publication_cursor
            "#
        ))
        .bind(delivered_cursor)
        .bind(target_cursor)
        .fetch_all(postgres.pool())
        .await?;
        for row in rows {
            let package_json = row.get::<String, _>(1);
            let matches = serde_json::from_str::<ResourcePackage>(&package_json)
                .map(|package| {
                    authorized_domains_match(
                        &package.metadata.authorized_domains,
                        authorized_domains,
                    )
                })
                .unwrap_or(true);
            if matches {
                return Ok(Some(row.get::<i64, _>(0)));
            }
        }
        return Ok(None);
    }
    Ok(None)
}

async fn sqlite_cdn_jobs_all_published(state: &AppState, job_keys: &[String]) -> Result<bool> {
    let Some(sqlite) = &state.sqlite else {
        return Ok(false);
    };
    if job_keys.is_empty() {
        return Ok(false);
    }
    let mut builder = QueryBuilder::<Sqlite>::new(format!(
        r#"
        SELECT job_key, status
        FROM {ROOT_CDN_JOB_TABLE}
        WHERE job_key IN (
        "#
    ));
    let mut separated = builder.separated(", ");
    for job_key in job_keys {
        separated.push_bind(job_key);
    }
    separated.push_unseparated(")");
    let rows = builder.build().fetch_all(sqlite.pool()).await?;
    Ok(rows.len() == job_keys.len()
        && rows
            .into_iter()
            .all(|row| row.get::<String, _>(1).eq_ignore_ascii_case("published")))
}
