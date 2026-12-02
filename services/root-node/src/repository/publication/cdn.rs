// Copyright (c) 2026 OpenAgenet contributors
//
// Initial author: JINLIANG XU
// Email: jlxufly@gmail.com

use super::*;

pub(crate) async fn read_cdn_queue_impl(state: &AppState) -> Result<Vec<ResourcePackage>> {
    if let Some(sqlite) = &state.sqlite {
        return sqlite
            .read_active_leased_jobs(ROOT_CDN_JOB_TABLE)
            .await
            .map_err(Into::into);
    }
    if let Some(postgres) = &state.postgres {
        return postgres
            .read_active_leased_jobs(ROOT_CDN_JOB_TABLE)
            .await
            .map_err(Into::into);
    }
    Ok(state
        .data
        .read("queues/cdn-publish.json")
        .unwrap_or_default())
}

pub(crate) async fn read_ready_cdn_queue_impl(state: &AppState) -> Result<Vec<ResourcePackage>> {
    let now = Utc::now().to_rfc3339();
    if let Some(sqlite) = &state.sqlite {
        return sqlite
            .read_ready_leased_jobs(ROOT_CDN_JOB_TABLE, &now)
            .await
            .map_err(Into::into);
    }
    if let Some(postgres) = &state.postgres {
        return postgres
            .read_ready_leased_jobs(ROOT_CDN_JOB_TABLE, &now)
            .await
            .map_err(Into::into);
    }
    Ok(state
        .data
        .read("queues/cdn-publish.json")
        .unwrap_or_default())
}

pub(crate) async fn claim_cdn_outbox_events_impl(
    state: &AppState,
    worker_id: &str,
    limit: i64,
    lease_seconds: i64,
) -> Result<Vec<(String, CdnPublishRequestedEvent)>> {
    if let Some(sqlite) = &state.sqlite {
        let leased = sqlite
            .lease_ready_jobs::<CdnPublishRequestedEvent>(
                ROOT_CDN_OUTBOX_TABLE,
                worker_id,
                limit,
                &Utc::now().to_rfc3339(),
                &(Utc::now() + chrono::Duration::seconds(lease_seconds)).to_rfc3339(),
            )
            .await?;
        return Ok(leased
            .into_iter()
            .map(|job| (job.job_key, job.payload))
            .collect());
    }
    if let Some(postgres) = &state.postgres {
        let leased = postgres
            .lease_ready_jobs::<CdnPublishRequestedEvent>(
                ROOT_CDN_OUTBOX_TABLE,
                worker_id,
                limit,
                &Utc::now().to_rfc3339(),
                &(Utc::now() + chrono::Duration::seconds(lease_seconds)).to_rfc3339(),
            )
            .await?;
        return Ok(leased
            .into_iter()
            .map(|job| (job.job_key, job.payload))
            .collect());
    }
    Ok(Vec::new())
}

pub(crate) async fn oldest_ready_cdn_outbox_age_ms_impl(state: &AppState) -> Result<Option<u128>> {
    let now = Utc::now();
    let now_rfc3339 = now.to_rfc3339();
    if let Some(sqlite) = &state.sqlite {
        let row = sqlx::query(&format!(
            r#"
            SELECT MIN(next_attempt_at)
            FROM {ROOT_CDN_OUTBOX_TABLE}
            WHERE
                status = 'ready'
                OR (status = 'retry-wait' AND next_attempt_at <= ?)
                OR (status = 'leased' AND lease_expires_at IS NOT NULL AND lease_expires_at <= ?)
            "#
        ))
        .bind(&now_rfc3339)
        .bind(&now_rfc3339)
        .fetch_one(sqlite.pool())
        .await?;
        let oldest = row.get::<Option<String>, _>(0);
        return Ok(oldest
            .and_then(|value| chrono::DateTime::parse_from_rfc3339(&value).ok())
            .and_then(|value| {
                now.signed_duration_since(value.with_timezone(&Utc))
                    .to_std()
                    .ok()
            })
            .map(|duration| duration.as_millis()));
    }
    if let Some(postgres) = &state.postgres {
        let row = sqlx::query(&format!(
            r#"
            SELECT to_char(
                MIN(next_attempt_at) AT TIME ZONE 'UTC',
                'YYYY-MM-DD"T"HH24:MI:SS.US"Z"'
            )
            FROM {ROOT_CDN_OUTBOX_TABLE}
            WHERE
                status = 'ready'
                OR (status = 'retry-wait' AND next_attempt_at <= $1::timestamptz)
                OR (status = 'leased' AND lease_expires_at IS NOT NULL AND lease_expires_at <= $2::timestamptz)
            "#
        ))
        .bind(now)
        .bind(now)
        .fetch_one(postgres.pool())
        .await?;
        let oldest = row.get::<Option<String>, _>(0);
        return Ok(oldest
            .and_then(|value| chrono::DateTime::parse_from_rfc3339(&value).ok())
            .and_then(|value| {
                now.signed_duration_since(value.with_timezone(&Utc))
                    .to_std()
                    .ok()
            })
            .map(|duration| duration.as_millis()));
    }
    Ok(None)
}

pub(crate) async fn mark_cdn_outbox_events_published_batch_impl(
    state: &AppState,
    job_keys: &[String],
) -> Result<u64> {
    if job_keys.is_empty() {
        return Ok(0);
    }
    if let Some(sqlite) = &state.sqlite {
        return sqlite
            .mark_leased_jobs_succeeded(ROOT_CDN_OUTBOX_TABLE, job_keys)
            .await
            .map_err(Into::into);
    }
    if let Some(postgres) = &state.postgres {
        return postgres
            .mark_leased_jobs_succeeded(ROOT_CDN_OUTBOX_TABLE, job_keys)
            .await
            .map_err(Into::into);
    }
    Ok(0)
}

pub(crate) async fn mark_cdn_outbox_events_retry_batch_impl(
    state: &AppState,
    jobs: &[(String, String)],
) -> Result<u64> {
    if jobs.is_empty() {
        return Ok(0);
    }
    let retry_after =
        Utc::now() + chrono::Duration::seconds(state.config.security.workers.retry_backoff_seconds);
    if let Some(sqlite) = &state.sqlite {
        return sqlite
            .mark_leased_jobs_retry(ROOT_CDN_OUTBOX_TABLE, jobs, &retry_after.to_rfc3339())
            .await
            .map_err(Into::into);
    }
    if let Some(postgres) = &state.postgres {
        return postgres
            .mark_leased_jobs_retry(ROOT_CDN_OUTBOX_TABLE, jobs, &retry_after.to_rfc3339())
            .await
            .map_err(Into::into);
    }
    Ok(0)
}


pub(crate) async fn resource_packages_for_jobs_impl(
    state: &AppState,
    job_keys: &[String],
) -> Result<BTreeMap<String, (ResourcePackage, i64)>> {
    let pairs = job_keys
        .iter()
        .filter_map(|job_key| {
            job_key.rsplit_once(':').map(|(subject_did, version)| {
                (job_key.clone(), subject_did.to_owned(), version.to_owned())
            })
        })
        .collect::<Vec<_>>();
    if pairs.is_empty() {
        return Ok(BTreeMap::new());
    }
    if let Some(sqlite) = &state.sqlite {
        let mut packages = BTreeMap::new();
        let mut response_bytes = 0_usize;
        for (job_key, subject_did, version) in &pairs {
            let row = sqlx::query(&format!(
                r#"
                SELECT package_json, publication_cursor
                FROM {ROOT_SUBJECT_VERSION_TABLE}
                WHERE subject_did = ? AND version = ?
                "#
            ))
            .bind(subject_did)
            .bind(version)
            .fetch_optional(sqlite.pool())
            .await?;
            let Some(row) = row else {
                continue;
            };
            let package_json = row.get::<String, _>(0);
            if package_json.len() > MAX_CDN_PUBLICATION_PACKAGE_BYTES {
                return Err(anyhow!("resource_package_too_large"));
            }
            response_bytes = response_bytes.saturating_add(package_json.len());
            if response_bytes > MAX_CDN_PUBLICATION_RESPONSE_BYTES {
                return Err(anyhow!("batch_response_too_large"));
            }
            let package = serde_json::from_str::<ResourcePackage>(&package_json)?;
            let publication_cursor = row.get::<i64, _>(1);
            packages.insert(job_key.clone(), (package, publication_cursor));
        }
        return Ok(packages);
    }
    if let Some(postgres) = &state.postgres {
        let mut packages = BTreeMap::new();
        let mut response_bytes = 0_usize;
        for (job_key, subject_did, version) in &pairs {
            let row = sqlx::query(&format!(
                r#"
                SELECT package_json::text, publication_cursor
                FROM {ROOT_SUBJECT_VERSION_TABLE}
                WHERE subject_did = $1 AND version = $2
                "#
            ))
            .bind(subject_did)
            .bind(version)
            .fetch_optional(postgres.pool())
            .await?;
            let Some(row) = row else {
                continue;
            };
            let package_json = row.get::<String, _>(0);
            if package_json.len() > MAX_CDN_PUBLICATION_PACKAGE_BYTES {
                return Err(anyhow!("resource_package_too_large"));
            }
            response_bytes = response_bytes.saturating_add(package_json.len());
            if response_bytes > MAX_CDN_PUBLICATION_RESPONSE_BYTES {
                return Err(anyhow!("batch_response_too_large"));
            }
            let package = serde_json::from_str::<ResourcePackage>(&package_json)?;
            let publication_cursor = row.get::<i64, _>(1);
            packages.insert(job_key.clone(), (package, publication_cursor));
        }
        return Ok(packages);
    }
    Ok(BTreeMap::new())
}
