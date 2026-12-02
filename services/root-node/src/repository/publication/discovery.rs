// Copyright (c) 2026 OpenAgenet contributors
//
// Initial author: JINLIANG XU
// Email: jlxufly@gmail.com

use super::*;

pub(crate) async fn read_discovery_target_states_impl(
    state: &AppState,
) -> Result<Vec<DiscoveryNotifyTargetState>> {
    if let Some(sqlite) = &state.sqlite {
        let rows = sqlx::query(&format!(
            r#"
            SELECT discovery_did, pending_cursor, delivered_cursor, status, attempt_count,
                   lease_owner, lease_expires_at, next_attempt_at, last_error, updated_at
            FROM {ROOT_DISCOVERY_TARGET_TABLE}
            ORDER BY discovery_did
            "#
        ))
        .fetch_all(sqlite.pool())
        .await?;
        return Ok(rows
            .into_iter()
            .map(|row| DiscoveryNotifyTargetState {
                discovery_did: row.get::<String, _>(0),
                pending_cursor: row.get::<i64, _>(1),
                delivered_cursor: row.get::<i64, _>(2),
                status: row.get::<String, _>(3),
                attempt_count: row.get::<i64, _>(4),
                lease_owner: row.get::<Option<String>, _>(5),
                lease_expires_at: row.get::<Option<String>, _>(6),
                next_attempt_at: row.get::<String, _>(7),
                last_error: row.get::<Option<String>, _>(8),
                updated_at: row.get::<String, _>(9),
            })
            .collect());
    }
    if let Some(postgres) = &state.postgres {
        let rows = sqlx::query(&format!(
            r#"
            SELECT discovery_did, pending_cursor, delivered_cursor, status, attempt_count,
                   lease_owner,
                   to_char(lease_expires_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"'),
                   to_char(next_attempt_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"'),
                   last_error,
                   to_char(updated_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"')
            FROM {ROOT_DISCOVERY_TARGET_TABLE}
            ORDER BY discovery_did
            "#
        ))
        .fetch_all(postgres.pool())
        .await?;
        return Ok(rows
            .into_iter()
            .map(|row| DiscoveryNotifyTargetState {
                discovery_did: row.get::<String, _>(0),
                pending_cursor: row.get::<i64, _>(1),
                delivered_cursor: row.get::<i64, _>(2),
                status: row.get::<String, _>(3),
                attempt_count: row.get::<i64, _>(4),
                lease_owner: row.get::<Option<String>, _>(5),
                lease_expires_at: row.get::<Option<String>, _>(6),
                next_attempt_at: row.get::<String, _>(7),
                last_error: row.get::<Option<String>, _>(8),
                updated_at: row.get::<String, _>(9),
            })
            .collect());
    }
    Ok(Vec::new())
}

pub(crate) async fn claim_discovery_targets_impl(
    state: &AppState,
    worker_id: &str,
    limit: usize,
    lease_seconds: i64,
) -> Result<Vec<DiscoveryNotifyTargetLease>> {
    let now = Utc::now();
    let now_rfc3339 = now.to_rfc3339();
    let lease_expires_at = (now + chrono::Duration::seconds(lease_seconds)).to_rfc3339();
    if let Some(sqlite) = &state.sqlite {
        let mut conn = sqlite.pool().acquire().await?;
        sqlx::query("BEGIN IMMEDIATE").execute(&mut *conn).await?;
        let result = async {
            let rows = sqlx::query(&format!(
                r#"
                SELECT discovery_did, pending_cursor, delivered_cursor
                FROM {ROOT_DISCOVERY_TARGET_TABLE}
                WHERE status = 'active'
                  AND pending_cursor > delivered_cursor
                  AND (
                    NOT EXISTS (
                        SELECT 1 FROM {ROOT_DISCOVERY_ITEM_TABLE} items
                        WHERE items.discovery_did = {ROOT_DISCOVERY_TARGET_TABLE}.discovery_did
                    )
                    OR EXISTS (
                        SELECT 1 FROM {ROOT_DISCOVERY_ITEM_TABLE} items
                        WHERE items.discovery_did = {ROOT_DISCOVERY_TARGET_TABLE}.discovery_did
                          AND items.status IN ('pending', 'retry')
                          AND items.next_attempt_at <= ?
                    )
                  )
                  AND next_attempt_at <= ?
                  AND (lease_expires_at IS NULL OR lease_expires_at <= ?)
                ORDER BY pending_cursor DESC, discovery_did
                LIMIT ?
                "#
            ))
            .bind(&now_rfc3339)
            .bind(&now_rfc3339)
            .bind(&now_rfc3339)
            .bind(limit as i64)
            .fetch_all(&mut *conn)
            .await?;
            let mut claimed = Vec::with_capacity(rows.len());
            for row in rows {
                let discovery_did = row.get::<String, _>(0);
                let pending_cursor = row.get::<i64, _>(1);
                let delivered_cursor = row.get::<i64, _>(2);
                let lease_owner =
                    format!("{worker_id}:{discovery_did}:{pending_cursor}:{now_rfc3339}");
                sqlx::query(&format!(
                    r#"
                    UPDATE {ROOT_DISCOVERY_TARGET_TABLE}
                    SET lease_owner = ?, lease_expires_at = ?, attempt_count = attempt_count + 1,
                        last_error = NULL, updated_at = ?
                    WHERE discovery_did = ?
                    "#
                ))
                .bind(&lease_owner)
                .bind(&lease_expires_at)
                .bind(&now_rfc3339)
                .bind(&discovery_did)
                .execute(&mut *conn)
                .await?;
                claimed.push(DiscoveryNotifyTargetLease {
                    discovery_did,
                    target_cursor: pending_cursor,
                    delivered_cursor,
                    lease_owner,
                });
            }
            sqlx::query("COMMIT").execute(&mut *conn).await?;
            Ok(claimed)
        }
        .await;
        if result.is_err() {
            let _ = sqlx::query("ROLLBACK").execute(&mut *conn).await;
        }
        return result;
    }
    if let Some(postgres) = &state.postgres {
        let rows = sqlx::query(&format!(
            r#"
            WITH claimed AS (
                SELECT discovery_did, pending_cursor, delivered_cursor
                FROM {ROOT_DISCOVERY_TARGET_TABLE}
                WHERE status = 'active'
                  AND pending_cursor > delivered_cursor
                  AND (
                    NOT EXISTS (
                        SELECT 1 FROM {ROOT_DISCOVERY_ITEM_TABLE} items
                        WHERE items.discovery_did = {ROOT_DISCOVERY_TARGET_TABLE}.discovery_did
                    )
                    OR EXISTS (
                        SELECT 1 FROM {ROOT_DISCOVERY_ITEM_TABLE} items
                        WHERE items.discovery_did = {ROOT_DISCOVERY_TARGET_TABLE}.discovery_did
                          AND items.status IN ('pending', 'retry')
                          AND items.next_attempt_at <= $1::timestamptz
                    )
                  )
                  AND next_attempt_at <= $1::timestamptz
                  AND (lease_expires_at IS NULL OR lease_expires_at <= $1::timestamptz)
                ORDER BY pending_cursor DESC, discovery_did
                LIMIT $2
                FOR UPDATE SKIP LOCKED
            )
            UPDATE {ROOT_DISCOVERY_TARGET_TABLE} AS targets
            SET lease_owner = $3 || ':' || claimed.discovery_did || ':' || claimed.pending_cursor || ':' || $1,
                lease_expires_at = NULL,
                attempt_count = targets.attempt_count + 1,
                last_error = NULL,
                updated_at = $1::timestamptz
            FROM claimed
            WHERE targets.discovery_did = claimed.discovery_did
            RETURNING claimed.discovery_did, claimed.pending_cursor, claimed.delivered_cursor, targets.lease_owner
            "#
        ))
        .bind(&now_rfc3339)
        .bind(limit as i64)
        .bind(worker_id)
        .bind(&lease_expires_at)
        .fetch_all(postgres.pool())
        .await?;
        return Ok(rows
            .into_iter()
            .map(|row| DiscoveryNotifyTargetLease {
                discovery_did: row.get::<String, _>(0),
                target_cursor: row.get::<i64, _>(1),
                delivered_cursor: row.get::<i64, _>(2),
                lease_owner: row.get::<String, _>(3),
            })
            .collect());
    }
    Ok(Vec::new())
}

pub(crate) async fn mark_discovery_target_notified_impl(
    state: &AppState,
    discovery_did: &str,
    delivered_cursor: i64,
    lease_owner: &str,
) -> Result<()> {
    let now = Utc::now();
    let now_text = now.to_rfc3339();
    if let Some(sqlite) = &state.sqlite {
        let updated = sqlx::query(&format!(
            r#"
            UPDATE {ROOT_DISCOVERY_TARGET_TABLE}
            SET delivered_cursor = MAX(delivered_cursor, ?),
                status = 'active',
                lease_owner = NULL,
                lease_expires_at = NULL,
                next_attempt_at = ?,
                last_error = NULL,
                updated_at = ?
            WHERE discovery_did = ? AND lease_owner = ?
            "#
        ))
        .bind(delivered_cursor)
        .bind(&now_text)
        .bind(&now_text)
        .bind(discovery_did)
        .bind(lease_owner)
        .execute(sqlite.pool())
        .await?;
        if updated.rows_affected() == 0 {
            return Ok(());
        }
        sqlx::query(&format!(
            r#"
            DELETE FROM {ROOT_DISCOVERY_ITEM_TABLE}
            WHERE discovery_did = ? AND publication_cursor <= ?
            "#
        ))
        .bind(discovery_did)
        .bind(delivered_cursor)
        .execute(sqlite.pool())
        .await?;
        return Ok(());
    }
    if let Some(postgres) = &state.postgres {
        let updated = sqlx::query(&format!(
            r#"
            UPDATE {ROOT_DISCOVERY_TARGET_TABLE}
            SET delivered_cursor = GREATEST(delivered_cursor, $1),
                status = 'active',
                lease_owner = NULL,
                lease_expires_at = NULL,
                next_attempt_at = $2::timestamptz,
                last_error = NULL,
                updated_at = $3::timestamptz
            WHERE discovery_did = $4 AND lease_owner = $5
            "#
        ))
        .bind(delivered_cursor)
        .bind(now)
        .bind(now)
        .bind(discovery_did)
        .bind(lease_owner)
        .execute(postgres.pool())
        .await?;
        if updated.rows_affected() == 0 {
            return Ok(());
        }
        sqlx::query(&format!(
            r#"
            DELETE FROM {ROOT_DISCOVERY_ITEM_TABLE}
            WHERE discovery_did = $1 AND publication_cursor <= $2
            "#
        ))
        .bind(discovery_did)
        .bind(delivered_cursor)
        .execute(postgres.pool())
        .await?;
    }
    Ok(())
}

#[allow(dead_code)]
pub(crate) async fn mark_discovery_items_notified_impl(
    state: &AppState,
    discovery_did: &str,
    delivered_cursors: &[i64],
    lease_owner: &str,
) -> Result<()> {
    let now = Utc::now();
    let max_cursor = delivered_cursors.iter().copied().max();
    if let Some(sqlite) = &state.sqlite {
        let mut tx = sqlite.pool().begin().await?;
        for cursor in delivered_cursors {
            sqlx::query(&format!(
                r#"
                UPDATE {ROOT_DISCOVERY_ITEM_TABLE}
                SET status = 'delivered', delivered_at = ?, last_error = NULL
                WHERE discovery_did = ? AND publication_cursor = ?
                "#
            ))
            .bind(now.to_rfc3339())
            .bind(discovery_did)
            .bind(cursor)
            .execute(&mut *tx)
            .await?;
        }
        let delivered_cursor: Option<i64> = sqlx::query_scalar(&format!(
            r#"
            SELECT MAX(publication_cursor)
            FROM {ROOT_DISCOVERY_ITEM_TABLE}
            WHERE discovery_did = ? AND status IN ('delivered', 'dead_letter')
              AND publication_cursor < COALESCE((
                SELECT MIN(publication_cursor)
                FROM {ROOT_DISCOVERY_ITEM_TABLE}
                WHERE discovery_did = ? AND status IN ('pending', 'retry')
              ), 9223372036854775807)
            "#
        ))
        .bind(discovery_did)
        .bind(discovery_did)
        .fetch_one(&mut *tx)
        .await?;
        let updated = sqlx::query(&format!(
            r#"
            UPDATE {ROOT_DISCOVERY_TARGET_TABLE}
            SET delivered_cursor = CASE
                    WHEN ? IS NULL THEN delivered_cursor
                    ELSE MAX(delivered_cursor, ?)
                END,
                pending_cursor = CASE
                    WHEN NOT EXISTS (
                        SELECT 1 FROM {ROOT_DISCOVERY_ITEM_TABLE}
                        WHERE discovery_did = ? AND status IN ('pending', 'retry')
                    ) THEN CASE
                        WHEN ? IS NULL THEN pending_cursor
                        ELSE MAX(pending_cursor, ?)
                    END
                    ELSE pending_cursor
                END,
                status = 'active',
                lease_owner = NULL,
                lease_expires_at = NULL,
                next_attempt_at = ?,
                last_error = NULL,
                updated_at = ?
            WHERE discovery_did = ? AND lease_owner = ?
            "#
        ))
        .bind(delivered_cursor)
        .bind(delivered_cursor)
        .bind(discovery_did)
        .bind(max_cursor)
        .bind(max_cursor)
        .bind(now.to_rfc3339())
        .bind(now.to_rfc3339())
        .bind(discovery_did)
        .bind(lease_owner)
        .execute(&mut *tx)
        .await?;
        if updated.rows_affected() == 0 {
            return Ok(());
        }
        sqlx::query(&format!(
            r#"
            UPDATE {ROOT_DISCOVERY_TARGET_TABLE}
            SET pending_cursor = CASE
                WHEN NOT EXISTS (
                    SELECT 1 FROM {ROOT_DISCOVERY_ITEM_TABLE}
                    WHERE discovery_did = ? AND status IN ('pending', 'retry')
                ) THEN delivered_cursor
                ELSE pending_cursor
            END
            WHERE discovery_did = ?
            "#
        ))
        .bind(discovery_did)
        .bind(discovery_did)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        return Ok(());
    }
    if let Some(postgres) = &state.postgres {
        let mut tx = postgres.pool().begin().await?;
        for cursor in delivered_cursors {
            sqlx::query(&format!(
                r#"
                UPDATE {ROOT_DISCOVERY_ITEM_TABLE}
                SET status = 'delivered', delivered_at = $1::timestamptz, last_error = NULL
                WHERE discovery_did = $2 AND publication_cursor = $3
                "#
            ))
            .bind(now)
            .bind(discovery_did)
            .bind(cursor)
            .execute(&mut *tx)
            .await?;
        }
        let delivered_cursor: Option<i64> = sqlx::query_scalar(&format!(
            r#"
            SELECT MAX(publication_cursor)
            FROM {ROOT_DISCOVERY_ITEM_TABLE}
            WHERE discovery_did = $1 AND status IN ('delivered', 'dead_letter')
              AND publication_cursor < COALESCE((
                SELECT MIN(publication_cursor)
                FROM {ROOT_DISCOVERY_ITEM_TABLE}
                WHERE discovery_did = $1 AND status IN ('pending', 'retry')
              ), 9223372036854775807)
            "#
        ))
        .bind(discovery_did)
        .fetch_one(&mut *tx)
        .await?;
        let updated = sqlx::query(&format!(
            r#"
            UPDATE {ROOT_DISCOVERY_TARGET_TABLE}
            SET delivered_cursor = CASE
                    WHEN $1::bigint IS NULL THEN delivered_cursor
                    ELSE GREATEST(delivered_cursor, $1::bigint)
                END,
                pending_cursor = CASE
                    WHEN NOT EXISTS (
                        SELECT 1 FROM {ROOT_DISCOVERY_ITEM_TABLE}
                        WHERE discovery_did = $2 AND status IN ('pending', 'retry')
                    ) THEN CASE
                        WHEN $3::bigint IS NULL THEN pending_cursor
                        ELSE GREATEST(pending_cursor, $3::bigint)
                    END
                    ELSE pending_cursor
                END,
                status = 'active',
                lease_owner = NULL,
                lease_expires_at = $4::timestamptz,
                next_attempt_at = $4::timestamptz,
                last_error = NULL,
                updated_at = $4::timestamptz
            WHERE discovery_did = $2 AND lease_owner = $5
            "#
        ))
        .bind(delivered_cursor)
        .bind(discovery_did)
        .bind(max_cursor)
        .bind(now)
        .bind(lease_owner)
        .execute(&mut *tx)
        .await?;
        if updated.rows_affected() == 0 {
            return Ok(());
        }
        sqlx::query(&format!(
            r#"
            UPDATE {ROOT_DISCOVERY_TARGET_TABLE}
            SET pending_cursor = CASE
                WHEN NOT EXISTS (
                    SELECT 1 FROM {ROOT_DISCOVERY_ITEM_TABLE}
                    WHERE discovery_did = $1 AND status IN ('pending', 'retry')
                ) THEN delivered_cursor
                ELSE pending_cursor
            END
            WHERE discovery_did = $1
            "#
        ))
        .bind(discovery_did)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
    }
    Ok(())
}

#[allow(dead_code)]
pub(crate) async fn mark_discovery_items_retry_impl(
    state: &AppState,
    discovery_did: &str,
    failed_cursors: &[i64],
    error: &str,
) -> Result<()> {
    if failed_cursors.is_empty() {
        return Ok(());
    }
    let retry_after = (Utc::now()
        + chrono::Duration::seconds(state.config.security.workers.retry_backoff_seconds))
    .to_rfc3339();
    if let Some(sqlite) = &state.sqlite {
        for cursor in failed_cursors {
            sqlx::query(&format!(
                r#"
                UPDATE {ROOT_DISCOVERY_ITEM_TABLE}
                SET attempt_count = attempt_count + 1,
                    status = CASE
                        WHEN attempt_count + 1 >= ? THEN 'dead_letter'
                        ELSE 'retry'
                    END,
                    next_attempt_at = ?,
                    last_error = ?
                WHERE discovery_did = ? AND publication_cursor = ?
                  AND status IN ('pending', 'retry')
                "#
            ))
            .bind(DISCOVERY_NOTIFICATION_MAX_RETRIES)
            .bind(&retry_after)
            .bind(error)
            .bind(discovery_did)
            .bind(cursor)
            .execute(sqlite.pool())
            .await?;
        }
        sqlx::query(&format!(
            r#"
            UPDATE {ROOT_DISCOVERY_TARGET_TABLE}
            SET delivered_cursor = MAX(
                delivered_cursor,
                COALESCE((
                    SELECT MAX(publication_cursor)
                    FROM {ROOT_DISCOVERY_ITEM_TABLE}
                    WHERE discovery_did = ? AND status IN ('delivered', 'dead_letter')
                      AND publication_cursor < COALESCE((
                          SELECT MIN(publication_cursor)
                          FROM {ROOT_DISCOVERY_ITEM_TABLE}
                          WHERE discovery_did = ? AND status IN ('pending', 'retry')
                      ), 9223372036854775807)
                ), delivered_cursor)
            ),
            pending_cursor = CASE
                WHEN NOT EXISTS (
                    SELECT 1 FROM {ROOT_DISCOVERY_ITEM_TABLE}
                    WHERE discovery_did = ? AND status IN ('pending', 'retry')
                ) THEN MAX(
                    pending_cursor,
                    COALESCE((
                        SELECT MAX(publication_cursor)
                        FROM {ROOT_DISCOVERY_ITEM_TABLE}
                        WHERE discovery_did = ? AND status IN ('delivered', 'dead_letter')
                    ), pending_cursor)
                )
                ELSE pending_cursor
            END
            WHERE discovery_did = ?
            "#
        ))
        .bind(discovery_did)
        .bind(discovery_did)
        .bind(discovery_did)
        .bind(discovery_did)
        .bind(discovery_did)
        .execute(sqlite.pool())
        .await?;
        return Ok(());
    }
    if let Some(postgres) = &state.postgres {
        for cursor in failed_cursors {
            sqlx::query(&format!(
                r#"
                UPDATE {ROOT_DISCOVERY_ITEM_TABLE}
                SET attempt_count = attempt_count + 1,
                    status = CASE
                        WHEN attempt_count + 1 >= $1 THEN 'dead_letter'
                        ELSE 'retry'
                    END,
                    next_attempt_at = $2::timestamptz,
                    last_error = $3
                WHERE discovery_did = $4 AND publication_cursor = $5
                  AND status IN ('pending', 'retry')
                "#
            ))
            .bind(DISCOVERY_NOTIFICATION_MAX_RETRIES)
            .bind(&retry_after)
            .bind(error)
            .bind(discovery_did)
            .bind(cursor)
            .execute(postgres.pool())
            .await?;
        }
        sqlx::query(&format!(
            r#"
            UPDATE {ROOT_DISCOVERY_TARGET_TABLE}
            SET delivered_cursor = GREATEST(
                delivered_cursor,
                COALESCE((
                    SELECT MAX(publication_cursor)
                    FROM {ROOT_DISCOVERY_ITEM_TABLE}
                    WHERE discovery_did = $1 AND status IN ('delivered', 'dead_letter')
                      AND publication_cursor < COALESCE((
                          SELECT MIN(publication_cursor)
                          FROM {ROOT_DISCOVERY_ITEM_TABLE}
                          WHERE discovery_did = $1 AND status IN ('pending', 'retry')
                      ), 9223372036854775807)
                ), delivered_cursor)
            ),
            pending_cursor = CASE
                WHEN NOT EXISTS (
                    SELECT 1 FROM {ROOT_DISCOVERY_ITEM_TABLE}
                    WHERE discovery_did = $1 AND status IN ('pending', 'retry')
                ) THEN GREATEST(
                    pending_cursor,
                    COALESCE((
                        SELECT MAX(publication_cursor)
                        FROM {ROOT_DISCOVERY_ITEM_TABLE}
                        WHERE discovery_did = $1 AND status IN ('delivered', 'dead_letter')
                    ), pending_cursor)
                )
                ELSE pending_cursor
            END
            WHERE discovery_did = $1
            "#
        ))
        .bind(discovery_did)
        .execute(postgres.pool())
        .await?;
    }
    Ok(())
}

pub(crate) async fn mark_discovery_target_retry_impl(
    state: &AppState,
    discovery_did: &str,
    error: &str,
    lease_owner: &str,
) -> Result<()> {
    let retry_after = (Utc::now()
        + chrono::Duration::seconds(state.config.security.workers.retry_backoff_seconds))
    .to_rfc3339();
    let now = Utc::now().to_rfc3339();
    if let Some(sqlite) = &state.sqlite {
        sqlx::query(&format!(
            r#"
            UPDATE {ROOT_DISCOVERY_TARGET_TABLE}
            SET lease_owner = NULL,
                lease_expires_at = NULL,
                next_attempt_at = ?,
                last_error = ?,
                updated_at = ?
            WHERE discovery_did = ? AND lease_owner = ?
            "#
        ))
        .bind(&retry_after)
        .bind(error)
        .bind(&now)
        .bind(discovery_did)
        .bind(lease_owner)
        .execute(sqlite.pool())
        .await?;
        return Ok(());
    }
    if let Some(postgres) = &state.postgres {
        sqlx::query(&format!(
            r#"
            UPDATE {ROOT_DISCOVERY_TARGET_TABLE}
            SET lease_owner = NULL,
                lease_expires_at = NULL,
                next_attempt_at = $1::timestamptz,
                last_error = $2,
                updated_at = $3::timestamptz
            WHERE discovery_did = $4 AND lease_owner = $5
            "#
        ))
        .bind(&retry_after)
        .bind(error)
        .bind(&now)
        .bind(discovery_did)
        .bind(lease_owner)
        .execute(postgres.pool())
        .await?;
    }
    Ok(())
}


pub(crate) async fn oldest_ready_discovery_target_age_ms_impl(
    state: &AppState,
) -> Result<Option<u128>> {
    let now = Utc::now();
    let now_rfc3339 = now.to_rfc3339();
    if let Some(sqlite) = &state.sqlite {
        let row = sqlx::query(&format!(
            r#"
            SELECT MIN(updated_at)
            FROM {ROOT_DISCOVERY_TARGET_TABLE}
            WHERE status = 'active'
              AND pending_cursor > delivered_cursor
              AND next_attempt_at <= ?
              AND (lease_expires_at IS NULL OR lease_expires_at <= ?)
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
                MIN(updated_at) AT TIME ZONE 'UTC',
                'YYYY-MM-DD"T"HH24:MI:SS.US"Z"'
            )
            FROM {ROOT_DISCOVERY_TARGET_TABLE}
            WHERE status = 'active'
              AND pending_cursor > delivered_cursor
              AND next_attempt_at <= $1::timestamptz
              AND (lease_expires_at IS NULL OR lease_expires_at <= $2::timestamptz)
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

fn discovery_notification_item_from_projection(
    row: PublicationProjectionRow,
) -> DiscoveryNotificationItem {
    DiscoveryNotificationItem {
        publication_cursor: row.publication_cursor,
        resource_did: row.resource_did,
        package_version: row.package_version,
        package_hash: row.package_hash,
        metadata_hash: row.metadata_hash,
        did_document_hash: row.did_document_hash,
        resource_type: row.resource_type,
        capability_tags: row.capability_tags,
        authorized_domains: row.authorized_domains,
    }
}

pub(super) fn authorized_domains_match(
    resource_domains: &[String],
    discovery_domains: &[String],
) -> bool {
    if discovery_domains.iter().any(|domain| domain == "*") {
        return true;
    }
    if resource_domains.is_empty() || discovery_domains.is_empty() {
        return false;
    }
    resource_domains.iter().all(|resource_domain| {
        discovery_domains
            .iter()
            .any(|discovery_domain| domain_covers(discovery_domain, resource_domain))
    })
}

fn domain_covers(granted_domain: &str, resource_domain: &str) -> bool {
    granted_domain == resource_domain
        || resource_domain
            .strip_prefix(granted_domain)
            .is_some_and(|suffix| suffix.starts_with('.'))
}

pub(crate) fn discovery_notification_targets_for_authorized_rows(
    packages: &[(ResourcePackage, i64)],
    discovery_nodes: &BTreeMap<String, DiscoveryAuthorizationState>,
    _tag_tree: &CapabilityTagTree,
) -> Vec<DiscoveryNotificationTargetItem> {
    if packages.is_empty() {
        return Vec::new();
    }
    let active_discoveries = discovery_nodes
        .iter()
        .filter(|(_, auth)| auth.status == "active")
        .collect::<Vec<_>>();
    if active_discoveries.is_empty() {
        return Vec::new();
    }
    let mut items = Vec::new();
    for (package, publication_cursor) in packages {
        let item = DiscoveryNotificationItem {
            resource_did: package.resource_did.clone(),
            package_version: package.package_version.clone(),
            publication_cursor: *publication_cursor,
            package_hash: package.package_hash.clone(),
            metadata_hash: package.metadata_hash.clone(),
            did_document_hash: package.did_document_hash.clone(),
            resource_type: serde_json::to_value(&package.resource_type)
                .ok()
                .and_then(|value| value.as_str().map(ToOwned::to_owned))
                .unwrap_or_else(|| "unknown".to_owned()),
            capability_tags: package.metadata.capability_tags.clone(),
            authorized_domains: package.metadata.authorized_domains.clone(),
        };
        for (discovery_did, auth) in &active_discoveries {
            if authorized_domains_match(&item.authorized_domains, &auth.authorized_domains) {
                items.push(DiscoveryNotificationTargetItem {
                    discovery_did: (*discovery_did).clone(),
                    item: item.clone(),
                });
            }
        }
    }
    items
}

pub(crate) fn discovery_target_cursors_from_items(
    items: &[DiscoveryNotificationTargetItem],
) -> BTreeMap<String, i64> {
    let mut target_cursors = BTreeMap::<String, i64>::new();
    for item in items {
        target_cursors
            .entry(item.discovery_did.clone())
            .and_modify(|cursor| *cursor = (*cursor).max(item.item.publication_cursor))
            .or_insert(item.item.publication_cursor);
    }
    target_cursors
}

pub(super) fn discovery_notification_targets_for_projection_rows(
    rows: &[PublicationProjectionRow],
    discovery_nodes: &BTreeMap<String, DiscoveryAuthorizationState>,
    _tag_tree: &CapabilityTagTree,
) -> (Vec<DiscoveryNotificationTargetItem>, BTreeMap<String, i64>) {
    if rows.is_empty() {
        return (Vec::new(), BTreeMap::new());
    }
    let active_discoveries = discovery_nodes
        .iter()
        .filter(|(_, auth)| auth.status == "active")
        .collect::<Vec<_>>();
    if active_discoveries.is_empty() {
        return (Vec::new(), BTreeMap::new());
    }
    let mut items = Vec::new();
    let mut target_cursors = BTreeMap::<String, i64>::new();
    for row in rows {
        let item = discovery_notification_item_from_projection(row.clone());
        for (discovery_did, auth) in &active_discoveries {
            if authorized_domains_match(&item.authorized_domains, &auth.authorized_domains) {
                items.push(DiscoveryNotificationTargetItem {
                    discovery_did: (*discovery_did).clone(),
                    item: item.clone(),
                });
                target_cursors
                    .entry((*discovery_did).clone())
                    .and_modify(|cursor| *cursor = (*cursor).max(item.publication_cursor))
                    .or_insert(item.publication_cursor);
            }
        }
    }
    (items, target_cursors)
}

pub(crate) async fn authorized_discovery_summary_items_impl(
    state: &AppState,
    discovery_did: &str,
    delivered_cursor: i64,
    target_cursor: i64,
    max_items: usize,
) -> Result<Vec<DiscoveryNotificationItem>> {
    if target_cursor <= delivered_cursor || max_items == 0 {
        return Ok(Vec::new());
    }
    let Some(discovery_auth) = super::current_authorization_state(state)
        .discovery_nodes
        .get(discovery_did)
        .cloned()
    else {
        return Ok(Vec::new());
    };
    if discovery_auth.status != "active" {
        return Ok(Vec::new());
    }

    let target_cursor = first_unpublished_publication_cursor(
        state,
        &discovery_auth.authorized_domains,
        delivered_cursor,
        target_cursor,
    )
    .await?
    .map_or(target_cursor, |cursor| cursor.saturating_sub(1));
    if target_cursor <= delivered_cursor {
        return Ok(Vec::new());
    }

    let mut items_by_cursor = std::collections::BTreeMap::<i64, DiscoveryNotificationItem>::new();
    for item in load_authorized_discovery_summary_items_from_store(
        state,
        discovery_did,
        delivered_cursor,
        target_cursor,
        max_items,
    )
    .await?
    {
        if authorized_domains_match(&item.authorized_domains, &discovery_auth.authorized_domains) {
            items_by_cursor.insert(item.publication_cursor, item);
        }
    }

    if let Some(sqlite) = &state.sqlite {
        let window = max_items.max(1).saturating_mul(4).max(100);
        let mut scan_cursor = delivered_cursor;
        while scan_cursor < target_cursor
            && (items_by_cursor.len() < max_items
                || items_by_cursor
                    .keys()
                    .nth(max_items - 1)
                    .is_some_and(|cursor| scan_cursor < *cursor))
        {
            let rows = sqlx::query(&format!(
                r#"
                SELECT versions.publication_cursor, versions.package_json
                FROM {ROOT_SUBJECT_VERSION_TABLE} AS versions
                JOIN {ROOT_CDN_JOB_TABLE} AS jobs
                  ON jobs.job_key = versions.subject_did || ':' || versions.version
                WHERE versions.publication_cursor > ? AND versions.publication_cursor <= ?
                  AND jobs.status = 'published'
                ORDER BY versions.publication_cursor
                LIMIT ?
                "#
            ))
            .bind(scan_cursor)
            .bind(target_cursor)
            .bind(window as i64)
            .fetch_all(sqlite.pool())
            .await?;
            if rows.is_empty() {
                break;
            }
            let row_count = rows.len();
            for row in rows {
                let publication_cursor = row.get::<i64, _>(0);
                scan_cursor = publication_cursor;
                if items_by_cursor.contains_key(&publication_cursor) {
                    continue;
                }
                let package = serde_json::from_str::<ResourcePackage>(&row.get::<String, _>(1))?;
                let item = discovery_notification_item_from_package(publication_cursor, package)?;
                if authorized_domains_match(
                    &item.authorized_domains,
                    &discovery_auth.authorized_domains,
                ) {
                    items_by_cursor.insert(publication_cursor, item);
                }
            }
            if row_count < window {
                break;
            }
        }
        return Ok(items_by_cursor.into_values().take(max_items).collect());
    } else if state.postgres.is_some() {
        let window = max_items.max(1).saturating_mul(4).max(100);
        let mut scan_cursor = delivered_cursor;
        while scan_cursor < target_cursor
            && (items_by_cursor.len() < max_items
                || items_by_cursor
                    .keys()
                    .nth(max_items - 1)
                    .is_some_and(|cursor| scan_cursor < *cursor))
        {
            let rows = postgres_publication_projection_rows_by_cursor_range(
                state,
                scan_cursor,
                target_cursor,
                window,
            )
            .await?;
            if rows.is_empty() {
                break;
            }
            let row_count = rows.len();
            for row in rows {
                let publication_cursor = row.publication_cursor;
                scan_cursor = publication_cursor;
                if items_by_cursor.contains_key(&publication_cursor) {
                    continue;
                }
                let item = discovery_notification_item_from_projection(row);
                if authorized_domains_match(
                    &item.authorized_domains,
                    &discovery_auth.authorized_domains,
                ) {
                    items_by_cursor.insert(publication_cursor, item);
                }
            }
            if row_count < window {
                break;
            }
        }
        return Ok(items_by_cursor.into_values().take(max_items).collect());
    }
    Ok(items_by_cursor.into_values().take(max_items).collect())
}

async fn load_authorized_discovery_summary_items_from_store(
    state: &AppState,
    discovery_did: &str,
    delivered_cursor: i64,
    target_cursor: i64,
    max_items: usize,
) -> Result<Vec<DiscoveryNotificationItem>> {
    let now = Utc::now();
    if let Some(sqlite) = &state.sqlite {
        let db_rows = sqlx::query(&format!(
            r#"
            SELECT publication_cursor, resource_did, package_version, package_hash,
                   metadata_hash, did_document_hash, resource_type, capability_tags_json,
                   authorized_domains_json
            FROM {ROOT_DISCOVERY_ITEM_TABLE}
            WHERE discovery_did = ?
              AND publication_cursor > ? AND publication_cursor <= ?
              AND status IN ('pending', 'retry')
              AND next_attempt_at <= ?
            ORDER BY publication_cursor
            LIMIT ?
            "#
        ))
        .bind(discovery_did)
        .bind(delivered_cursor)
        .bind(target_cursor)
        .bind(now.to_rfc3339())
        .bind(max_items as i64)
        .fetch_all(sqlite.pool())
        .await?;
        return db_rows
            .into_iter()
            .map(|row| {
                Ok(DiscoveryNotificationItem {
                    publication_cursor: row.get::<i64, _>(0),
                    resource_did: row.get::<String, _>(1),
                    package_version: row.get::<String, _>(2),
                    package_hash: row.get::<String, _>(3),
                    metadata_hash: row.get::<String, _>(4),
                    did_document_hash: row.get::<String, _>(5),
                    resource_type: row.get::<String, _>(6),
                    capability_tags: serde_json::from_str::<Vec<String>>(&row.get::<String, _>(7))?,
                    authorized_domains: serde_json::from_str::<Vec<String>>(
                        &row.get::<String, _>(8),
                    )?,
                })
            })
            .collect();
    } else if let Some(postgres) = &state.postgres {
        let db_rows = sqlx::query(&format!(
            r#"
            SELECT publication_cursor, resource_did, package_version, package_hash,
                   metadata_hash, did_document_hash, resource_type,
                   capability_tags_json::text,
                   authorized_domains_json::text
            FROM {ROOT_DISCOVERY_ITEM_TABLE}
            WHERE discovery_did = $1
              AND publication_cursor > $2 AND publication_cursor <= $3
              AND status IN ('pending', 'retry')
              AND next_attempt_at <= $4::timestamptz
            ORDER BY publication_cursor
            LIMIT $5
            "#
        ))
        .bind(discovery_did)
        .bind(delivered_cursor)
        .bind(target_cursor)
        .bind(now)
        .bind(max_items as i64)
        .fetch_all(postgres.pool())
        .await?;
        return db_rows
            .into_iter()
            .map(|row| {
                Ok(DiscoveryNotificationItem {
                    publication_cursor: row.get::<i64, _>(0),
                    resource_did: row.get::<String, _>(1),
                    package_version: row.get::<String, _>(2),
                    package_hash: row.get::<String, _>(3),
                    metadata_hash: row.get::<String, _>(4),
                    did_document_hash: row.get::<String, _>(5),
                    resource_type: row.get::<String, _>(6),
                    capability_tags: serde_json::from_str::<Vec<String>>(&row.get::<String, _>(7))?,
                    authorized_domains: serde_json::from_str::<Vec<String>>(
                        &row.get::<String, _>(8),
                    )?,
                })
            })
            .collect();
    }
    Ok(Vec::new())
}

fn discovery_notification_item_from_package(
    publication_cursor: i64,
    package: ResourcePackage,
) -> Result<DiscoveryNotificationItem> {
    Ok(DiscoveryNotificationItem {
        publication_cursor,
        resource_did: package.resource_did,
        package_version: package.package_version,
        package_hash: package.package_hash,
        metadata_hash: package.metadata_hash,
        did_document_hash: package.did_document_hash,
        resource_type: serde_json::to_value(&package.resource_type)
            .ok()
            .and_then(|value| value.as_str().map(ToOwned::to_owned))
            .unwrap_or_else(|| "unknown".to_owned()),
        capability_tags: package.metadata.capability_tags,
        authorized_domains: package.metadata.authorized_domains,
    })
}
