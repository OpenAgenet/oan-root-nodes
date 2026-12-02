// Copyright (c) 2026 OpenAgenet contributors
//
// Initial author: JINLIANG XU
// Email: jlxufly@gmail.com

use super::*;

pub(super) async fn ensure_sqlite_column(
    sqlite: &SqliteJsonStore,
    table: &str,
    column: &str,
    definition: &str,
) -> Result<()> {
    let rows = sqlx::query(&format!("PRAGMA table_info({table})"))
        .fetch_all(sqlite.pool())
        .await?;
    if !rows.iter().any(|row| row.get::<String, _>(1) == column) {
        sqlx::query(&format!("ALTER TABLE {table} ADD COLUMN {definition}"))
            .execute(sqlite.pool())
            .await?;
    }
    Ok(())
}

pub(super) async fn initialize_root_sqlite(sqlite: &SqliteJsonStore) -> Result<()> {
    sqlite
        .execute_batch(&format!(
            r#"
            CREATE TABLE IF NOT EXISTS {ROOT_BULLETIN_EVENT_TABLE} (
                sequence INTEGER PRIMARY KEY,
                event_type TEXT NOT NULL,
                subject_did TEXT NOT NULL,
                actor_did TEXT NOT NULL,
                payload_json TEXT NOT NULL,
                previous_hash TEXT,
                event_hash TEXT NOT NULL UNIQUE,
                event_json TEXT NOT NULL,
                created_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS {ROOT_SUBJECT_LATEST_TABLE} (
                subject_did TEXT PRIMARY KEY,
                current_version TEXT NOT NULL,
                did_document_hash TEXT NOT NULL,
                metadata_hash TEXT NOT NULL,
                current_controller_did TEXT,
                control_revision INTEGER NOT NULL DEFAULT 0,
                continuity_status TEXT NOT NULL DEFAULT 'ready',
                continuity_error TEXT,
                operation TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS {ROOT_SUBJECT_VERSION_TABLE} (
                publication_cursor INTEGER UNIQUE,
                subject_did TEXT NOT NULL,
                version TEXT NOT NULL,
                did_document_hash TEXT NOT NULL,
                metadata_hash TEXT NOT NULL,
                package_hash TEXT NOT NULL DEFAULT '',
                package_json TEXT NOT NULL,
                archive_path TEXT NOT NULL,
                accepted_at TEXT NOT NULL,
                PRIMARY KEY(subject_did, version)
            );
            CREATE TABLE IF NOT EXISTS {ROOT_PACKAGE_JOB_TABLE} (
                job_key TEXT PRIMARY KEY,
                subject_did TEXT NOT NULL,
                version TEXT NOT NULL,
                package_json TEXT NOT NULL,
                status TEXT NOT NULL,
                operation TEXT NOT NULL,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS {ROOT_DISCOVERY_TARGET_TABLE} (
                discovery_did TEXT PRIMARY KEY,
                pending_cursor INTEGER NOT NULL DEFAULT 0,
                delivered_cursor INTEGER NOT NULL DEFAULT 0,
                status TEXT NOT NULL DEFAULT 'ready',
                attempt_count INTEGER NOT NULL DEFAULT 0,
                lease_owner TEXT,
                lease_expires_at TEXT,
                next_attempt_at TEXT NOT NULL,
                last_error TEXT,
                updated_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS {ROOT_DISCOVERY_ITEM_TABLE} (
                discovery_did TEXT NOT NULL,
                publication_cursor INTEGER NOT NULL,
                resource_did TEXT NOT NULL,
                package_version TEXT NOT NULL,
                package_hash TEXT NOT NULL,
                metadata_hash TEXT NOT NULL,
                did_document_hash TEXT NOT NULL,
                resource_type TEXT NOT NULL,
                capability_tags_json TEXT NOT NULL,
                authorized_domains_json TEXT NOT NULL DEFAULT '[]',
                status TEXT NOT NULL DEFAULT 'pending',
                attempt_count INTEGER NOT NULL DEFAULT 0,
                lease_owner TEXT,
                lease_expires_at TEXT,
                next_attempt_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                last_error TEXT,
                PRIMARY KEY(discovery_did, publication_cursor)
            );
            CREATE TABLE IF NOT EXISTS {ROOT_IDENTITY_RESOURCE_TABLE} (
                resource_did TEXT PRIMARY KEY,
                identity_did TEXT NOT NULL,
                resource_type TEXT NOT NULL,
                did_document_hash TEXT NOT NULL,
                package_version TEXT NOT NULL,
                publication_cursor INTEGER NOT NULL,
                accepted_at TEXT NOT NULL,
                eligible INTEGER NOT NULL DEFAULT 1,
                updated_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS {ROOT_IDENTITY_BINDING_TABLE} (
                controller_did TEXT NOT NULL,
                resource_did TEXT NOT NULL,
                verification_method TEXT NOT NULL,
                public_key_jwk TEXT,
                public_key_multibase TEXT,
                accepted_at TEXT NOT NULL,
                status TEXT NOT NULL,
                authorized_by_did TEXT,
                authorization_proof_hash TEXT,
                package_version TEXT,
                binding_source TEXT NOT NULL DEFAULT 'verified-transition',
                updated_at TEXT NOT NULL,
                PRIMARY KEY(controller_did, resource_did, verification_method)
            );
            CREATE TABLE IF NOT EXISTS {ROOT_PROOF_NONCE_TABLE} (
                proof_kind TEXT NOT NULL,
                signer_did TEXT NOT NULL,
                nonce TEXT NOT NULL,
                expires_at TEXT NOT NULL,
                created_at TEXT NOT NULL,
                PRIMARY KEY(proof_kind, signer_did, nonce)
            );
            CREATE TABLE IF NOT EXISTS {ROOT_TRANSITION_AUDIT_TABLE} (
                resource_did TEXT NOT NULL,
                package_version TEXT NOT NULL,
                request_id TEXT NOT NULL,
                previous_version TEXT,
                previous_hash TEXT,
                next_hash TEXT NOT NULL,
                previous_controller_did TEXT,
                next_controller_did TEXT NOT NULL,
                authorizations_json TEXT NOT NULL,
                transition_source TEXT NOT NULL,
                accepted_at TEXT NOT NULL,
                PRIMARY KEY(resource_did, package_version)
            );
            CREATE TABLE IF NOT EXISTS {ROOT_CONTINUITY_MIGRATION_TABLE} (
                name TEXT PRIMARY KEY,
                status TEXT NOT NULL,
                last_subject_did TEXT,
                processed_count INTEGER NOT NULL DEFAULT 0,
                last_error TEXT,
                updated_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS {ROOT_IDENTITY_BOOTSTRAP_STATE_TABLE} (
                name TEXT PRIMARY KEY,
                status TEXT NOT NULL,
                last_cursor INTEGER NOT NULL DEFAULT 0,
                updated_at TEXT NOT NULL,
                last_error TEXT
            );
            CREATE TABLE IF NOT EXISTS {ROOT_IDENTITY_DIRECTORY_TABLE} (
                identity_did TEXT PRIMARY KEY,
                status TEXT NOT NULL DEFAULT 'active',
                resource_count INTEGER NOT NULL DEFAULT 0,
                public_keys_json TEXT NOT NULL DEFAULT '[]',
                updated_at TEXT NOT NULL,
                directory_revision INTEGER NOT NULL DEFAULT 0
            );
            "#
        ))
        .await?;
    ensure_sqlite_column(
        sqlite,
        ROOT_SUBJECT_VERSION_TABLE,
        "package_hash",
        "package_hash TEXT NOT NULL DEFAULT ''",
    )
    .await?;
    ensure_sqlite_column(
        sqlite,
        ROOT_SUBJECT_LATEST_TABLE,
        "current_controller_did",
        "current_controller_did TEXT",
    )
    .await?;
    ensure_sqlite_column(
        sqlite,
        ROOT_SUBJECT_LATEST_TABLE,
        "control_revision",
        "control_revision INTEGER NOT NULL DEFAULT 0",
    )
    .await?;
    ensure_sqlite_column(
        sqlite,
        ROOT_SUBJECT_LATEST_TABLE,
        "continuity_status",
        "continuity_status TEXT NOT NULL DEFAULT 'ready'",
    )
    .await?;
    ensure_sqlite_column(
        sqlite,
        ROOT_SUBJECT_LATEST_TABLE,
        "continuity_error",
        "continuity_error TEXT",
    )
    .await?;
    for (column, definition) in [
        ("authorized_by_did", "authorized_by_did TEXT"),
        ("authorization_proof_hash", "authorization_proof_hash TEXT"),
        ("package_version", "package_version TEXT"),
        (
            "binding_source",
            "binding_source TEXT NOT NULL DEFAULT 'verified-transition'",
        ),
    ] {
        ensure_sqlite_column(sqlite, ROOT_IDENTITY_BINDING_TABLE, column, definition).await?;
    }
    sqlite
        .execute_batch(&format!(
            "ALTER TABLE {ROOT_SUBJECT_VERSION_TABLE}
             ADD COLUMN publication_cursor INTEGER;"
        ))
        .await
        .ok();
    sqlite
        .execute_batch(&format!(
            "ALTER TABLE {ROOT_DISCOVERY_ITEM_TABLE}
             ADD COLUMN authorized_domains_json TEXT NOT NULL DEFAULT '[]';"
        ))
        .await
        .ok();
    sqlite
        .execute_batch(&format!(
            "ALTER TABLE {ROOT_DISCOVERY_ITEM_TABLE}
             ADD COLUMN status TEXT NOT NULL DEFAULT 'pending';"
        ))
        .await
        .ok();
    sqlite
        .execute_batch(&format!(
            "ALTER TABLE {ROOT_DISCOVERY_ITEM_TABLE}
             ADD COLUMN attempt_count INTEGER NOT NULL DEFAULT 0;"
        ))
        .await
        .ok();
    sqlite
        .execute_batch(&format!(
            "ALTER TABLE {ROOT_DISCOVERY_ITEM_TABLE}
             ADD COLUMN lease_owner TEXT;"
        ))
        .await
        .ok();
    sqlite
        .execute_batch(&format!(
            "ALTER TABLE {ROOT_DISCOVERY_ITEM_TABLE}
             ADD COLUMN lease_expires_at TEXT;"
        ))
        .await
        .ok();
    sqlite
        .execute_batch(&format!(
            "ALTER TABLE {ROOT_DISCOVERY_ITEM_TABLE}
             ADD COLUMN next_attempt_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP;"
        ))
        .await
        .ok();
    sqlite
        .execute_batch(&format!(
            "ALTER TABLE {ROOT_DISCOVERY_ITEM_TABLE}
             ADD COLUMN last_error TEXT;"
        ))
        .await
        .ok();
    sqlite
        .execute_batch(&format!(
            "UPDATE {ROOT_SUBJECT_VERSION_TABLE}
             SET publication_cursor = rowid
             WHERE publication_cursor IS NULL;"
        ))
        .await?;
    if let Err(error) = initialize_controller_continuity_sqlite(sqlite).await {
        let _ = sqlx::query(&format!(
            "UPDATE {ROOT_CONTINUITY_MIGRATION_TABLE} SET status = 'failed', last_error = ?, updated_at = ? WHERE name = ?"
        ))
        .bind(error.to_string())
        .bind(Utc::now().to_rfc3339())
        .bind(ROOT_CONTINUITY_MIGRATION_NAME)
        .execute(sqlite.pool())
        .await;
        return Err(error);
    }
    sqlite.ensure_leased_job_table(ROOT_CDN_JOB_TABLE).await?;
    sqlite
        .ensure_leased_job_table(ROOT_CDN_OUTBOX_TABLE)
        .await?;
    Ok(())
}

pub(super) async fn initialize_controller_continuity_sqlite(
    sqlite: &SqliteJsonStore,
) -> Result<()> {
    let now = Utc::now().to_rfc3339();
    sqlx::query(&format!(
        r#"
        INSERT INTO {ROOT_CONTINUITY_MIGRATION_TABLE}(
            name, status, last_subject_did, processed_count, last_error, updated_at
        ) VALUES (?, 'backfilling', NULL, 0, NULL, ?)
        ON CONFLICT(name) DO UPDATE SET
            status = CASE WHEN status = 'ready' THEN status ELSE 'backfilling' END,
            last_error = NULL,
            updated_at = excluded.updated_at
        "#
    ))
    .bind(ROOT_CONTINUITY_MIGRATION_NAME)
    .bind(&now)
    .execute(sqlite.pool())
    .await?;

    loop {
        let rows = sqlx::query(&format!(
            r#"
            SELECT latest.subject_did, versions.package_json
            FROM {ROOT_SUBJECT_LATEST_TABLE} AS latest
            LEFT JOIN {ROOT_SUBJECT_VERSION_TABLE} AS versions
              ON versions.subject_did = latest.subject_did
             AND versions.version = latest.current_version
            WHERE latest.current_controller_did IS NULL
              AND latest.continuity_status = 'ready'
            ORDER BY latest.subject_did
            LIMIT 500
            "#
        ))
        .fetch_all(sqlite.pool())
        .await?;
        if rows.is_empty() {
            break;
        }
        let mut tx = sqlite.pool().begin().await?;
        for row in rows {
            let subject_did = row.get::<String, _>(0);
            let package_json = row.get::<Option<String>, _>(1);
            let result = package_json
                .ok_or_else(|| anyhow!("resource_current_version_missing"))
                .and_then(|value| {
                    serde_json::from_str::<ResourcePackage>(&value).map_err(anyhow::Error::from)
                })
                .and_then(|package| {
                    package
                        .did_document
                        .registration_controller()
                        .map(|(controller, _)| controller)
                        .map_err(anyhow::Error::from)
                });
            match result {
                Ok(controller_did) => {
                    sqlx::query(&format!(
                        "UPDATE {ROOT_SUBJECT_LATEST_TABLE} SET current_controller_did = ?, control_revision = CASE WHEN control_revision < 1 THEN 1 ELSE control_revision END, continuity_status = 'ready', continuity_error = NULL WHERE subject_did = ?"
                    ))
                    .bind(controller_did)
                    .bind(&subject_did)
                    .execute(&mut *tx)
                    .await?;
                }
                Err(error) => {
                    sqlx::query(&format!(
                        "UPDATE {ROOT_SUBJECT_LATEST_TABLE} SET continuity_status = 'frozen', continuity_error = ? WHERE subject_did = ?"
                    ))
                    .bind(error.to_string())
                    .bind(&subject_did)
                    .execute(&mut *tx)
                    .await?;
                }
            }
            sqlx::query(&format!(
                "UPDATE {ROOT_CONTINUITY_MIGRATION_TABLE} SET last_subject_did = ?, processed_count = processed_count + 1, updated_at = ? WHERE name = ?"
            ))
            .bind(&subject_did)
            .bind(Utc::now().to_rfc3339())
            .bind(ROOT_CONTINUITY_MIGRATION_NAME)
            .execute(&mut *tx)
            .await?;
        }
        tx.commit().await?;
    }

    sqlx::query(&format!(
        "UPDATE {ROOT_IDENTITY_BINDING_TABLE} SET binding_source = 'migration-baseline' WHERE authorized_by_did IS NULL"
    ))
    .execute(sqlite.pool())
    .await?;
    sqlx::query(&format!(
        r#"
        UPDATE {ROOT_IDENTITY_BINDING_TABLE}
        SET status = 'superseded'
        WHERE status = 'active'
          AND rowid NOT IN (
              SELECT MAX(rowid)
              FROM {ROOT_IDENTITY_BINDING_TABLE}
              WHERE status = 'active'
              GROUP BY resource_did
          )
        "#
    ))
    .execute(sqlite.pool())
    .await?;
    sqlx::query(&format!(
        "CREATE UNIQUE INDEX IF NOT EXISTS idx_root_identity_bindings_one_active ON {ROOT_IDENTITY_BINDING_TABLE}(resource_did) WHERE status = 'active'"
    ))
    .execute(sqlite.pool())
    .await?;
    sqlx::query(&format!(
        "CREATE INDEX IF NOT EXISTS idx_root_proof_nonces_expiry ON {ROOT_PROOF_NONCE_TABLE}(expires_at)"
    ))
    .execute(sqlite.pool())
    .await?;
    sqlx::query(&format!(
        "UPDATE {ROOT_CONTINUITY_MIGRATION_TABLE} SET status = 'ready', last_error = NULL, updated_at = ? WHERE name = ?"
    ))
    .bind(Utc::now().to_rfc3339())
    .bind(ROOT_CONTINUITY_MIGRATION_NAME)
    .execute(sqlite.pool())
    .await?;
    Ok(())
}

pub(super) async fn initialize_controller_continuity_postgres(
    postgres: &PostgresJsonStore,
) -> Result<()> {
    run_controller_continuity_postgres(postgres, None)
        .await
        .map(|_| ())
}

pub(super) async fn run_controller_continuity_postgres(
    postgres: &PostgresJsonStore,
    max_batches: Option<usize>,
) -> Result<bool> {
    let now = Utc::now();
    sqlx::query(&format!(
        r#"
        INSERT INTO {ROOT_CONTINUITY_MIGRATION_TABLE}(
            name, status, last_subject_did, processed_count, last_error, updated_at
        ) VALUES ($1, 'backfilling', NULL, 0, NULL, $2)
        ON CONFLICT(name) DO UPDATE SET
            status = CASE WHEN {ROOT_CONTINUITY_MIGRATION_TABLE}.status = 'ready' THEN {ROOT_CONTINUITY_MIGRATION_TABLE}.status ELSE 'backfilling' END,
            last_error = NULL,
            updated_at = excluded.updated_at
        "#
    ))
    .bind(ROOT_CONTINUITY_MIGRATION_NAME)
    .bind(now)
    .execute(postgres.pool())
    .await?;

    let mut completed_batches = 0usize;
    loop {
        let rows = sqlx::query(&format!(
            r#"
            SELECT latest.subject_did, versions.package_json::text
            FROM {ROOT_SUBJECT_LATEST_TABLE} AS latest
            LEFT JOIN {ROOT_SUBJECT_VERSION_TABLE} AS versions
              ON versions.subject_did = latest.subject_did
             AND versions.version = latest.current_version
            WHERE latest.current_controller_did IS NULL
              AND latest.continuity_status = 'ready'
            ORDER BY latest.subject_did
            LIMIT 500
            "#
        ))
        .fetch_all(postgres.pool())
        .await?;
        if rows.is_empty() {
            break;
        }
        let mut tx = postgres.pool().begin().await?;
        for row in rows {
            let subject_did = row.get::<String, _>(0);
            let package_json = row.get::<Option<String>, _>(1);
            let result = package_json
                .ok_or_else(|| anyhow!("resource_current_version_missing"))
                .and_then(|value| {
                    serde_json::from_str::<ResourcePackage>(&value).map_err(anyhow::Error::from)
                })
                .and_then(|package| {
                    package
                        .did_document
                        .registration_controller()
                        .map(|(controller, _)| controller)
                        .map_err(anyhow::Error::from)
                });
            match result {
                Ok(controller_did) => {
                    sqlx::query(&format!(
                        "UPDATE {ROOT_SUBJECT_LATEST_TABLE} SET current_controller_did = $1, control_revision = GREATEST(control_revision, 1), continuity_status = 'ready', continuity_error = NULL WHERE subject_did = $2"
                    ))
                    .bind(controller_did)
                    .bind(&subject_did)
                    .execute(&mut *tx)
                    .await?;
                }
                Err(error) => {
                    sqlx::query(&format!(
                        "UPDATE {ROOT_SUBJECT_LATEST_TABLE} SET continuity_status = 'frozen', continuity_error = $1 WHERE subject_did = $2"
                    ))
                    .bind(error.to_string())
                    .bind(&subject_did)
                    .execute(&mut *tx)
                    .await?;
                }
            }
            sqlx::query(&format!(
                "UPDATE {ROOT_CONTINUITY_MIGRATION_TABLE} SET last_subject_did = $1, processed_count = processed_count + 1, updated_at = $2 WHERE name = $3"
            ))
            .bind(&subject_did)
            .bind(Utc::now())
            .bind(ROOT_CONTINUITY_MIGRATION_NAME)
            .execute(&mut *tx)
            .await?;
        }
        tx.commit().await?;
        completed_batches += 1;
        if max_batches.is_some_and(|limit| completed_batches >= limit) {
            return Ok(false);
        }
    }

    sqlx::query(&format!(
        "UPDATE {ROOT_IDENTITY_BINDING_TABLE} SET binding_source = 'migration-baseline' WHERE authorized_by_did IS NULL"
    ))
    .execute(postgres.pool())
    .await?;
    sqlx::query(&format!(
        r#"
        WITH ranked AS (
            SELECT ctid, ROW_NUMBER() OVER (
                PARTITION BY resource_did ORDER BY accepted_at DESC, controller_did, verification_method
            ) AS rank
            FROM {ROOT_IDENTITY_BINDING_TABLE}
            WHERE status = 'active'
        )
        UPDATE {ROOT_IDENTITY_BINDING_TABLE} AS bindings
        SET status = 'superseded'
        FROM ranked
        WHERE bindings.ctid = ranked.ctid AND ranked.rank > 1
        "#
    ))
    .execute(postgres.pool())
    .await?;
    sqlx::query(&format!(
        "CREATE UNIQUE INDEX IF NOT EXISTS idx_root_identity_bindings_one_active ON {ROOT_IDENTITY_BINDING_TABLE}(resource_did) WHERE status = 'active'"
    ))
    .execute(postgres.pool())
    .await?;
    sqlx::query(&format!(
        "CREATE INDEX IF NOT EXISTS idx_root_proof_nonces_expiry ON {ROOT_PROOF_NONCE_TABLE}(expires_at)"
    ))
    .execute(postgres.pool())
    .await?;
    sqlx::query(&format!(
        "UPDATE {ROOT_CONTINUITY_MIGRATION_TABLE} SET status = 'ready', last_error = NULL, updated_at = $1 WHERE name = $2"
    ))
    .bind(Utc::now())
    .bind(ROOT_CONTINUITY_MIGRATION_NAME)
    .execute(postgres.pool())
    .await?;
    Ok(true)
}

pub(super) async fn initialize_root_postgres(postgres: &PostgresJsonStore) -> Result<()> {
    postgres
        .execute_batch(&format!(
            r#"
            CREATE TABLE IF NOT EXISTS {ROOT_BULLETIN_EVENT_TABLE} (
                sequence BIGINT PRIMARY KEY,
                event_type TEXT NOT NULL,
                subject_did TEXT NOT NULL,
                actor_did TEXT NOT NULL,
                payload_json JSONB NOT NULL,
                previous_hash TEXT,
                event_hash TEXT NOT NULL UNIQUE,
                event_json JSONB NOT NULL,
                created_at TIMESTAMPTZ NOT NULL
            );
            CREATE TABLE IF NOT EXISTS {ROOT_SUBJECT_LATEST_TABLE} (
                subject_did TEXT PRIMARY KEY,
                current_version TEXT NOT NULL,
                did_document_hash TEXT NOT NULL,
                metadata_hash TEXT NOT NULL,
                current_controller_did TEXT,
                control_revision BIGINT NOT NULL DEFAULT 0,
                continuity_status TEXT NOT NULL DEFAULT 'ready',
                continuity_error TEXT,
                operation TEXT NOT NULL,
                updated_at TIMESTAMPTZ NOT NULL
            );
            CREATE TABLE IF NOT EXISTS {ROOT_SUBJECT_VERSION_TABLE} (
                publication_cursor BIGSERIAL UNIQUE,
                subject_did TEXT NOT NULL,
                version TEXT NOT NULL,
                did_document_hash TEXT NOT NULL,
                metadata_hash TEXT NOT NULL,
                package_hash TEXT NOT NULL DEFAULT '',
                resource_type TEXT NOT NULL DEFAULT 'unknown',
                capability_tags_json JSONB NOT NULL DEFAULT '[]'::jsonb,
                package_json JSONB NOT NULL,
                archive_path TEXT NOT NULL,
                accepted_at TIMESTAMPTZ NOT NULL,
                PRIMARY KEY(subject_did, version)
            );
            CREATE TABLE IF NOT EXISTS {ROOT_PACKAGE_JOB_TABLE} (
                job_key TEXT PRIMARY KEY,
                subject_did TEXT NOT NULL,
                version TEXT NOT NULL,
                package_json JSONB NOT NULL,
                status TEXT NOT NULL,
                operation TEXT NOT NULL,
                created_at TIMESTAMPTZ NOT NULL,
                updated_at TIMESTAMPTZ NOT NULL
            );
            CREATE TABLE IF NOT EXISTS {ROOT_DISCOVERY_TARGET_TABLE} (
                discovery_did TEXT PRIMARY KEY,
                pending_cursor BIGINT NOT NULL DEFAULT 0,
                delivered_cursor BIGINT NOT NULL DEFAULT 0,
                status TEXT NOT NULL DEFAULT 'ready',
                attempt_count BIGINT NOT NULL DEFAULT 0,
                lease_owner TEXT,
                lease_expires_at TIMESTAMPTZ,
                next_attempt_at TIMESTAMPTZ NOT NULL,
                last_error TEXT,
                updated_at TIMESTAMPTZ NOT NULL
            );
            CREATE TABLE IF NOT EXISTS {ROOT_DISCOVERY_ITEM_TABLE} (
                discovery_did TEXT NOT NULL,
                publication_cursor BIGINT NOT NULL,
                resource_did TEXT NOT NULL,
                package_version TEXT NOT NULL,
                package_hash TEXT NOT NULL,
                metadata_hash TEXT NOT NULL,
                did_document_hash TEXT NOT NULL,
                resource_type TEXT NOT NULL,
                capability_tags_json JSONB NOT NULL,
                authorized_domains_json JSONB NOT NULL DEFAULT '[]'::jsonb,
                status TEXT NOT NULL DEFAULT 'pending',
                attempt_count BIGINT NOT NULL DEFAULT 0,
                lease_owner TEXT,
                lease_expires_at TIMESTAMPTZ,
                next_attempt_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
                last_error TEXT,
                PRIMARY KEY(discovery_did, publication_cursor)
            );
            CREATE TABLE IF NOT EXISTS {ROOT_IDENTITY_RESOURCE_TABLE} (
                resource_did TEXT PRIMARY KEY,
                identity_did TEXT NOT NULL,
                resource_type TEXT NOT NULL,
                did_document_hash TEXT NOT NULL,
                package_version TEXT NOT NULL,
                publication_cursor BIGINT NOT NULL,
                accepted_at TIMESTAMPTZ NOT NULL,
                eligible BOOLEAN NOT NULL DEFAULT TRUE,
                updated_at TIMESTAMPTZ NOT NULL
            );
            CREATE TABLE IF NOT EXISTS {ROOT_IDENTITY_BINDING_TABLE} (
                controller_did TEXT NOT NULL,
                resource_did TEXT NOT NULL,
                verification_method TEXT NOT NULL,
                public_key_jwk JSONB,
                public_key_multibase TEXT,
                accepted_at TIMESTAMPTZ NOT NULL,
                status TEXT NOT NULL,
                authorized_by_did TEXT,
                authorization_proof_hash TEXT,
                package_version TEXT,
                binding_source TEXT NOT NULL DEFAULT 'verified-transition',
                updated_at TIMESTAMPTZ NOT NULL,
                PRIMARY KEY(controller_did, resource_did, verification_method)
            );
            CREATE TABLE IF NOT EXISTS {ROOT_PROOF_NONCE_TABLE} (
                proof_kind TEXT NOT NULL,
                signer_did TEXT NOT NULL,
                nonce TEXT NOT NULL,
                expires_at TIMESTAMPTZ NOT NULL,
                created_at TIMESTAMPTZ NOT NULL,
                PRIMARY KEY(proof_kind, signer_did, nonce)
            );
            CREATE TABLE IF NOT EXISTS {ROOT_TRANSITION_AUDIT_TABLE} (
                resource_did TEXT NOT NULL,
                package_version TEXT NOT NULL,
                request_id TEXT NOT NULL,
                previous_version TEXT,
                previous_hash TEXT,
                next_hash TEXT NOT NULL,
                previous_controller_did TEXT,
                next_controller_did TEXT NOT NULL,
                authorizations_json JSONB NOT NULL,
                transition_source TEXT NOT NULL,
                accepted_at TIMESTAMPTZ NOT NULL,
                PRIMARY KEY(resource_did, package_version)
            );
            CREATE TABLE IF NOT EXISTS {ROOT_CONTINUITY_MIGRATION_TABLE} (
                name TEXT PRIMARY KEY,
                status TEXT NOT NULL,
                last_subject_did TEXT,
                processed_count BIGINT NOT NULL DEFAULT 0,
                last_error TEXT,
                updated_at TIMESTAMPTZ NOT NULL
            );
            CREATE TABLE IF NOT EXISTS {ROOT_IDENTITY_BOOTSTRAP_STATE_TABLE} (
                name TEXT PRIMARY KEY,
                status TEXT NOT NULL,
                last_cursor BIGINT NOT NULL DEFAULT 0,
                updated_at TIMESTAMPTZ NOT NULL,
                last_error TEXT
            );
            CREATE TABLE IF NOT EXISTS {ROOT_IDENTITY_DIRECTORY_TABLE} (
                identity_did TEXT PRIMARY KEY,
                status TEXT NOT NULL DEFAULT 'active',
                resource_count BIGINT NOT NULL DEFAULT 0,
                public_keys_json JSONB NOT NULL DEFAULT '[]'::jsonb,
                updated_at TIMESTAMPTZ NOT NULL,
                directory_revision BIGINT NOT NULL DEFAULT 0
            );
            CREATE INDEX IF NOT EXISTS idx_root_subject_versions_subject_version
            ON {ROOT_SUBJECT_VERSION_TABLE}(subject_did, accepted_at DESC);
            CREATE INDEX IF NOT EXISTS idx_root_subject_versions_cursor
            ON {ROOT_SUBJECT_VERSION_TABLE}(publication_cursor);
            CREATE INDEX IF NOT EXISTS idx_root_subject_versions_notification_projection
            ON {ROOT_SUBJECT_VERSION_TABLE}(publication_cursor, subject_did, version);
            CREATE INDEX IF NOT EXISTS idx_root_bulletin_events_sequence
            ON {ROOT_BULLETIN_EVENT_TABLE}(sequence);
            CREATE INDEX IF NOT EXISTS idx_root_discovery_target_schedule
            ON {ROOT_DISCOVERY_TARGET_TABLE}(status, pending_cursor, delivered_cursor, next_attempt_at);
            CREATE INDEX IF NOT EXISTS idx_root_discovery_target_active_ready
            ON {ROOT_DISCOVERY_TARGET_TABLE}(next_attempt_at, lease_expires_at, pending_cursor DESC, discovery_did)
            WHERE status = 'active' AND pending_cursor > delivered_cursor;
            CREATE INDEX IF NOT EXISTS idx_root_discovery_target_delivery_progress
            ON {ROOT_DISCOVERY_TARGET_TABLE}(discovery_did, delivered_cursor, pending_cursor);
            CREATE INDEX IF NOT EXISTS idx_root_discovery_items_target_cursor
            ON {ROOT_DISCOVERY_ITEM_TABLE}(discovery_did, publication_cursor);
            CREATE INDEX IF NOT EXISTS idx_root_discovery_items_gc
            ON {ROOT_DISCOVERY_ITEM_TABLE}(discovery_did, publication_cursor DESC);
            CREATE INDEX IF NOT EXISTS idx_root_identity_resources_identity
            ON {ROOT_IDENTITY_RESOURCE_TABLE}(identity_did, accepted_at, publication_cursor);
            CREATE INDEX IF NOT EXISTS idx_root_identity_bindings_controller
            ON {ROOT_IDENTITY_BINDING_TABLE}(controller_did, accepted_at);
            CREATE INDEX IF NOT EXISTS idx_root_identity_directory_status
            ON {ROOT_IDENTITY_DIRECTORY_TABLE}(status, identity_did);
            "#
        ))
        .await?;
    postgres.ensure_leased_job_table(ROOT_CDN_JOB_TABLE).await?;
    postgres
        .ensure_leased_job_table(ROOT_CDN_OUTBOX_TABLE)
        .await?;
    postgres
        .execute_batch(&format!(
            r#"
            ALTER TABLE {ROOT_SUBJECT_VERSION_TABLE}
                ADD COLUMN IF NOT EXISTS package_hash TEXT NOT NULL DEFAULT '';
            ALTER TABLE {ROOT_SUBJECT_LATEST_TABLE}
                ADD COLUMN IF NOT EXISTS current_controller_did TEXT;
            ALTER TABLE {ROOT_SUBJECT_LATEST_TABLE}
                ADD COLUMN IF NOT EXISTS control_revision BIGINT NOT NULL DEFAULT 0;
            ALTER TABLE {ROOT_SUBJECT_LATEST_TABLE}
                ADD COLUMN IF NOT EXISTS continuity_status TEXT NOT NULL DEFAULT 'ready';
            ALTER TABLE {ROOT_SUBJECT_LATEST_TABLE}
                ADD COLUMN IF NOT EXISTS continuity_error TEXT;
            ALTER TABLE {ROOT_IDENTITY_BINDING_TABLE}
                ADD COLUMN IF NOT EXISTS authorized_by_did TEXT;
            ALTER TABLE {ROOT_IDENTITY_BINDING_TABLE}
                ADD COLUMN IF NOT EXISTS authorization_proof_hash TEXT;
            ALTER TABLE {ROOT_IDENTITY_BINDING_TABLE}
                ADD COLUMN IF NOT EXISTS package_version TEXT;
            ALTER TABLE {ROOT_IDENTITY_BINDING_TABLE}
                ADD COLUMN IF NOT EXISTS binding_source TEXT NOT NULL DEFAULT 'verified-transition';
            ALTER TABLE {ROOT_SUBJECT_VERSION_TABLE}
                ADD COLUMN IF NOT EXISTS resource_type TEXT NOT NULL DEFAULT 'unknown';
            ALTER TABLE {ROOT_SUBJECT_VERSION_TABLE}
                ADD COLUMN IF NOT EXISTS capability_tags_json JSONB NOT NULL DEFAULT '[]'::jsonb;
            ALTER TABLE {ROOT_SUBJECT_VERSION_TABLE}
                ADD COLUMN IF NOT EXISTS authorized_domains_json JSONB NOT NULL DEFAULT '[]'::jsonb;
            ALTER TABLE {ROOT_CDN_JOB_TABLE}
                ADD COLUMN IF NOT EXISTS publication_cursor BIGINT;
            ALTER TABLE {ROOT_CDN_JOB_TABLE}
                ADD COLUMN IF NOT EXISTS resource_did TEXT;
            ALTER TABLE {ROOT_CDN_JOB_TABLE}
                ADD COLUMN IF NOT EXISTS package_version TEXT;
            ALTER TABLE {ROOT_CDN_JOB_TABLE}
                ADD COLUMN IF NOT EXISTS package_hash TEXT;
            ALTER TABLE {ROOT_CDN_JOB_TABLE}
                ADD COLUMN IF NOT EXISTS metadata_hash TEXT;
            ALTER TABLE {ROOT_CDN_JOB_TABLE}
                ADD COLUMN IF NOT EXISTS did_document_hash TEXT;
            ALTER TABLE {ROOT_CDN_JOB_TABLE}
                ADD COLUMN IF NOT EXISTS resource_type TEXT;
            ALTER TABLE {ROOT_CDN_JOB_TABLE}
                ADD COLUMN IF NOT EXISTS capability_tags_json JSONB;
            ALTER TABLE {ROOT_CDN_JOB_TABLE}
                ADD COLUMN IF NOT EXISTS authorized_domains_json JSONB;
            ALTER TABLE {ROOT_DISCOVERY_ITEM_TABLE}
                ADD COLUMN IF NOT EXISTS authorized_domains_json JSONB NOT NULL DEFAULT '[]'::jsonb;
            ALTER TABLE {ROOT_DISCOVERY_ITEM_TABLE}
                ADD COLUMN IF NOT EXISTS status TEXT NOT NULL DEFAULT 'pending';
            ALTER TABLE {ROOT_DISCOVERY_ITEM_TABLE}
                ADD COLUMN IF NOT EXISTS attempt_count BIGINT NOT NULL DEFAULT 0;
            ALTER TABLE {ROOT_DISCOVERY_ITEM_TABLE}
                ADD COLUMN IF NOT EXISTS lease_owner TEXT;
            ALTER TABLE {ROOT_DISCOVERY_ITEM_TABLE}
                ADD COLUMN IF NOT EXISTS lease_expires_at TIMESTAMPTZ;
            ALTER TABLE {ROOT_DISCOVERY_ITEM_TABLE}
                ADD COLUMN IF NOT EXISTS next_attempt_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP;
            ALTER TABLE {ROOT_DISCOVERY_ITEM_TABLE}
                ADD COLUMN IF NOT EXISTS last_error TEXT;
            CREATE INDEX IF NOT EXISTS idx_root_cdn_jobs_job_projection
            ON {ROOT_CDN_JOB_TABLE}(job_key, publication_cursor);
            CREATE INDEX IF NOT EXISTS idx_root_cdn_jobs_ready_projection
            ON {ROOT_CDN_JOB_TABLE}(status, next_attempt_at, lease_expires_at, publication_cursor, job_key);
            CREATE INDEX IF NOT EXISTS idx_root_cdn_jobs_publication_projection
            ON {ROOT_CDN_JOB_TABLE}(publication_cursor, job_key, resource_did, package_version);
            "#
        ))
        .await?;
    if let Err(error) = initialize_controller_continuity_postgres(postgres).await {
        let _ = sqlx::query(&format!(
            "UPDATE {ROOT_CONTINUITY_MIGRATION_TABLE} SET status = 'failed', last_error = $1, updated_at = $2 WHERE name = $3"
        ))
        .bind(error.to_string())
        .bind(Utc::now())
        .bind(ROOT_CONTINUITY_MIGRATION_NAME)
        .execute(postgres.pool())
        .await;
        return Err(error);
    }
    Ok(())
}

pub(super) async fn bootstrap_root_bulletin_from_json(state: &AppState) -> Result<()> {
    repository::bootstrap_root_bulletin_from_json_impl(state).await
}
