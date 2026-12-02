// Copyright (c) 2026 OpenAgenet contributors
//
// Initial author: JINLIANG XU
// Email: jlxufly@gmail.com

use super::*;

pub(crate) fn read_bulletin_from_store_impl(state: &AppState) -> Result<Bulletin> {
    if let Some(sqlite) = &state.sqlite {
        return block_on_sqlite(async {
            let rows = sqlx::query(&format!(
                "SELECT event_json FROM {ROOT_BULLETIN_EVENT_TABLE} ORDER BY sequence"
            ))
            .fetch_all(sqlite.pool())
            .await?;
            let mut events = Vec::with_capacity(rows.len());
            for row in rows {
                events.push(serde_json::from_str::<BulletinEvent>(
                    &row.get::<String, _>(0),
                )?);
            }
            Ok(Bulletin {
                version: "0.1.0".to_owned(),
                root_did: state.root_did.clone(),
                created_at: Utc::now(),
                events,
            })
        });
    }
    if let Some(postgres) = &state.postgres {
        return block_on_sqlite(async {
            let rows = sqlx::query(&format!(
                "SELECT event_json::text FROM {ROOT_BULLETIN_EVENT_TABLE} ORDER BY sequence"
            ))
            .fetch_all(postgres.pool())
            .await?;
            let mut events = Vec::with_capacity(rows.len());
            for row in rows {
                events.push(serde_json::from_str::<BulletinEvent>(
                    &row.get::<String, _>(0),
                )?);
            }
            Ok(Bulletin {
                version: "0.1.0".to_owned(),
                root_did: state.root_did.clone(),
                created_at: Utc::now(),
                events,
            })
        });
    }
    Ok(Bulletin {
        version: "0.1.0".to_owned(),
        root_did: state.root_did.clone(),
        created_at: Utc::now(),
        events: vec![],
    })
}

pub(crate) fn latest_bulletin_event_impl(state: &AppState) -> Result<Option<BulletinEvent>> {
    if let Some(sqlite) = &state.sqlite {
        return block_on_sqlite(async {
            let row = sqlx::query(&format!(
                "SELECT event_json FROM {ROOT_BULLETIN_EVENT_TABLE} ORDER BY sequence DESC LIMIT 1"
            ))
            .fetch_optional(sqlite.pool())
            .await?;
            row.map(|row| {
                serde_json::from_str::<BulletinEvent>(&row.get::<String, _>(0))
                    .map_err(anyhow::Error::from)
            })
            .transpose()
        });
    }
    if let Some(postgres) = &state.postgres {
        return block_on_sqlite(async {
            let row = sqlx::query(&format!(
                "SELECT event_json::text FROM {ROOT_BULLETIN_EVENT_TABLE} ORDER BY sequence DESC LIMIT 1"
            ))
            .fetch_optional(postgres.pool())
            .await?;
            row.map(|row| {
                serde_json::from_str::<BulletinEvent>(&row.get::<String, _>(0))
                    .map_err(anyhow::Error::from)
            })
            .transpose()
        });
    }
    Ok(super::read_bulletin(state)?.events.into_iter().last())
}

pub(crate) fn persist_bulletin_event_impl(state: &AppState, event: &BulletinEvent) -> Result<()> {
    if let Some(sqlite) = &state.sqlite {
        let event_json = serde_json::to_string(event)?;
        let payload_json = serde_json::to_string(&event.core.payload)?;
        return block_on_sqlite(async {
            sqlx::query(&format!(
                r#"
                INSERT INTO {ROOT_BULLETIN_EVENT_TABLE}(sequence, event_type, subject_did, actor_did, payload_json, previous_hash, event_hash, event_json, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(sequence)
                DO UPDATE SET
                    event_type = excluded.event_type,
                    subject_did = excluded.subject_did,
                    actor_did = excluded.actor_did,
                    payload_json = excluded.payload_json,
                    previous_hash = excluded.previous_hash,
                    event_hash = excluded.event_hash,
                    event_json = excluded.event_json,
                    created_at = excluded.created_at
                "#
            ))
            .bind(event.core.sequence as i64)
            .bind(serde_json::to_value(&event.core.event_type)?.as_str().unwrap_or_default())
            .bind(&event.core.subject_did)
            .bind(&event.core.actor_did)
            .bind(payload_json)
            .bind(event.core.previous_hash.clone())
            .bind(&event.event_hash)
            .bind(event_json)
            .bind(event.core.created_at.to_rfc3339())
            .execute(sqlite.pool())
            .await?;
            Ok(())
        });
    }
    if let Some(postgres) = &state.postgres {
        let event_json = serde_json::to_string(event)?;
        let payload_json = serde_json::to_string(&event.core.payload)?;
        return block_on_sqlite(async {
            sqlx::query(&format!(
                r#"
                INSERT INTO {ROOT_BULLETIN_EVENT_TABLE}(sequence, event_type, subject_did, actor_did, payload_json, previous_hash, event_hash, event_json, created_at)
                VALUES ($1, $2, $3, $4, $5::jsonb, $6, $7, $8::jsonb, $9::timestamptz)
                ON CONFLICT(sequence)
                DO UPDATE SET
                    event_type = excluded.event_type,
                    subject_did = excluded.subject_did,
                    actor_did = excluded.actor_did,
                    payload_json = excluded.payload_json,
                    previous_hash = excluded.previous_hash,
                    event_hash = excluded.event_hash,
                    event_json = excluded.event_json,
                    created_at = excluded.created_at
                "#
            ))
            .bind(event.core.sequence as i64)
            .bind(serde_json::to_value(&event.core.event_type)?.as_str().unwrap_or_default())
            .bind(&event.core.subject_did)
            .bind(&event.core.actor_did)
            .bind(payload_json)
            .bind(event.core.previous_hash.clone())
            .bind(&event.event_hash)
            .bind(event_json)
            .bind(event.core.created_at.to_rfc3339())
            .execute(postgres.pool())
            .await?;
            Ok(())
        });
    }
    Ok(())
}

pub(crate) async fn bootstrap_root_bulletin_from_json_impl(state: &AppState) -> Result<()> {
    let store = JsonStore::new(".");
    if !state.config.paths.bulletin_file.exists() {
        return Ok(());
    }
    let bulletin: Bulletin = store.read(&state.config.paths.bulletin_file)?;
    for event in &bulletin.events {
        persist_bulletin_event_impl(state, event)?;
    }
    Ok(())
}
