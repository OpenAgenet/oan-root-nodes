// Copyright (c) 2026 OpenAgenet contributors
//
// Initial author: JINLIANG XU
// Email: jlxufly@gmail.com

use super::*;

pub(crate) fn read_bulletin(state: &AppState) -> Result<Bulletin> {
    if state.sqlite.is_some() || state.postgres.is_some() {
        return read_bulletin_from_store(state);
    }
    let store = JsonStore::new(".");
    if state.config.paths.bulletin_file.exists() {
        store
            .read(&state.config.paths.bulletin_file)
            .map_err(Into::into)
    } else {
        Ok(Bulletin {
            version: "0.1.0".to_owned(),
            root_did: state.root_did.clone(),
            created_at: Utc::now(),
            events: vec![],
        })
    }
}

pub(crate) fn read_bulletin_from_store(state: &AppState) -> Result<Bulletin> {
    repository::read_bulletin_from_store_impl(state)
}

pub(crate) fn latest_bulletin_event(state: &AppState) -> Result<Option<BulletinEvent>> {
    repository::latest_bulletin_event_impl(state)
}

pub(crate) fn persist_bulletin_event(state: &AppState, event: &BulletinEvent) -> Result<()> {
    repository::persist_bulletin_event_impl(state, event)
}

pub(crate) fn load_authorization_state(path: &Path) -> Result<AuthorizationState> {
    let store = JsonStore::new(".");
    if path.exists() {
        store.read(path).map_err(Into::into)
    } else {
        Ok(AuthorizationState::default())
    }
}

pub(crate) fn current_authorization_state(state: &AppState) -> AuthorizationState {
    state
        .authorization_state
        .lock()
        .map(|value| value.clone())
        .unwrap_or_default()
}

pub(crate) fn persist_authorization_state(
    state: &AppState,
    authorization_state: AuthorizationState,
) -> Result<()> {
    JsonStore::new(".").write(
        &state.config.paths.authorization_state_file,
        &authorization_state,
    )?;
    if let Ok(mut current) = state.authorization_state.lock() {
        *current = authorization_state;
    }
    Ok(())
}

pub(crate) fn update_authorization_state(
    state: &AppState,
    did: &str,
    entry: NodeAuthorizationState,
    role: &str,
    discovery: Option<DiscoveryAuthorizationState>,
) -> Result<()> {
    let mut authorization_state = current_authorization_state(state);
    match role {
        "registrar" | "Registrar" | "Registrar Node" => {
            authorization_state.registrars.insert(did.to_owned(), entry);
        }
        "discovery" | "Discovery" | "Discovery Node" => {
            if let Some(entry) = discovery {
                authorization_state
                    .discovery_nodes
                    .insert(did.to_owned(), entry);
            }
        }
        "vc_issuer" | "vc-issuer" | "VC Issuer" | "third-party-vc-issuer" => {
            authorization_state.vc_issuers.insert(did.to_owned(), entry);
        }
        _ => {
            authorization_state.registrars.insert(did.to_owned(), entry);
        }
    }
    persist_authorization_state(state, authorization_state)?;
    Ok(())
}

pub(crate) fn update_discovery_authorization_state(
    state: &AppState,
    did: &str,
    entry: DiscoveryAuthorizationState,
) -> Result<()> {
    let entry_status = entry.status.clone();
    let mut authorization_state = current_authorization_state(state);
    authorization_state
        .discovery_nodes
        .insert(did.to_owned(), entry);
    persist_authorization_state(state, authorization_state)?;
    if state.sqlite.is_some() || state.postgres.is_some() {
        sync_discovery_target_state(state, did, &entry_status)?;
    }
    Ok(())
}

pub(crate) fn sync_discovery_target_state(
    state: &AppState,
    did: &str,
    auth_status: &str,
) -> Result<()> {
    repository::sync_discovery_target_state_impl(state, did, auth_status)
}

pub(crate) fn write_bulletin(state: &AppState, bulletin: &Bulletin) -> Result<()> {
    JsonStore::new(".").write(&state.config.paths.bulletin_file, bulletin)?;
    Ok(())
}

pub(crate) fn append_event(
    state: &AppState,
    event_type: BulletinEventType,
    subject_did: &str,
    payload: Value,
) -> Result<BulletinEvent> {
    let latest = latest_bulletin_event(state)?;
    let previous_hash = latest.as_ref().map(|event| event.event_hash.clone());
    let next_sequence = latest
        .as_ref()
        .map(|event| event.core.sequence + 1)
        .unwrap_or(1);
    let event = BulletinEventCore {
        sequence: next_sequence,
        previous_hash,
        event_type,
        subject_did: subject_did.to_owned(),
        actor_did: state.root_did.clone(),
        payload,
        created_at: Utc::now(),
    }
    .sign(&state.signing_key)?;
    if state.sqlite.is_some() || state.postgres.is_some() {
        persist_bulletin_event(state, &event)?;
    } else {
        let mut bulletin = read_bulletin(state)?;
        bulletin.events.push(event.clone());
        write_bulletin(state, &bulletin)?;
    }
    Ok(event)
}
