// Copyright (c) 2026 OpenAgenet contributors
//
// Initial author: JINLIANG XU
// Email: jlxufly@gmail.com

use super::model::{CompletedAdmission, PendingAdmission};
use super::{AdmissionSession, AdmissionStatus};
use chrono::Utc;
use oan_protocol::infrastructure_admission::InfrastructureNodeRole;
use std::{collections::HashMap, sync::Arc};
use tokio::sync::RwLock;

#[derive(Clone, Default)]
pub(crate) struct AdmissionCoordinator {
    sessions: Arc<RwLock<HashMap<String, AdmissionSession>>>,
    pending: Arc<RwLock<HashMap<String, PendingAdmission>>>,
    idempotency: Arc<RwLock<HashMap<(String, String), String>>>,
    completed: Arc<RwLock<HashMap<String, CompletedAdmission>>>,
}

impl AdmissionCoordinator {
    pub async fn restore(&self, session: AdmissionSession) -> Result<(), String> {
        session
            .grant
            .validate_shape()
            .map_err(|_| "admission_request_malformed".to_owned())?;
        let mut sessions = self.sessions.write().await;
        if let Some(existing) = sessions.get(&session.grant.session_id) {
            if existing.grant != session.grant || existing.receipt_id != session.receipt_id {
                return Err("admission_idempotency_conflict".to_owned());
            }
            return Ok(());
        }
        for existing in sessions.values_mut() {
            if existing.grant.subject_did == session.grant.subject_did
                && existing.grant.instance_id == session.grant.instance_id
                && existing.grant.boot_id != session.grant.boot_id
                && existing.status == AdmissionStatus::Active
            {
                existing.status = AdmissionStatus::Disconnected;
            }
        }
        sessions.insert(session.grant.session_id.clone(), session);
        Ok(())
    }

    pub async fn active(&self, session_id: &str) -> Option<AdmissionSession> {
        let mut sessions = self.sessions.write().await;
        let session = sessions.get_mut(session_id)?;
        let expired = chrono::DateTime::parse_from_rfc3339(&session.grant.expires_at)
            .map(|value| value.with_timezone(&Utc) <= Utc::now())
            .unwrap_or(true);
        if expired && session.status == AdmissionStatus::Active {
            session.status = AdmissionStatus::Expired;
        }
        (session.status == AdmissionStatus::Active).then(|| session.clone())
    }

    #[allow(dead_code)]
    pub async fn disconnect(&self, session_id: &str) -> bool {
        let mut sessions = self.sessions.write().await;
        let Some(session) = sessions.get_mut(session_id) else {
            return false;
        };
        session.status = AdmissionStatus::Disconnected;
        true
    }

    pub async fn put_pending(&self, pending: PendingAdmission) -> Result<(), String> {
        let key = pending.request.request_id.clone();
        let idempotency_key = (
            pending.request.subject_did.clone(),
            pending.request.idempotency_key.clone(),
        );
        let mut idempotency = self.idempotency.write().await;
        if let Some(existing_request_id) = idempotency.get(&idempotency_key) {
            if existing_request_id != &key {
                return Err("admission_idempotency_conflict".to_owned());
            }
        }
        let mut values = self.pending.write().await;
        if let Some(existing) = values.get(&key) {
            if existing.request != pending.request {
                return Err("admission_idempotency_conflict".to_owned());
            }
            return Ok(());
        }
        values.insert(key.clone(), pending);
        drop(values);
        idempotency.insert(idempotency_key, key);
        Ok(())
    }

    pub async fn pending(&self, request_id: &str) -> Option<PendingAdmission> {
        self.pending.read().await.get(request_id).cloned()
    }

    pub async fn pending_for_idempotency(
        &self,
        subject_did: &str,
        idempotency_key: &str,
    ) -> Option<PendingAdmission> {
        let request_id = self
            .idempotency
            .read()
            .await
            .get(&(subject_did.to_owned(), idempotency_key.to_owned()))
            .cloned()?;
        self.pending(&request_id).await
    }

    pub async fn complete(
        &self,
        request_id: &str,
        submission_digest: String,
        session: AdmissionSession,
    ) {
        self.completed.write().await.insert(
            request_id.to_owned(),
            CompletedAdmission {
                submission_digest,
                session,
            },
        );
    }

    pub async fn completed(&self, request_id: &str) -> Option<CompletedAdmission> {
        self.completed.read().await.get(request_id).cloned()
    }

    pub async fn active_for_subject(
        &self,
        subject_did: &str,
        role: InfrastructureNodeRole,
    ) -> Option<AdmissionSession> {
        let session_id = self
            .sessions
            .read()
            .await
            .values()
            .filter(|session| {
                session.grant.subject_did == subject_did
                    && session.grant.role == role
                    && session.status == AdmissionStatus::Active
            })
            .max_by_key(|session| session.grant.admission_epoch)
            .map(|session| session.grant.session_id.clone())?;
        self.active(&session_id).await
    }
}

