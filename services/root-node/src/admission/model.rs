// Copyright (c) 2026 OpenAgenet contributors
//
// Initial author: JINLIANG XU
// Email: jlxufly@gmail.com

use chrono::{DateTime, Utc};
use oan_protocol::infrastructure_admission::{
    InfrastructureAdmissionGrant, InfrastructureNodeRole, InfrastructureOperation,
};
use serde::Deserialize;
use serde::Serialize;
use serde_json::Value;
use std::str::FromStr;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) enum AdmissionMode {
    #[default]
    Disabled,
    Observe,
    Optional,
    Required,
}

impl FromStr for AdmissionMode {
    type Err = String;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value {
            "disabled" => Ok(Self::Disabled),
            "observe" => Ok(Self::Observe),
            "optional" => Ok(Self::Optional),
            "required" => Ok(Self::Required),
            _ => Err("invalid_infrastructure_admission_mode".to_owned()),
        }
    }
}

#[derive(Clone, Debug)]
pub(crate) struct AdmissionSession {
    pub grant: InfrastructureAdmissionGrant,
    pub grant_digest: String,
    pub receipt_id: String,
    pub status: AdmissionStatus,
}

impl AdmissionSession {
    pub fn permits(
        &self,
        subject_did: &str,
        role: InfrastructureNodeRole,
        operation: InfrastructureOperation,
        now: DateTime<Utc>,
    ) -> bool {
        self.status == AdmissionStatus::Active
            && self.grant.subject_did == subject_did
            && self.grant.role == role
            && self.grant.allowed_operations.contains(&operation)
            && DateTime::parse_from_rfc3339(&self.grant.expires_at)
                .map(|value| value.with_timezone(&Utc) > now)
                .unwrap_or(false)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum AdmissionStatus {
    Active,
    Expired,
    #[allow(dead_code)]
    Revoked,
    Disconnected,
}

#[derive(Clone, Debug)]
pub(crate) struct PendingAdmission {
    pub request: oan_protocol::infrastructure_admission::InfrastructureAdmissionChallengeRequest,
    pub signed_request: Value,
}

#[derive(Clone, Debug)]
pub(crate) struct CompletedAdmission {
    pub submission_digest: String,
    pub session: AdmissionSession,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct AdmissionPresentationSubmission {
    pub request_id: String,
    pub presentation: Value,
    pub presentation_request_id: String,
}
