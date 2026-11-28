// Copyright (c) 2026 OpenAgenet contributors
//
// Initial author: JINLIANG XU
// Email: jlxufly@gmail.com

use super::{AdmissionCoordinator, AdmissionMode};
use chrono::Utc;
use oan_protocol::infrastructure_admission::{
    InfrastructureAdmissionBinding, InfrastructureNodeRole, InfrastructureOperation,
};

pub(crate) async fn verify_business_binding(
    coordinator: &AdmissionCoordinator,
    mode: AdmissionMode,
    binding: Option<&InfrastructureAdmissionBinding>,
    subject_did: &str,
    expected_envelope_digest: &str,
    optional_legacy_allowed: bool,
    max_clock_skew_seconds: i64,
) -> Result<(), String> {
    if mode == AdmissionMode::Disabled {
        return Ok(());
    }
    let Some(binding) = binding else {
        return if mode == AdmissionMode::Required
            || (mode == AdmissionMode::Optional && !optional_legacy_allowed)
        {
            Err("admission_required".to_owned())
        } else {
            Ok(())
        };
    };
    let result = async {
        binding
            .validate_shape(subject_did)
            .map_err(|_| "admission_binding_invalid".to_owned())?;
        let Some(session) = coordinator.active(&binding.session_id).await else {
            return Err("admission_session_expired".to_owned());
        };
        let signed_at = chrono::DateTime::parse_from_rfc3339(&binding.signed_at)
            .map_err(|_| "admission_binding_invalid".to_owned())?
            .with_timezone(&Utc);
        if (Utc::now() - signed_at).num_seconds().abs() > max_clock_skew_seconds.max(0) {
            return Err("admission_binding_invalid".to_owned());
        }
        if !session.permits(
            subject_did,
            InfrastructureNodeRole::Registrar,
            InfrastructureOperation::RootResourcesVerifyAndPublish,
            Utc::now(),
        ) || session.grant_digest != binding.grant_digest
            || binding.upstream_envelope_digest != expected_envelope_digest
            || binding.method != "POST"
            || binding.path != "/root/resources/verify-and-publish"
            || binding.verification_method_id != session.grant.verification_method_id
        {
            return Err("admission_binding_invalid".to_owned());
        }
        Ok(())
    }
    .await;
    if mode == AdmissionMode::Observe {
        Ok(())
    } else {
        result
    }
}

