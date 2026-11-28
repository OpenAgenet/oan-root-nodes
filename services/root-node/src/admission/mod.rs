// Copyright (c) 2026 OpenAgenet contributors
//
// Initial author: JINLIANG XU
// Email: jlxufly@gmail.com

mod control;
mod coordinator;
mod guard;
mod model;
mod runtime_client;

pub(crate) use control::{
    build_root_discovery_binding, create_infrastructure_admission_challenge,
    submit_infrastructure_admission_presentation, verify_discovery_sync_confirmation,
};
pub(crate) use coordinator::AdmissionCoordinator;
pub(crate) use guard::verify_business_binding;
pub(crate) use model::{
    AdmissionMode, AdmissionPresentationSubmission, AdmissionSession, AdmissionStatus,
    PendingAdmission,
};
pub(crate) use runtime_client::AdmissionRuntimeClient;
