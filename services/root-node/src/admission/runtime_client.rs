// Copyright (c) 2026 OpenAgenet contributors
//
// Initial author: JINLIANG XU
// Email: jlxufly@gmail.com

use crate::config::InfrastructureAdmissionConfig;
use oan_protocol::identity_runtime::{OanVpCapability, OanVpOperation};
use oan_runtime_client::{
    local_runtime_transport, validate_capabilities, LocalRuntimeTransport, RuntimeClient,
};
use serde_json::Value;

pub(crate) struct AdmissionRuntimeClient {
    client: RuntimeClient<LocalRuntimeTransport>,
}

impl AdmissionRuntimeClient {
    pub fn from_config(config: &InfrastructureAdmissionConfig) -> Result<Option<Self>, String> {
        let Some(endpoint) = config.runtime_endpoint.as_deref() else {
            return Ok(None);
        };
        let bearer = config
            .runtime_bearer
            .clone()
            .ok_or_else(|| "admission_runtime_credentials_missing".to_owned())?;
        let transport =
            local_runtime_transport(endpoint, config.runtime_owner_uid, config.runtime_owner_pid)?;
        let client = RuntimeClient::new(
            transport,
            bearer,
            "root-admission".to_owned(),
            Some("infrastructure".to_owned()),
        )?;
        Ok(Some(Self { client }))
    }

    pub async fn call(&self, frame: Value) -> Result<Value, String> {
        self.client.presentation_frame(frame).await
    }

    pub async fn capabilities(&self, request_id: &str) -> Result<OanVpCapability, String> {
        validate_capabilities(
            self.client.capabilities(request_id).await?,
            &[
                OanVpOperation::RequestCreate,
                OanVpOperation::PresentationVerify,
            ],
        )
    }
}
