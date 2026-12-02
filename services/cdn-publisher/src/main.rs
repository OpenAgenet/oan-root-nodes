// Copyright (c) 2026 OpenAgenet contributors
//
// Initial author: JINLIANG XU
// Email: jlxufly@gmail.com

mod app;
mod config;
mod pipeline;
mod status;

use anyhow::{anyhow, Result};
use axum::{extract::State, routing::get, Json, Router};
use chrono::Utc;
use config::*;
use futures::StreamExt;
use oan_core::{CryptoSuite, ResourceType};
use oan_credentials::OanIdentity;
use oan_crypto::{signing_key_from_private_key_jwk, SigningKey};
use oan_package::ResourcePackage;
use oan_protocol::{
    HealthResponse, ResourceCdnBatchPublishRequest, ResourceCdnPublishBatchItem,
    OAN_RESOURCE_PROTOCOL_VERSION, PATH_CDN_RESOURCES_BATCH, PURPOSE_CDN_PUBLISH,
};
use oan_publication_events::CdnPublishRequestedEvent;
use oan_service_security::{
    create_signed_request_envelope, request_id, request_nonce, SignedRequestEnvelopeInput,
};
use oan_storage::JsonStore;
use pipeline::*;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use status::*;
use std::{
    collections::{BTreeMap, BTreeSet},
    env,
    net::SocketAddr,
    sync::{Arc, Mutex},
};
use tokio::{task::JoinSet, time::Duration as TokioDuration};
use url::Url;

const ROOT_BATCH_MAX_JOBS: usize = 100;

#[derive(Clone)]
struct AppState {
    config: Config,
    root_did: String,
    signing_key: SigningKey,
    client: reqwest::Client,
    runtime: Arc<Mutex<PublisherRuntime>>,
    pending_callbacks: Arc<Mutex<PendingCallbackBatch>>,
}

#[derive(Clone, Debug, Default, Serialize)]
struct PublisherStageRuntime {
    last_batch_size: usize,
    last_concurrency: usize,
    last_success_count: usize,
    last_failure_count: usize,
    last_elapsed_ms: u128,
}

#[derive(Clone, Debug, Default, Serialize)]
struct PublisherRuntime {
    stream: String,
    subject: String,
    durable_consumer: String,
    last_fetched_count: usize,
    last_acked_count: usize,
    last_failed_count: usize,
    total_acked_count: u64,
    total_failed_count: u64,
    last_elapsed_ms: u128,
    last_fetch_elapsed_ms: u128,
    last_prepare_elapsed_ms: u128,
    last_publish_elapsed_ms: u128,
    last_callback_elapsed_ms: u128,
    last_ack_elapsed_ms: u128,
    last_effective_batch_size: usize,
    last_ack_concurrency: usize,
    fetch_stage: PublisherStageRuntime,
    root_fetch_stage: PublisherStageRuntime,
    binding_stage: PublisherStageRuntime,
    cdn_publish_stage: PublisherStageRuntime,
    root_callback_stage: PublisherStageRuntime,
    ack_stage: PublisherStageRuntime,
    last_error: Option<String>,
    updated_at: Option<chrono::DateTime<Utc>>,
}

#[derive(Clone, Debug, Default)]
struct PublisherCycleMetrics {
    fetch_elapsed_ms: u128,
    root_fetch_elapsed_ms: u128,
    binding_elapsed_ms: u128,
    publish_elapsed_ms: u128,
    callback_elapsed_ms: u128,
    ack_elapsed_ms: u128,
    effective_batch_size: usize,
    ack_concurrency: usize,
    fetch_stage: PublisherStageRuntime,
    root_fetch_stage: PublisherStageRuntime,
    binding_stage: PublisherStageRuntime,
    cdn_publish_stage: PublisherStageRuntime,
    root_callback_stage: PublisherStageRuntime,
    ack_stage: PublisherStageRuntime,
}

#[derive(Clone, Debug, Default)]
struct CdnBatchPublishOutcome {
    published_cursors: BTreeSet<i64>,
    failed_cursors: BTreeSet<i64>,
    published_count: usize,
    retry_count: usize,
    publish_elapsed_ms: u128,
}

struct FetchedEventTask {
    message: async_nats::jetstream::Message,
    event: CdnPublishRequestedEvent,
}

struct PreparedPublishTask {
    message: async_nats::jetstream::Message,
    publication_cursor: i64,
    package: ResourcePackage,
}

struct ChunkPublishSuccess {
    item: ResourceCdnPublishBatchItem,
    message: async_nats::jetstream::Message,
}

#[derive(Default)]
struct PendingCallbackBatch {
    items: Vec<ChunkPublishSuccess>,
    first_buffered_at: Option<std::time::Instant>,
}

struct TerminalFailureTask {
    message: async_nats::jetstream::Message,
}

#[derive(Clone, Debug, Default)]
struct PreparedBatchClassification {
    prepared: Vec<(String, i64, ResourcePackage)>,
    root_fetch_failures: usize,
    binding_failures: usize,
    terminal_job_keys: BTreeSet<String>,
}

#[derive(Clone, Debug, Deserialize)]
struct RootBatchPackageItem {
    #[serde(rename = "jobKey")]
    job_key: String,
    #[serde(rename = "publicationCursor")]
    publication_cursor: i64,
    #[serde(rename = "resourceDid")]
    resource_did: String,
    #[serde(rename = "packageVersion")]
    package_version: String,
    #[serde(rename = "packageHash")]
    package_hash: String,
    #[serde(rename = "didDocumentHash")]
    did_document_hash: String,
    #[serde(rename = "metadataHash")]
    metadata_hash: String,
    package: ResourcePackage,
}

fn main() -> Result<()> {
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .thread_stack_size(8 * 1024 * 1024)
        .build()?
        .block_on(async { tokio::spawn(async_main()).await? })
}

async fn async_main() -> Result<()> {
    let config_path = env::args()
        .nth(1)
        .unwrap_or_else(|| "services/cdn-publisher/config.example.toml".to_owned());
    let config = load_config(config_path)?;
    let identity: OanIdentity = JsonStore::new(".").read(&config.root.identity_file)?;
    identity
        .validate_data_integrity()
        .await
        .map_err(|err| anyhow!("invalid OAN Identity: {err}"))?;
    identity
        .did_document
        .validate_infrastructure_profile(ResourceType::RootNode)
        .map_err(|err| anyhow!("invalid root DID document profile: {err}"))?;
    let signing_key =
        signing_key_from_private_key_jwk(CryptoSuite::Ed25519Sha256, &identity.private_key_jwk)?;
    let client = reqwest::Client::builder()
        .timeout(TokioDuration::from_secs(config.cdn.http_timeout_seconds))
        .build()?;
    let state = AppState {
        runtime: Arc::new(Mutex::new(PublisherRuntime {
            stream: config.events.stream.clone(),
            subject: config.events.subject.clone(),
            durable_consumer: config.events.durable_consumer.clone(),
            ..Default::default()
        })),
        pending_callbacks: Arc::new(Mutex::new(PendingCallbackBatch::default())),
        root_did: identity.did,
        signing_key,
        client,
        config: config.clone(),
    };

    let worker_state = state.clone();
    tokio::spawn(async move {
        if let Err(err) = run_publisher_loop(worker_state).await {
            eprintln!("cdn-publisher loop stopped: {err}");
            std::process::exit(1);
        }
    });

    let addr: SocketAddr = format!("{}:{}", config.server.host, config.server.port).parse()?;
    let app = app::build_router(state);
    println!("cdn-publisher listening on http://{addr}");
    let listener = tokio::net::TcpListener::bind(addr).await?;
    axum::serve(listener, app).await?;
    Ok(())
}

