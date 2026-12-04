#![recursion_limit = "256"]

// Copyright (c) 2026 OpenAgenet contributors
//
// Initial author: JINLIANG XU
// Email: jlxufly@gmail.com

mod admission;
mod app;
mod bootstrap;
mod config;
mod credential_revocation;
mod error;
mod governance;
mod identity;
mod publication;
mod resources;
mod runtime_config;
mod security;
mod status;
use admission::{
    build_root_discovery_binding, create_infrastructure_admission_challenge,
    submit_infrastructure_admission_presentation, verify_business_binding,
    verify_discovery_sync_confirmation, AdmissionCoordinator, AdmissionMode,
    AdmissionRuntimeClient, AdmissionSession,
};
use bootstrap::*;
use config::*;
use error::{ApiError, ApiResult};
use governance::*;
use identity::*;
use publication::*;
use resources::*;
use security::*;
use status::*;

use anyhow::{anyhow, Result};
use axum::{
    extract::{DefaultBodyLimit, Path as AxumPath, Query, Request, State},
    http::{HeaderMap, HeaderValue, Method, StatusCode},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use bytes::Bytes;
use chrono::{DateTime, Utc};
use oan_bulletin::{Bulletin, BulletinEvent, BulletinEventCore, BulletinEventType};
use oan_core::{
    CapabilityTag, CapabilityTagTree, CryptoSuite, DidDocument, ResourceType, SubjectType,
    VerificationMethod,
};
use oan_credentials::{
    ed25519_public_key_multibase, sign_eddsa_jcs_credential, sign_mldsa44_jcs_credential,
    validate_infrastructure_authorization_credential,
    verify_credential_data_integrity_with_did_document, CredentialGenerationRecord,
    CredentialGenerationStatus, CredentialIssuanceIntent, CredentialIssuanceIntentStatus,
    CredentialIssuanceLedger, CredentialProof, CredentialSchemaReference,
    CredentialStatusReference, InfrastructureAuthorizationCredentialSubject, OanIdentity,
    OanInfrastructureAuthorizationCredential, OAN_VC_CONTEXTS, VC_INFRASTRUCTURE_AUTHORIZATION,
    VC_INFRASTRUCTURE_AUTHORIZATION_STATUS, VC_ISSUER_AUTHORIZATION,
    VC_ISSUER_AUTHORIZATION_SCHEMA,
};
use oan_crypto::{
    build_data_integrity_proof, canonical_json_value, hash_json_with_suite,
    mldsa44::MlDsa44KeyPair, sign_bytes_multibase, signing_key_from_private_key_jwk,
    verify_bytes_multibase, verify_did_document_proof,
    verify_did_document_proof_compatible_value_isolated,
    verify_did_document_proof_standard_value_blocking, verifying_key_from_method, SigningKey,
    VerifiedWireDidDocument,
};
use oan_package::{
    hash_resource_metadata_with_suite, ResourceMetadata, ResourcePackage, ResourcePackageClaims,
    RootProof,
};
use oan_protocol::infrastructure_admission::{
    normalize_https_endpoint, InfrastructureAdmissionBinding,
    InfrastructureAdmissionChallengeRequest, InfrastructureAdmissionGrant,
    InfrastructureAdmissionProof, InfrastructureNodeRole, InfrastructureOperation,
    ADMISSION_EDDSA_CRYPTOSUITE, ADMISSION_MLDSA44_CRYPTOSUITE, ADMISSION_SM2_CRYPTOSUITE,
    INFRASTRUCTURE_ADMISSION_BINDING_PROFILE, INFRASTRUCTURE_ADMISSION_GRANT_PROFILE,
    MAX_ADMISSION_PRESENTATION_BYTES,
};
use oan_protocol::CredentialRevocationOutboxRecord;
use oan_protocol::{
    validate_resource_routing_code, CredentialIssueControl, CredentialIssueOperation,
    HealthResponse, InfrastructureAuthorizationVcIssuePayload,
    InfrastructureAuthorizationVcIssueRequest, ResourceVerifyAndPublishRequest,
    RootAuthorizeRequest, VcIssuerAuthorizationPolicy,
    PATH_ROOT_INFRASTRUCTURE_AUTHORIZATION_VCS_ISSUE, PATH_ROOT_RESOURCES_VERIFY_AND_PUBLISH,
    PURPOSE_CONTROLLER_AUTHORIZATION_REGISTRATION, PURPOSE_INFRASTRUCTURE_AUTHORIZATION_VC_ISSUE,
    PURPOSE_RESOURCE_REGISTRATION, PURPOSE_VERIFY_AND_PUBLISH,
};
use oan_publication_events::{CdnPublishRequestedEvent, CdnPublishRequestedEventInput};
use oan_service_security::{
    bearer_token_from_header, find_relationship_method, request_id,
    validate_signed_request_envelope_before_nonce, verify_admin_token,
    verify_controller_authorization_proof_with_document,
    verify_signed_request_envelope_after_nonce, verify_subject_control_proof_with_clock_skew,
    AdminAuthConfig, AdminAuthMode, AdminPrincipal, ControllerAuthorizationVerificationContext,
    DidControlVerificationContext, SecurityError, TrustedUpstreamContext, TrustedUpstreamPolicy,
    VerificationRelationship, VerifiedProof,
};
use oan_storage::{
    did_to_file_name, CredentialIssuerLease, CredentialIssuerWriter, DatabaseBackend,
    DatabaseConfig, JsonStore, PostgresJsonStore, SqliteJsonStore,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sqlx::{QueryBuilder, Row, Sqlite};
use std::{
    collections::BTreeMap,
    net::SocketAddr,
    path::Path,
    sync::{Arc, Mutex},
    time::{Duration as StdDuration, Instant},
};
use tokio::time::{sleep, Duration as TokioDuration};
use tokio::{
    sync::{Notify, Semaphore},
    task::JoinSet,
};
use tower_http::cors::{AllowHeaders, AllowOrigin, CorsLayer};

static ROOT_CREDENTIAL_ISSUANCE_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

mod repository;
mod request_nonce_store;

use request_nonce_store::{RootRequestNonceBackend, RootRequestNonceStore};

const ROOT_CDN_JOB_TABLE: &str = "root_cdn_publish_jobs";
const ROOT_CDN_OUTBOX_TABLE: &str = "root_cdn_publish_outbox";
const ROOT_DISCOVERY_TARGET_TABLE: &str = "root_discovery_target_notifications";
const ROOT_DISCOVERY_ITEM_TABLE: &str = "root_discovery_notification_items";
const ROOT_BULLETIN_EVENT_TABLE: &str = "root_bulletin_events";
const ROOT_SUBJECT_LATEST_TABLE: &str = "root_subject_latest";
const ROOT_SUBJECT_VERSION_TABLE: &str = "root_subject_versions";
const ROOT_PACKAGE_JOB_TABLE: &str = "root_verified_package_jobs";
const ROOT_IDENTITY_RESOURCE_TABLE: &str = "root_identity_resources";
const ROOT_IDENTITY_BINDING_TABLE: &str = "root_identity_bindings";
const ROOT_IDENTITY_BOOTSTRAP_STATE_TABLE: &str = "root_identity_bootstrap_state";
const ROOT_IDENTITY_DIRECTORY_TABLE: &str = "root_identity_directory";
const ROOT_PROOF_NONCE_TABLE: &str = "root_resource_proof_nonces";
const ROOT_TRANSITION_AUDIT_TABLE: &str = "root_resource_transition_audit";
const ROOT_CONTINUITY_MIGRATION_TABLE: &str = "root_controller_continuity_migration";
const ROOT_CONTINUITY_MIGRATION_NAME: &str = "controller_continuity_v1";
const MAX_CONTROLLER_CHAIN_DEPTH: usize = 32;
const ROOT_REQUEST_NONCE_CLEANUP_BATCH: i64 = 1_000;
const ROOT_REQUEST_NONCE_CLEANUP_INTERVAL_SECONDS: u64 = 60;
const ROOT_REQUEST_NONCE_CLEANUP_BACKLOG_INTERVAL_SECONDS: u64 = 1;
const ROOT_DEBUG_EXPORT_INTERVAL_MS: u64 = 2_000;
const ROOT_STATUS_CACHE_TTL_MS: u64 = 500;
const MAX_CDN_PUBLICATION_JOB_REQUESTS: usize = 100;
const MAX_CDN_PUBLICATION_JOB_KEY_BYTES: usize = 2048;
const MAX_CDN_PUBLICATION_PACKAGE_BYTES: usize = 8 * 1024 * 1024;
const MAX_CDN_PUBLICATION_RESPONSE_BYTES: usize = 32 * 1024 * 1024;

#[derive(Debug, Deserialize)]
struct CredentialStatusQuery {
    subject_did: Option<String>,
    credential_id: Option<String>,
}

#[derive(Clone, Debug, Default, Deserialize)]
struct ResourceVersionsQuery {
    #[serde(rename = "afterVersion")]
    after_version: Option<String>,
    limit: Option<u32>,
}

#[derive(Clone, Debug, Default, Deserialize)]
struct BulletinEventsQuery {
    after: Option<u64>,
    limit: Option<u32>,
}

const ROOT_DEFAULT_PAGE_SIZE: u32 = 100;
const ROOT_MAX_PAGE_SIZE: u32 = 500;

#[derive(Clone)]
struct AppState {
    data: JsonStore,
    config: Config,
    root_did: String,
    signing_key: SigningKey,
    credential_signing_key: CredentialSigningKey,
    tag_tree: Arc<CapabilityTagTree>,
    sqlite: Option<SqliteJsonStore>,
    postgres: Option<PostgresJsonStore>,
    request_nonce_store: RootRequestNonceBackend,
    authorization_state: Arc<Mutex<AuthorizationState>>,
    client: reqwest::Client,
    trust_indexer_client: reqwest::Client,
    event_publisher: EventPublisher,
    worker_runtime: Arc<Mutex<WorkerRuntimeState>>,
    event_runtime: Arc<Mutex<EventRuntimeState>>,
    admission_runtime: Arc<Mutex<AdmissionRuntimeState>>,
    status_counts_cache: Arc<Mutex<Option<CachedRootStatusCounts>>>,
    worker_wake_state: Arc<Mutex<WorkerWakeState>>,
    admission_semaphore: Arc<Semaphore>,
    cdn_worker_notify: Arc<Notify>,
    discovery_worker_notify: Arc<Notify>,
    infrastructure_admission: AdmissionCoordinator,
    admission_runtime_client: Option<Arc<AdmissionRuntimeClient>>,
    credential_issuer: Option<CredentialIssuerWriter>,
    discovery_delivery_endpoint_overrides: Arc<BTreeMap<String, String>>,
}

#[derive(Clone)]
enum CredentialSigningKey {
    Ed25519,
    MlDsa44(Arc<MlDsa44KeyPair>),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct MlDsa44CredentialSigningKeyFile {
    algorithm: String,
    #[serde(rename = "verificationMethodId")]
    verification_method_id: String,
    seed: String,
    #[serde(rename = "publicKeyMultibase")]
    public_key_multibase: String,
}

#[derive(Clone, Debug, Default)]
struct WorkerWakeState {
    cdn_last_event_signal_at: Option<Instant>,
    discovery_last_event_signal_at: Option<Instant>,
    cdn_pending_event_signal_count: u64,
    discovery_pending_event_signal_count: u64,
}

#[derive(Clone, Debug)]
struct CachedRootStatusCounts {
    captured_at: Instant,
    counts: RootStatusCounts,
}

#[derive(Clone, Debug, Serialize)]
struct ForumIdentityDirectoryItem {
    did: String,
    status: String,
    #[serde(rename = "publicKeys")]
    public_keys: Vec<ForumIdentityPublicKey>,
    #[serde(rename = "resourceCount")]
    resource_count: usize,
    #[serde(rename = "updatedAt")]
    updated_at: String,
    #[serde(rename = "directoryRevision")]
    directory_revision: i64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct ForumIdentityPublicKey {
    id: String,
    controller: String,
    #[serde(rename = "publicKeyJwk", skip_serializing_if = "Option::is_none")]
    public_key_jwk: Option<Value>,
    #[serde(rename = "publicKeyMultibase", skip_serializing_if = "Option::is_none")]
    public_key_multibase: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct VerifiedAuthorityBinding {
    #[serde(rename = "controllerDid")]
    controller_did: String,
    #[serde(rename = "publisherDid", skip_serializing_if = "Option::is_none")]
    publisher_did: Option<String>,
    #[serde(rename = "resourceDid")]
    resource_did: String,
    #[serde(rename = "resourceType")]
    resource_type: ResourceType,
    #[serde(rename = "packageVersion")]
    package_version: String,
    #[serde(rename = "didDocumentHash")]
    did_document_hash: String,
    #[serde(rename = "metadataHash")]
    metadata_hash: String,
    #[serde(rename = "verificationMethod")]
    verification_method: String,
    #[serde(rename = "publicKeyJwk", skip_serializing_if = "Option::is_none")]
    public_key_jwk: Option<Value>,
    #[serde(rename = "publicKeyMultibase", skip_serializing_if = "Option::is_none")]
    public_key_multibase: Option<String>,
    #[serde(rename = "proofHash")]
    proof_hash: String,
    #[serde(rename = "verifiedAt")]
    verified_at: DateTime<Utc>,
    #[serde(rename = "acceptedAt")]
    accepted_at: DateTime<Utc>,
    status: String,
}

#[derive(Clone, Debug)]
struct CurrentAcceptedResourceState {
    resource_did: String,
    current_version: String,
    did_document_hash: String,
    metadata_hash: String,
    current_controller_did: String,
    control_revision: i64,
    package: ResourcePackage,
}

#[derive(Clone, Debug)]
struct ControllerStateDependency {
    resource_did: String,
    current_version: String,
    did_document_hash: String,
    control_revision: i64,
}

#[derive(Clone, Debug, Serialize)]
struct VerifiedTransitionAuthorization {
    authorizer_did: String,
    verification_method: String,
    proof_hash: String,
    proof_nonce: String,
    proof_kind: &'static str,
    expires_at: DateTime<Utc>,
    verified_at: DateTime<Utc>,
}

#[derive(Clone, Debug)]
struct ResourceAcceptanceTransition {
    expected_current: Option<CurrentAcceptedResourceState>,
    dependencies: Vec<ControllerStateDependency>,
    authorizations: Vec<VerifiedTransitionAuthorization>,
    next_controller_did: String,
    next_binding: Option<VerifiedAuthorityBinding>,
    request_id: String,
}

#[derive(Clone, Debug)]
struct IdentityResourceProjection {
    identity_did: String,
    resource_did: String,
    resource_type: String,
    did_document_hash: String,
    package_version: String,
    publication_cursor: i64,
    accepted_at: DateTime<Utc>,
    eligible: bool,
}

#[derive(Clone, Debug, Default, Serialize)]
struct WorkerRuntimeState {
    cdn_last_elapsed_ms: u128,
    cdn_last_success_count: usize,
    cdn_last_failed_count: usize,
    cdn_last_progress_elapsed_ms: u128,
    cdn_last_progress_success_count: usize,
    cdn_last_progress_failed_count: usize,
    cdn_last_progress_trigger_type: Option<String>,
    cdn_last_claim_elapsed_ms: u128,
    cdn_last_publish_elapsed_ms: u128,
    cdn_last_mark_published_elapsed_ms: u128,
    cdn_last_mark_retry_elapsed_ms: u128,
    cdn_effective_batch_size: usize,
    cdn_effective_concurrency: usize,
    cdn_last_trigger_type: Option<String>,
    cdn_last_event_to_cycle_start_ms: u128,
    cdn_oldest_pending_age_ms: u128,
    cdn_event_trigger_count: u64,
    cdn_timer_trigger_count: u64,
    cdn_noop_cycle_count: u64,
    discovery_last_elapsed_ms: u128,
    discovery_last_success_count: usize,
    discovery_last_failed_count: usize,
    discovery_last_progress_elapsed_ms: u128,
    discovery_last_progress_success_count: usize,
    discovery_last_progress_failed_count: usize,
    discovery_last_progress_trigger_type: Option<String>,
    discovery_last_claim_elapsed_ms: u128,
    discovery_last_prepare_elapsed_ms: u128,
    discovery_last_notify_elapsed_ms: u128,
    discovery_effective_batch_size: usize,
    discovery_effective_item_batch_size: usize,
    discovery_effective_concurrency: usize,
    discovery_last_trigger_type: Option<String>,
    discovery_last_event_to_cycle_start_ms: u128,
    discovery_oldest_pending_age_ms: u128,
    discovery_event_trigger_count: u64,
    discovery_timer_trigger_count: u64,
    discovery_noop_cycle_count: u64,
    discovery_last_claimed_target_count: usize,
    discovery_last_carry_forward_count: usize,
    discovery_last_ready_queue_depth_after: usize,
    discovery_last_pending_queue_depth_after: usize,
    discovery_last_claimed_cursor_lag: i64,
    mark_published_last_fetch_elapsed_ms: u128,
    mark_published_last_fetch_sql_elapsed_ms: u128,
    mark_published_last_watermark_match_elapsed_ms: u128,
    mark_published_last_update_elapsed_ms: u128,
    mark_published_last_watermark_elapsed_ms: u128,
    mark_published_last_store_items_elapsed_ms: u128,
    mark_published_last_upsert_targets_elapsed_ms: u128,
    mark_published_last_delete_jobs_elapsed_ms: u128,
    mark_published_last_total_elapsed_ms: u128,
    mark_published_last_job_count: usize,
    mark_published_total_call_count: u64,
    mark_published_max_update_elapsed_ms: u128,
    mark_published_max_total_elapsed_ms: u128,
    updated_at: Option<chrono::DateTime<Utc>>,
}

#[derive(Clone, Copy, Debug)]
enum WorkerTriggerType {
    Event,
    Timer,
}

#[derive(Clone, Copy, Debug, Default)]
struct CdnWorkerStageMetrics {
    claim_elapsed_ms: u128,
    publish_elapsed_ms: u128,
    mark_published_elapsed_ms: u128,
    mark_retry_elapsed_ms: u128,
}

#[derive(Clone, Copy, Debug, Default)]
struct DiscoveryWorkerStageMetrics {
    claim_elapsed_ms: u128,
    prepare_elapsed_ms: u128,
    notify_elapsed_ms: u128,
}

#[derive(Clone, Copy, Debug, Default)]
struct DiscoveryWorkerOutcomeMetrics {
    claimed_target_count: usize,
    carry_forward_count: usize,
    ready_queue_depth_after: usize,
    pending_queue_depth_after: usize,
    claimed_cursor_lag: i64,
    item_batch_size: usize,
}

struct DiscoveryWorkerRuntimeSample {
    elapsed_ms: u128,
    success_count: usize,
    failed_count: usize,
    batch_size: usize,
    concurrency: usize,
    stage_metrics: DiscoveryWorkerStageMetrics,
    outcome_metrics: DiscoveryWorkerOutcomeMetrics,
}

struct MarkPublishedRuntimeSample {
    job_count: usize,
    fetch_elapsed_ms: u128,
    fetch_sql_elapsed_ms: u128,
    watermark_match_elapsed_ms: u128,
    update_elapsed_ms: u128,
    watermark_elapsed_ms: u128,
    store_items_elapsed_ms: u128,
    upsert_targets_elapsed_ms: u128,
    delete_jobs_elapsed_ms: u128,
    total_elapsed_ms: u128,
}

#[derive(Clone, Debug, Default, Serialize)]
struct EventRuntimeState {
    enabled: bool,
    backend: String,
    stream: String,
    cdn_publish_subject: String,
    publish_success_count: u64,
    publish_failure_count: u64,
    last_error: Option<String>,
    updated_at: Option<chrono::DateTime<Utc>>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum GovernanceSubjectType {
    Registrar,
    Discovery,
    VcIssuer,
}

#[derive(Clone)]
enum EventPublisher {
    NatsJetStream(NatsJetStreamPublisher),
}

#[derive(Clone)]
struct NatsJetStreamPublisher {
    context: async_nats::jetstream::Context,
    subject: String,
    publish_timeout_ms: u64,
}

impl EventPublisher {
    async fn from_config(config: &EventStreamConfig) -> Result<Self> {
        validate_event_failure_mode(&config.failure_mode)?;
        if !config.enabled {
            return Err(anyhow!(
                "root_cdn_event_stream_required: Root-to-CDN publication requires events.enabled=true"
            ));
        }
        if config.backend != "nats-jetstream" {
            return Err(anyhow!("unsupported_event_backend: {}", config.backend));
        }
        let client = async_nats::connect(&config.endpoint).await?;
        let context = async_nats::jetstream::new(client);
        context
            .get_or_create_stream(async_nats::jetstream::stream::Config {
                name: config.stream.clone(),
                subjects: vec![config.cdn_publish_subject.clone()],
                ..Default::default()
            })
            .await?;
        Ok(Self::NatsJetStream(NatsJetStreamPublisher {
            context,
            subject: config.cdn_publish_subject.clone(),
            publish_timeout_ms: config.publish_timeout_ms,
        }))
    }

    async fn publish_cdn_requested(&self, event: &CdnPublishRequestedEvent) -> Result<bool> {
        event.validate().map_err(|err| anyhow!(err))?;
        match self {
            Self::NatsJetStream(publisher) => publisher.publish_cdn_requested(event).await,
        }
    }
}

fn validate_event_failure_mode(value: &str) -> Result<()> {
    match value {
        "fallback" | "closed" => Ok(()),
        other => Err(anyhow!("unsupported_event_failure_mode: {other}")),
    }
}

impl NatsJetStreamPublisher {
    async fn publish_cdn_requested(&self, event: &CdnPublishRequestedEvent) -> Result<bool> {
        let payload = serde_json::to_vec(event)?;
        tokio::time::timeout(
            TokioDuration::from_millis(self.publish_timeout_ms.max(1)),
            async {
                self.context
                    .publish(self.subject.clone(), Bytes::from(payload))
                    .await?
                    .await?;
                Ok::<(), anyhow::Error>(())
            },
        )
        .await
        .map_err(|_| anyhow!("event_publish_timeout"))??;
        Ok(true)
    }
}

impl GovernanceSubjectType {
    fn code(self) -> u8 {
        match self {
            Self::Registrar => 1,
            Self::Discovery => 2,
            Self::VcIssuer => 3,
        }
    }

    fn label(self) -> &'static str {
        match self {
            Self::Registrar => "registrar",
            Self::Discovery => "discovery",
            Self::VcIssuer => "vc_issuer",
        }
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
struct GovernanceDecision {
    #[serde(default)]
    governance_active: bool,
    #[serde(default)]
    authorized: bool,
    #[serde(default)]
    reason: String,
    #[serde(default)]
    subject_type: String,
    #[serde(default)]
    subject_type_code: u8,
    #[serde(default)]
    subject_did: String,
    #[serde(default)]
    status: Option<String>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
struct GovernanceSubjectRecord {
    subject_type: u8,
    #[serde(default)]
    subject_type_label: String,
    subject_did: String,
    status: u8,
    #[serde(default)]
    status_label: String,
    #[serde(default)]
    authorized_domains: Vec<String>,
    #[serde(default)]
    policy_hash: String,
    #[serde(default)]
    metadata_hash: String,
    #[serde(default)]
    effective_from_ms: u64,
    #[serde(default)]
    expires_at_ms: u64,
    #[serde(default)]
    version: u64,
    #[serde(default)]
    updated_at_ms: u64,
    #[serde(default)]
    last_sequence: u64,
    #[serde(default)]
    last_event_digest: String,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
struct TrustIndexerStatus {
    package_id: Option<String>,
    bulletin_object_id: Option<String>,
    #[serde(default)]
    sequence_gap_detected: bool,
    #[serde(default)]
    digest_gap_detected: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct DiscoveryNotifyTargetState {
    #[serde(rename = "discoveryDid")]
    discovery_did: String,
    #[serde(rename = "pendingCursor")]
    pending_cursor: i64,
    #[serde(rename = "deliveredCursor")]
    delivered_cursor: i64,
    status: String,
    #[serde(rename = "attemptCount")]
    attempt_count: i64,
    #[serde(rename = "leaseOwner")]
    lease_owner: Option<String>,
    #[serde(rename = "leaseExpiresAt")]
    lease_expires_at: Option<String>,
    #[serde(rename = "nextAttemptAt")]
    next_attempt_at: String,
    #[serde(rename = "lastError")]
    last_error: Option<String>,
    #[serde(rename = "updatedAt")]
    updated_at: String,
}

#[derive(Clone, Debug)]
struct DiscoveryNotifyTargetLease {
    discovery_did: String,
    target_cursor: i64,
    delivered_cursor: i64,
    lease_owner: String,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct AuthorizationState {
    registrars: BTreeMap<String, NodeAuthorizationState>,
    discovery_nodes: BTreeMap<String, DiscoveryAuthorizationState>,
    vc_issuers: BTreeMap<String, NodeAuthorizationState>,
    #[serde(default)]
    governance_projections: BTreeMap<String, GovernanceProjection>,
    #[serde(default)]
    credential_issuance: BTreeMap<String, RootCredentialIssuanceState>,
    #[serde(default)]
    revocation_issuers: BTreeMap<String, credential_revocation::RootRevocationIssuerConfig>,
    #[serde(default)]
    revocation_requests: BTreeMap<String, credential_revocation::RootRevocationRequestState>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RootCredentialIssuanceState {
    #[serde(flatten)]
    ledger: CredentialIssuanceLedger,
    #[serde(default)]
    responses: BTreeMap<String, Value>,
    #[serde(default)]
    revocation_outbox: BTreeMap<String, CredentialRevocationOutboxRecord>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
struct GovernanceProjection {
    subject_type: u8,
    subject_type_label: String,
    status: u8,
    status_label: String,
    authorized_domains: Vec<String>,
    policy_hash: String,
    metadata_hash: String,
    effective_from_ms: u64,
    expires_at_ms: u64,
    version: u64,
    updated_at_ms: u64,
    last_sequence: u64,
    last_event_digest: String,
    synchronized_at: chrono::DateTime<chrono::Utc>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct NodeAuthorizationState {
    status: String,
    updated_at: chrono::DateTime<chrono::Utc>,
    did_document_hash: String,
    #[serde(
        rename = "didDocumentSnapshot",
        skip_serializing_if = "Option::is_none"
    )]
    did_document_snapshot: Option<DidDocument>,
    #[serde(rename = "authorizedDomains", alias = "authorized_domains", default)]
    authorized_domains: Vec<String>,
    #[serde(rename = "authorizedCredentialTypes", default)]
    authorized_credential_types: Vec<String>,
    #[serde(rename = "credentialStatusEndpoint", default)]
    credential_status_endpoint: Option<String>,
    #[serde(rename = "governancePolicyHash", default)]
    governance_policy_hash: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct DiscoveryAuthorizationState {
    status: String,
    updated_at: chrono::DateTime<chrono::Utc>,
    did_document_hash: String,
    #[serde(
        rename = "didDocumentSnapshot",
        skip_serializing_if = "Option::is_none"
    )]
    did_document_snapshot: Option<DidDocument>,
    #[serde(alias = "authorizedDomains", default)]
    authorized_domains: Vec<String>,
    tag_tree_version: u64,
}

#[derive(Clone, Debug, Default, Serialize)]
struct AdmissionRuntimeState {
    last_wait_ms: u128,
    max_wait_ms: u128,
    accepted_count: u64,
    busy_rejected_count: u64,
    last_error: Option<String>,
    updated_at: Option<chrono::DateTime<Utc>>,
}

#[derive(Clone, Debug, Deserialize)]
struct CdnPublicationJobRef {
    #[serde(rename = "jobKey")]
    job_key: String,
}

#[derive(Clone, Debug, Deserialize)]
struct CdnPublicationJobCompletionRef {
    #[serde(rename = "jobKey", default)]
    job_key: String,
    #[serde(rename = "publicationCursor", default)]
    publication_cursor: Option<i64>,
    #[serde(rename = "resourceDid", default)]
    resource_did: Option<String>,
    #[serde(rename = "packageVersion", default)]
    package_version: Option<String>,
    #[serde(rename = "packageHash", default)]
    package_hash: Option<String>,
}

#[derive(Clone, Debug, Deserialize)]
struct MarkCdnPublicationJobsPublishedRequest {
    jobs: Vec<CdnPublicationJobCompletionRef>,
}

#[derive(Clone, Debug, Deserialize)]
struct CdnPublicationJobsPackageRequest {
    jobs: Vec<CdnPublicationJobRef>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct DiscoveryNotificationItem {
    #[serde(rename = "resourceDid")]
    resource_did: String,
    #[serde(rename = "packageVersion")]
    package_version: String,
    #[serde(rename = "publicationCursor")]
    publication_cursor: i64,
    #[serde(rename = "packageHash")]
    package_hash: String,
    #[serde(rename = "metadataHash")]
    metadata_hash: String,
    #[serde(rename = "didDocumentHash")]
    did_document_hash: String,
    #[serde(rename = "resourceType")]
    resource_type: String,
    #[serde(rename = "capabilityTags")]
    capability_tags: Vec<String>,
    #[serde(rename = "authorizedDomains", default)]
    authorized_domains: Vec<String>,
}

#[derive(Clone, Debug)]
struct DiscoveryNotificationTargetItem {
    discovery_did: String,
    item: DiscoveryNotificationItem,
}

fn main() -> Result<()> {
    let cli = oan_config::NodeCli::parse();
    if matches!(
        cli.command,
        Some(
            oan_config::NodeCommand::SemanticRebuild(_)
                | oan_config::NodeCommand::SemanticBackfillSkipped(_)
                | oan_config::NodeCommand::SemanticEvaluate(_)
                | oan_config::NodeCommand::SemanticRebuildEvaluate(_)
        )
    ) {
        return Err(anyhow!(
            "semantic commands are supported only by discovery-node"
        ));
    }
    if cli.legacy_config.is_some() {
        eprintln!("deprecated positional configuration path; use --config");
    }
    let path = cli.path("services/root-node/config.example.toml")?;
    let (config, sources) = load_config_details(path.to_string_lossy().into_owned())?;
    if cli.inspect(&config, &sources)? {
        return Ok(());
    }
    let runtime = config.runtime.build()?;
    oan_crypto::initialize_did_verification_executor(config.runtime.did_verification)
        .map_err(|e| anyhow!(e))?;
    runtime.block_on(async { tokio::spawn(async_main(config)).await? })
}

async fn async_main(config: Config) -> Result<()> {
    let data = JsonStore::new(&config.paths.data_dir);
    let identity: OanIdentity = JsonStore::new(".").read(&config.paths.identity_file)?;
    identity
        .validate_data_integrity()
        .await
        .map_err(|err| anyhow!("invalid OAN Identity: {err}"))?;
    let did_document = identity.did_document.clone();
    did_document
        .validate_infrastructure_profile(ResourceType::RootNode)
        .map_err(|err| anyhow!("invalid root DID document profile: {err}"))?;
    // Public projection used by existing resource/discovery paths; identity.json remains authoritative.
    data.write("did-document.json", &did_document)?;
    let signing_key =
        signing_key_from_private_key_jwk(CryptoSuite::Ed25519Sha256, &identity.private_key_jwk)?;
    let credential_signing_key = load_credential_signing_key(&config, &did_document)?;
    let mut authorization_state = load_authorization_state(&config.paths.authorization_state_file)?;
    credential_revocation::seed_issuer_configs(&config, &mut authorization_state)?;
    let (sqlite, postgres) = match config.paths.database_url.as_deref() {
        Some(url) if !url.is_empty() => {
            let database = DatabaseConfig::parse(url)?;
            match database.backend() {
                DatabaseBackend::Sqlite => {
                    let sqlite = SqliteJsonStore::connect_with_pool(
                        url,
                        &runtime_config::pool_options(&config.database.pool, url)?,
                    )
                    .await?;
                    initialize_root_sqlite(&sqlite).await?;
                    (Some(sqlite), None)
                }
                DatabaseBackend::Postgres => {
                    let postgres = PostgresJsonStore::connect_with_pool(
                        url,
                        &runtime_config::pool_options(&config.database.pool, url)?,
                    )
                    .await?;
                    initialize_root_postgres(&postgres).await?;
                    (None, Some(postgres))
                }
            }
        }
        _ => (None, None),
    };
    let request_nonce_store = RootRequestNonceStore::connect_and_migrate(
        &config.paths.request_nonce_file,
        config.security.trusted_upstream.nonce_ttl_seconds,
        Utc::now(),
    )
    .await?;
    let event_publisher = EventPublisher::from_config(&config.events).await?;
    let admission_runtime_client =
        AdmissionRuntimeClient::from_config(&config.security.infrastructure_admission)
            .map_err(|error| anyhow!(error))?
            .map(Arc::new);
    let credential_issuer = CredentialIssuerWriter::from_environment(
        sqlite.as_ref(),
        postgres.as_ref(),
        "root-authorization-vc",
    )
    .await?;
    let discovery_delivery_endpoint_overrides = load_discovery_delivery_endpoint_overrides()?;
    let state = AppState {
        data,
        config: config.clone(),
        root_did: identity.did,
        signing_key,
        credential_signing_key,
        tag_tree: Arc::new(
            oan_core::CapabilityTagTree::load_from_path(&config.paths.capability_tree_file)
                .unwrap_or_else(|_| default_tag_tree()),
        ),
        sqlite,
        postgres,
        request_nonce_store: RootRequestNonceBackend::Sqlite(request_nonce_store),
        authorization_state: Arc::new(Mutex::new(authorization_state)),
        client: reqwest::Client::builder()
            .timeout(TokioDuration::from_secs(
                config.security.workers.http_timeout_seconds,
            ))
            .build()?,
        trust_indexer_client: reqwest::Client::builder()
            .timeout(TokioDuration::from_millis(
                config.security.trust_indexer.timeout_ms,
            ))
            .build()?,
        event_publisher,
        worker_runtime: Arc::new(Mutex::new(WorkerRuntimeState::default())),
        event_runtime: Arc::new(Mutex::new(EventRuntimeState {
            enabled: config.events.enabled,
            backend: config.events.backend.clone(),
            stream: config.events.stream.clone(),
            cdn_publish_subject: config.events.cdn_publish_subject.clone(),
            ..Default::default()
        })),
        admission_runtime: Arc::new(Mutex::new(AdmissionRuntimeState::default())),
        status_counts_cache: Arc::new(Mutex::new(None)),
        worker_wake_state: Arc::new(Mutex::new(WorkerWakeState::default())),
        admission_semaphore: Arc::new(Semaphore::new(
            config.security.workers.admission_concurrency.max(1),
        )),
        cdn_worker_notify: Arc::new(Notify::new()),
        discovery_worker_notify: Arc::new(Notify::new()),
        infrastructure_admission: AdmissionCoordinator::default(),
        admission_runtime_client,
        credential_issuer,
        discovery_delivery_endpoint_overrides: Arc::new(discovery_delivery_endpoint_overrides),
    };

    bootstrap_root_bulletin_from_json(&state).await?;
    if let Err(err) = bootstrap_identity_directory_projection(&state).await {
        eprintln!("identity directory projection bootstrap skipped: {err}");
    }
    if state.config.security.trust_indexer.enabled {
        reconcile_governance_state(&state).await?;
    }
    let app = app::build_router(&state)?;

    spawn_cdn_outbox_relay(state.clone());
    spawn_request_nonce_cleanup(state.clone());
    credential_revocation::spawn_worker(state.clone());
    if state.config.security.workers.enabled {
        spawn_root_background_workers(state.clone());
    }
    if state.config.security.trust_indexer.enabled {
        spawn_trust_indexer_watcher(state.clone());
    }

    let addr: SocketAddr = format!("{}:{}", config.server.host, config.server.port).parse()?;
    println!("root-node listening on http://{addr}");
    let listener = tokio::net::TcpListener::bind(addr).await?;
    axum::serve(listener, app).await?;
    Ok(())
}

fn load_credential_signing_key(
    config: &Config,
    did_document: &DidDocument,
) -> Result<CredentialSigningKey> {
    match config.security.credential_issuance.cryptosuite.as_str() {
        "eddsa-jcs-2022" => Ok(CredentialSigningKey::Ed25519),
        "mldsa44-jcs-2024" => {
            let path = config
                .security
                .credential_issuance
                .signing_key_file
                .as_ref()
                .ok_or_else(|| anyhow!("credential signing key file is required"))?;
            let key_file: MlDsa44CredentialSigningKeyFile =
                serde_json::from_str(&std::fs::read_to_string(path)?)?;
            if key_file.algorithm != "ML-DSA-44" {
                return Err(anyhow!("invalid ML-DSA-44 credential signing key"));
            }
            let seed = URL_SAFE_NO_PAD
                .decode(key_file.seed)
                .map_err(|_| anyhow!("invalid ML-DSA-44 credential signing seed"))?;
            let seed: [u8; 32] = seed
                .try_into()
                .map_err(|_| anyhow!("invalid ML-DSA-44 credential signing seed length"))?;
            let probe = MlDsa44KeyPair::from_seed("", seed);
            let public_key_multibase = probe
                .public_key_multibase()
                .map_err(|error| anyhow!(error))?;
            if key_file.public_key_multibase != public_key_multibase {
                return Err(anyhow!("root ML-DSA-44 public key mismatch"));
            }
            let method = did_document
                .verification_method
                .iter()
                .find(|method| {
                    method.method_type == "Multikey"
                        && method.controller == did_document.id
                        && method.public_key_multibase.as_deref()
                            == Some(public_key_multibase.as_str())
                        && did_document
                            .assertion_method
                            .iter()
                            .any(|id| id == &method.id)
                })
                .ok_or_else(|| anyhow!("root ML-DSA-44 assertion method missing"))?;
            if key_file.verification_method_id != method.id {
                return Err(anyhow!("root ML-DSA-44 verification method mismatch"));
            }
            Ok(CredentialSigningKey::MlDsa44(Arc::new(
                MlDsa44KeyPair::from_seed(method.id.clone(), seed),
            )))
        }
        _ => Err(anyhow!("unsupported credential issuance cryptosuite")),
    }
}

fn build_cors_layer(config: &CorsConfig) -> Result<CorsLayer> {
    let origins: Vec<HeaderValue> = config
        .allowed_origins
        .iter()
        .map(|origin| HeaderValue::from_str(origin))
        .collect::<std::result::Result<_, _>>()?;
    Ok(CorsLayer::new()
        .allow_origin(AllowOrigin::list(origins))
        .allow_methods([Method::GET, Method::POST, Method::PUT, Method::OPTIONS])
        .allow_headers(AllowHeaders::any()))
}

#[derive(Clone, Debug)]
struct RootStatusCounts {
    backend: &'static str,
    bulletin_event_count: i64,
    latest_version_count: i64,
    cdn_ready_queue_count: i64,
    cdn_active_queue_count: i64,
    cdn_outbox_ready_count: i64,
    cdn_outbox_active_count: i64,
    discovery_ready_queue_count: i64,
    discovery_pending_queue_count: i64,
    discovery_item_pending_count: i64,
}

struct IdentityBackfillPackage {
    publication_cursor: i64,
    package: ResourcePackage,
}

