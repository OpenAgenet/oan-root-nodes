#![recursion_limit = "256"]

// Copyright (c) 2026 OpenAgenet contributors
//
// Initial author: JINLIANG XU
// Email: jlxufly@gmail.com

mod admission;
mod config;
mod credential_revocation;
mod runtime_config;
use admission::{
    build_root_discovery_binding, create_infrastructure_admission_challenge,
    submit_infrastructure_admission_presentation, verify_business_binding,
    verify_discovery_sync_confirmation, AdmissionCoordinator, AdmissionMode,
    AdmissionRuntimeClient, AdmissionSession,
};
use config::*;

use anyhow::{anyhow, Result};
use axum::{
    extract::{DefaultBodyLimit, Path as AxumPath, Query, Request, State},
    http::{HeaderMap, HeaderValue, Method, StatusCode},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use bytes::Bytes;
use chrono::{DateTime, Utc};
use oan_bulletin::{Bulletin, BulletinEvent, BulletinEventCore, BulletinEventType};
use oan_core::{
    CapabilityTag, CapabilityTagTree, CryptoSuite, DidDocument, ResourceType, SubjectType,
    VerificationMethod,
};
use oan_credentials::{
    ed25519_public_key_multibase, sign_eddsa_jcs_credential,
    validate_infrastructure_authorization_credential,
    verify_eddsa_jcs_credential_with_did_document, CredentialGenerationRecord,
    CredentialGenerationStatus, CredentialIssuanceIntent, CredentialIssuanceIntentStatus,
    CredentialIssuanceLedger, CredentialProof, CredentialSchemaReference,
    CredentialStatusReference, InfrastructureAuthorizationCredentialSubject, OanIdentity,
    OanInfrastructureAuthorizationCredential, OAN_VC_CONTEXTS, VC_INFRASTRUCTURE_AUTHORIZATION,
    VC_INFRASTRUCTURE_AUTHORIZATION_STATUS, VC_ISSUER_AUTHORIZATION,
    VC_ISSUER_AUTHORIZATION_SCHEMA,
};
use oan_crypto::{
    build_data_integrity_proof, canonical_json_value, hash_json_with_suite, sign_bytes_multibase,
    signing_key_from_private_key_jwk, verify_bytes_multibase, verify_did_document_proof,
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

#[derive(Debug, Serialize)]
struct ErrorBody {
    error: String,
}

#[derive(Debug)]
struct ApiError {
    status: StatusCode,
    message: String,
}

impl ApiError {
    fn bad_request(message: impl Into<String>) -> Self {
        Self {
            status: StatusCode::BAD_REQUEST,
            message: message.into(),
        }
    }

    fn internal(error: impl Into<anyhow::Error>) -> Self {
        Self {
            status: StatusCode::INTERNAL_SERVER_ERROR,
            message: error.into().to_string(),
        }
    }

    fn forbidden(message: impl Into<String>) -> Self {
        Self {
            status: StatusCode::FORBIDDEN,
            message: message.into(),
        }
    }

    fn not_found(message: impl Into<String>) -> Self {
        Self {
            status: StatusCode::NOT_FOUND,
            message: message.into(),
        }
    }

    fn conflict(message: impl Into<String>) -> Self {
        Self {
            status: StatusCode::CONFLICT,
            message: message.into(),
        }
    }

    fn unavailable(message: impl Into<String>) -> Self {
        Self {
            status: StatusCode::SERVICE_UNAVAILABLE,
            message: message.into(),
        }
    }

    fn busy(message: impl Into<String>) -> Self {
        Self {
            status: StatusCode::SERVICE_UNAVAILABLE,
            message: message.into(),
        }
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (
            self.status,
            Json(ErrorBody {
                error: self.message,
            }),
        )
            .into_response()
    }
}

type ApiResult<T> = std::result::Result<Json<T>, ApiError>;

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
    let public_routes = Router::new()
        .route("/health", get(health))
        .route("/ready", get(ready))
        .route("/root/did", get(root_did_document))
        .route("/bulletin", get(bulletin))
        .route("/root/status", get(api_status))
        .route("/v1/credentials/status", get(api_credential_status))
        .route(
            "/credentials/{status_id}/status",
            get(api_credential_status_by_id),
        )
        .route("/root/registrars", get(api_registrars))
        .route("/root/registrars/{did}", get(api_registrar_detail))
        .route("/root/discovery-nodes", get(api_discovery_nodes))
        .route("/root/discovery-nodes/{did}", get(api_discovery_detail))
        .route("/root/identity-directory", get(api_identity_directory))
        .route(
            "/root/infrastructure/authorization-vcs/issue",
            post(issue_infrastructure_authorization_vc),
        )
        .route(
            "/root/infrastructure/admission/challenges",
            post(create_infrastructure_admission_challenge),
        )
        .route(
            "/root/infrastructure/admission/presentations",
            post(submit_infrastructure_admission_presentation).layer(DefaultBodyLimit::max(
                MAX_ADMISSION_PRESENTATION_BYTES as usize + 64 * 1024,
            )),
        )
        .route(
            oan_protocol::PATH_ROOT_CREDENTIAL_REVOCATIONS_PUBLISH,
            post(credential_revocation::publish_revocation),
        )
        .route(
            "/root/credential-revocations/{request_id}",
            get(credential_revocation::revocation_result),
        )
        .route("/root/resources/{did}", get(api_resource_detail))
        .route("/root/resources/{did}/versions", get(api_resource_versions))
        .route(
            "/root/resources/{did}/versions/{version}",
            get(api_resource_version_detail),
        )
        .route(
            "/root/internal/cdn-publication-jobs/mark-published",
            post(api_mark_cdn_publication_jobs_published),
        )
        .route(
            "/root/internal/cdn-publication-jobs/packages",
            post(api_cdn_publication_jobs_packages),
        )
        .route("/root/queues/cdn-publish", get(api_cdn_publish_queue))
        .route(
            "/root/queues/discovery-notify",
            get(api_discovery_notify_queue),
        )
        .route("/root/capability-tree", get(api_capability_tree))
        .route(
            "/root/capability-tree/validate-tags",
            post(api_validate_tags),
        )
        .route("/root/bulletin/events", get(api_bulletin_events))
        .route(
            "/root/bulletin/events/{sequence}",
            get(api_bulletin_event_detail),
        )
        .layer(build_cors_layer(&config.cors)?);

    let admin_routes = Router::new()
        .route("/root/registrars/authorize", post(authorize_registrar))
        .route("/root/discovery-nodes/authorize", post(authorize_discovery))
        .route(
            "/root/discovery-nodes/{did}/domains",
            post(update_discovery_domains),
        )
        .route("/root/nodes/{did}/revoke", post(revoke_node))
        .route(
            "/root/resources/verify-and-publish",
            post(verify_resource_and_publish_raw),
        );

    let app = Router::new()
        .merge(public_routes)
        .merge(admin_routes)
        .layer(middleware::from_fn_with_state(
            state.clone(),
            credential_write_fence,
        ))
        .with_state(state.clone());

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

fn admin_auth_config(state: &AppState) -> AdminAuthConfig {
    match state.config.security.admin.mode.as_str() {
        "signed-did" => {
            let trusted_admin_documents = state
                .config
                .security
                .admin
                .trusted_admin_dids
                .iter()
                .filter_map(|did| load_authorized_registrar_document(state, did).ok())
                .collect::<Vec<_>>();
            AdminAuthConfig {
                mode: AdminAuthMode::SignedDid {
                    trusted_admin_documents,
                    max_clock_skew_seconds: state.config.security.admin.max_clock_skew_seconds,
                    nonce_ttl_seconds: state.config.security.admin.nonce_ttl_seconds,
                    nonce_store_path: state.config.security.admin.nonce_store_file.clone(),
                    audience: state.root_did.clone(),
                },
            }
        }
        _ => AdminAuthConfig {
            mode: AdminAuthMode::StaticToken {
                tokens: state.config.security.admin.static_tokens.clone(),
            },
        },
    }
}

fn trusted_upstream_policy(state: &AppState, expected_path: &str) -> TrustedUpstreamPolicy {
    TrustedUpstreamPolicy {
        expected_purpose: PURPOSE_VERIFY_AND_PUBLISH.to_owned(),
        expected_method: "POST".to_owned(),
        expected_path: expected_path.to_owned(),
        expected_audience: state.root_did.clone(),
        max_clock_skew_seconds: state
            .config
            .security
            .trusted_upstream
            .max_clock_skew_seconds,
        nonce_ttl_seconds: state.config.security.trusted_upstream.nonce_ttl_seconds,
        nonce_store_path: state.config.paths.request_nonce_file.clone(),
    }
}

async fn verify_trusted_upstream_envelope<T: Serialize>(
    state: &AppState,
    envelope: &oan_protocol::SignedRequestEnvelope,
    payload: &T,
    signer_did: &str,
    signer_document: &DidDocument,
    policy: &TrustedUpstreamPolicy,
) -> std::result::Result<TrustedUpstreamContext, SecurityError> {
    let now = Utc::now();
    validate_signed_request_envelope_before_nonce(envelope, policy, now)?;
    state
        .request_nonce_store
        .claim(
            &envelope.request_nonce,
            envelope.request_timestamp,
            now,
            policy.nonce_ttl_seconds,
        )
        .await?;
    verify_signed_request_envelope_after_nonce(envelope, payload, signer_did, signer_document)
}

fn require_admin(
    headers: &HeaderMap,
    state: &AppState,
) -> std::result::Result<AdminPrincipal, ApiError> {
    let config = admin_auth_config(state);
    let token = headers
        .get("authorization")
        .and_then(|value| value.to_str().ok())
        .and_then(|value| bearer_token_from_header(Some(value)));
    verify_admin_token(token, &config).map_err(|err| ApiError {
        status: StatusCode::UNAUTHORIZED,
        message: err.to_string(),
    })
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

fn spawn_root_background_workers(state: AppState) {
    let discovery_state = state.clone();
    tokio::spawn(async move {
        root_discovery_worker_loop(discovery_state).await;
    });
    if (state.sqlite.is_some() || state.postgres.is_some()) && state.config.debug.export_snapshots {
        tokio::spawn(async move {
            root_debug_export_loop(state).await;
        });
    }
}

fn spawn_request_nonce_cleanup(state: AppState) {
    tokio::spawn(async move {
        let mut delay = request_nonce_cleanup_delay(0);
        loop {
            sleep(delay).await;
            match state
                .request_nonce_store
                .cleanup_expired(Utc::now(), ROOT_REQUEST_NONCE_CLEANUP_BATCH)
                .await
            {
                Ok(deleted) => delay = request_nonce_cleanup_delay(deleted),
                Err(err) => {
                    eprintln!("request nonce cleanup failed: {err}");
                    delay = request_nonce_cleanup_delay(0);
                }
            }
        }
    });
}

fn request_nonce_cleanup_delay(deleted: u64) -> TokioDuration {
    if deleted == ROOT_REQUEST_NONCE_CLEANUP_BATCH as u64 {
        TokioDuration::from_secs(ROOT_REQUEST_NONCE_CLEANUP_BACKLOG_INTERVAL_SECONDS)
    } else {
        TokioDuration::from_secs(ROOT_REQUEST_NONCE_CLEANUP_INTERVAL_SECONDS)
    }
}

fn spawn_cdn_outbox_relay(state: AppState) {
    tokio::spawn(async move {
        root_cdn_outbox_relay_loop(state).await;
    });
}

fn spawn_trust_indexer_watcher(state: AppState) {
    tokio::spawn(async move {
        let interval_ms = state
            .config
            .security
            .trust_indexer
            .poll_interval_ms
            .max(500);
        loop {
            if let Err(err) = reconcile_governance_state(&state).await {
                eprintln!("trust indexer reconciliation failed: {err}");
            }
            sleep(TokioDuration::from_millis(interval_ms)).await;
        }
    });
}

async fn root_cdn_outbox_relay_loop(state: AppState) {
    let interval_ms = state.config.security.workers.cdn_interval_ms.max(100);
    loop {
        let _ = consume_pending_worker_signal_trigger(&state, true);
        let cycle = match run_cdn_outbox_relay_cycle(&state).await {
            Ok(result) => Some(result),
            Err(err) => {
                eprintln!("root cdn outbox relay cycle failed: {err}");
                None
            }
        };
        let made_progress = cycle.as_ref().map(cdn_cycle_made_progress).unwrap_or(false);
        let should_continue_immediately = cycle
            .as_ref()
            .map(cdn_cycle_should_continue_immediately)
            .unwrap_or(false);
        if should_continue_immediately {
            tokio::task::yield_now().await;
            continue;
        }
        if made_progress {
            continue;
        }
        record_worker_noop_cycle(&state, true);
        tokio::select! {
            _ = state.cdn_worker_notify.notified() => {
                record_worker_trigger(&state, true, WorkerTriggerType::Event);
                if let Some(delay_ms) = take_worker_event_delay_ms(&state, true) {
                    record_worker_event_delay(&state, true, delay_ms);
                }
            }
            _ = sleep(TokioDuration::from_millis(interval_ms)) => {
                record_worker_trigger(&state, true, WorkerTriggerType::Timer);
            }
        }
    }
}

async fn root_discovery_worker_loop(state: AppState) {
    let interval_ms = state.config.security.workers.discovery_interval_ms.max(100);
    loop {
        let _ = consume_pending_worker_signal_trigger(&state, false);
        let cycle = match run_discovery_notify_cycle(&state).await {
            Ok(result) => Some(result),
            Err(err) => {
                eprintln!("root discovery worker cycle failed: {err}");
                None
            }
        };
        let made_progress = cycle
            .as_ref()
            .map(discovery_cycle_made_progress)
            .unwrap_or(false);
        let should_continue_immediately = cycle
            .as_ref()
            .map(discovery_cycle_should_continue_immediately)
            .unwrap_or(false);
        if should_continue_immediately {
            tokio::task::yield_now().await;
            continue;
        }
        if made_progress {
            continue;
        }
        record_worker_noop_cycle(&state, false);
        tokio::select! {
            _ = state.discovery_worker_notify.notified() => {
                record_worker_trigger(&state, false, WorkerTriggerType::Event);
                if let Some(delay_ms) = take_worker_event_delay_ms(&state, false) {
                    record_worker_event_delay(&state, false, delay_ms);
                }
            }
            _ = sleep(TokioDuration::from_millis(interval_ms)) => {
                record_worker_trigger(&state, false, WorkerTriggerType::Timer);
            }
        }
    }
}

async fn root_debug_export_loop(state: AppState) {
    loop {
        if let Err(err) = export_root_debug_snapshot(&state).await {
            eprintln!("root debug export failed: {err}");
        }
        sleep(TokioDuration::from_millis(
            state.config.debug.export_interval_ms.max(100),
        ))
        .await;
    }
}

async fn reconcile_governance_state(state: &AppState) -> Result<()> {
    if !state.config.security.trust_indexer.enabled {
        return Ok(());
    }
    let issuer_lease = acquire_credential_issuer_lease(state).await?;
    assert_credential_issuer_lease(state, issuer_lease.as_ref()).await?;
    let authorization_state = current_authorization_state(state);

    for (subject_type, dids) in [
        (
            GovernanceSubjectType::Registrar,
            authorization_state
                .registrars
                .keys()
                .cloned()
                .collect::<Vec<_>>(),
        ),
        (
            GovernanceSubjectType::Discovery,
            authorization_state
                .discovery_nodes
                .keys()
                .cloned()
                .collect::<Vec<_>>(),
        ),
        (
            GovernanceSubjectType::VcIssuer,
            authorization_state
                .vc_issuers
                .keys()
                .cloned()
                .collect::<Vec<_>>(),
        ),
    ] {
        for did in dids {
            match ensure_governance_active(state, subject_type, &did).await {
                Ok(_) => match fetch_governance_subject_record(state, subject_type, &did).await {
                    Ok(subject) if governance_subject_is_active(&subject) => {
                        if let Err(error) =
                            sync_governance_subject(state, subject_type, &did, &subject).await
                        {
                            eprintln!(
                                "failed to synchronize governance projection for {} {}: {error:#}",
                                subject_type.label(),
                                did
                            );
                        }
                    }
                    Ok(subject) => {
                        mark_local_governance_inactive(
                            state,
                            subject_type,
                            &did,
                            &format!(
                                "governance_inactive:{}",
                                if subject.status_label.is_empty() {
                                    "not_active"
                                } else {
                                    subject.status_label.as_str()
                                }
                            ),
                        )?;
                    }
                    Err(reason) => {
                        // Preserve the existing fail-open behavior: an unavailable or
                        // incomplete indexer must not overwrite a known-good local state.
                        eprintln!(
                            "skip governance projection refresh for {} {}: {}",
                            subject_type.label(),
                            did,
                            reason
                        );
                    }
                },
                Err(reason) => {
                    mark_local_governance_inactive(state, subject_type, &did, &reason)?;
                }
            }
        }
    }
    Ok(())
}

async fn sync_governance_subject(
    state: &AppState,
    subject_type: GovernanceSubjectType,
    did: &str,
    subject: &GovernanceSubjectRecord,
) -> Result<()> {
    if subject.subject_type != subject_type.code() {
        return Err(anyhow!("governance_subject_type_mismatch"));
    }
    if subject.subject_did != did {
        return Err(anyhow!("governance_subject_did_mismatch"));
    }
    if !governance_subject_is_active(subject) {
        return Err(anyhow!("governance_subject_not_active"));
    }
    let projection_without_time = GovernanceProjection {
        subject_type: subject.subject_type,
        subject_type_label: subject.subject_type_label.clone(),
        status: subject.status,
        status_label: subject.status_label.clone(),
        authorized_domains: subject.authorized_domains.clone(),
        policy_hash: subject.policy_hash.clone(),
        metadata_hash: subject.metadata_hash.clone(),
        effective_from_ms: subject.effective_from_ms,
        expires_at_ms: subject.expires_at_ms,
        version: subject.version,
        updated_at_ms: subject.updated_at_ms,
        last_sequence: subject.last_sequence,
        last_event_digest: subject.last_event_digest.clone(),
        synchronized_at: Utc::now(),
    };
    let projection_key = format!("{}:{}", subject_type.code(), did);
    let mut authorization_state = current_authorization_state(state);
    let previous_projection = authorization_state
        .governance_projections
        .get(&projection_key)
        .cloned();
    let projection_changed = previous_projection
        .as_ref()
        .map(|previous| {
            previous.subject_type != projection_without_time.subject_type
                || previous.subject_type_label != projection_without_time.subject_type_label
                || previous.status != projection_without_time.status
                || previous.status_label != projection_without_time.status_label
                || previous.authorized_domains != projection_without_time.authorized_domains
                || previous.policy_hash != projection_without_time.policy_hash
                || previous.metadata_hash != projection_without_time.metadata_hash
                || previous.effective_from_ms != projection_without_time.effective_from_ms
                || previous.expires_at_ms != projection_without_time.expires_at_ms
                || previous.version != projection_without_time.version
                || previous.updated_at_ms != projection_without_time.updated_at_ms
                || previous.last_sequence != projection_without_time.last_sequence
                || previous.last_event_digest != projection_without_time.last_event_digest
        })
        .unwrap_or(true);
    let mut changed = projection_changed;
    if !root_authorization_vc_is_valid(state, subject_type, did, subject).await {
        changed = true;
    }
    let effective_domains = if matches!(
        subject_type,
        GovernanceSubjectType::Registrar | GovernanceSubjectType::Discovery
    ) {
        validate_authorized_domain_list(&subject.authorized_domains)
            .map_err(|error| anyhow!("invalid governed authorized domains: {error}"))?;
        subject.authorized_domains.clone()
    } else {
        Vec::new()
    };

    match subject_type {
        GovernanceSubjectType::Registrar => {
            if let Some(entry) = authorization_state.registrars.get_mut(did) {
                if entry.status == "governance_inactive" {
                    entry.status = "active".to_owned();
                    changed = true;
                }
                if entry.authorized_domains != effective_domains {
                    entry.authorized_domains = effective_domains.clone();
                    changed = true;
                }
                if changed {
                    entry.updated_at = Utc::now();
                }
            }
        }
        GovernanceSubjectType::Discovery => {
            if let Some(entry) = authorization_state.discovery_nodes.get_mut(did) {
                if entry.status == "governance_inactive" {
                    entry.status = "active".to_owned();
                    changed = true;
                }
                if entry.authorized_domains != effective_domains {
                    entry.authorized_domains = effective_domains.clone();
                    changed = true;
                }
                if changed {
                    entry.updated_at = Utc::now();
                }
            }
        }
        GovernanceSubjectType::VcIssuer => {
            if let Some(entry) = authorization_state.vc_issuers.get_mut(did) {
                if entry.status == "governance_inactive" {
                    entry.status = "active".to_owned();
                    changed = true;
                }
                if changed {
                    entry.updated_at = Utc::now();
                }
            }
        }
    }
    if changed {
        let issuer_lease = acquire_credential_issuer_lease(state).await?;
        assert_credential_issuer_lease(state, issuer_lease.as_ref()).await?;
        persist_authorization_state(state, authorization_state)?;
        if subject_type == GovernanceSubjectType::Discovery
            && (state.sqlite.is_some() || state.postgres.is_some())
        {
            sync_discovery_target_state(state, did, "active")?;
        }
        refresh_root_authorization_vc(state, subject_type, did, subject).await?;
        let mut authorization_state = current_authorization_state(state);
        authorization_state
            .governance_projections
            .insert(projection_key, projection_without_time);
        persist_authorization_state(state, authorization_state)?;
    }
    Ok(())
}

fn governance_subject_is_active(subject: &GovernanceSubjectRecord) -> bool {
    match subject.status_label.as_str() {
        "" | "active" => subject.status == 1,
        _ => false,
    }
}

async fn refresh_root_authorization_vc(
    state: &AppState,
    subject_type: GovernanceSubjectType,
    did: &str,
    subject: &GovernanceSubjectRecord,
) -> Result<()> {
    let authorization_state = current_authorization_state(state);
    let (snapshot, endpoint) = match subject_type {
        GovernanceSubjectType::Registrar => authorization_state
            .registrars
            .get(did)
            .and_then(|entry| entry.did_document_snapshot.as_ref())
            .map(|document| (document, "OANRegistrarService")),
        GovernanceSubjectType::Discovery => authorization_state
            .discovery_nodes
            .get(did)
            .and_then(|entry| entry.did_document_snapshot.as_ref())
            .map(|document| (document, "OANDiscoveryService")),
        GovernanceSubjectType::VcIssuer => authorization_state
            .vc_issuers
            .get(did)
            .and_then(|entry| entry.did_document_snapshot.as_ref())
            .map(|document| (document, "OANVcIssuerService")),
    }
    .ok_or_else(|| anyhow!("governance_subject_snapshot_missing:{did}"))?;
    let endpoint = snapshot
        .service
        .iter()
        .find(|service| service.service_type == endpoint)
        .map(|service| service.service_endpoint.clone());
    let vc_issuer_policy = if subject_type == GovernanceSubjectType::VcIssuer {
        let entry = authorization_state
            .vc_issuers
            .get(did)
            .ok_or_else(|| anyhow!("governance_subject_snapshot_missing:{did}"))?;
        Some(VcIssuerAuthorizationPolicy {
            authorized_credential_types: entry.authorized_credential_types.clone(),
            credential_status_endpoint: entry
                .credential_status_endpoint
                .clone()
                .ok_or_else(|| anyhow!("vc_issuer_status_endpoint_missing:{did}"))?,
        })
    } else {
        None
    };
    validate_infrastructure_did_prefix(&state.root_did, subject_type, did)
        .map_err(|error| anyhow!("governance_snapshot_invalid:{error}"))?;
    validate_infrastructure_suffix_prefix_unique(state, subject_type, did)
        .map_err(|error| anyhow!("governance_snapshot_invalid:{error}"))?;
    if snapshot.id != did {
        return Err(anyhow!(
            "governance_snapshot_invalid:did_document_subject_mismatch"
        ));
    }
    let metadata = snapshot
        .oan_metadata
        .as_ref()
        .ok_or_else(|| anyhow!("governance_snapshot_invalid:missing_oan_metadata"))?;
    let expected_resource_type = match subject_type {
        GovernanceSubjectType::Registrar => ResourceType::RegistrarNode,
        GovernanceSubjectType::Discovery => ResourceType::DiscoveryNode,
        GovernanceSubjectType::VcIssuer => ResourceType::VcIssuerNode,
    };
    if metadata.subject_type != SubjectType::InfrastructureNode
        || metadata.resource_type != expected_resource_type
    {
        return Err(anyhow!("governance_snapshot_invalid:role_mismatch"));
    }
    let stable_hash = normalize_hash_claim(&subject.metadata_hash)
        .map_err(|error| anyhow!("governance_subject_metadata_hash_invalid:{did}:{error}"))?;
    let payload = InfrastructureAuthorizationVcIssuePayload {
        subject_did: did.to_owned(),
        role: subject_type.label().to_owned(),
        did_document: snapshot.clone(),
        did_document_stable_hash: stable_hash.clone(),
        authorized_domains: if matches!(
            subject_type,
            GovernanceSubjectType::Registrar | GovernanceSubjectType::Discovery
        ) {
            subject.authorized_domains.clone()
        } else {
            Vec::new()
        },
        endpoint,
        vc_issuer_policy,
        issuance: root_issue_control(state, did),
    };
    validate_governance_subject_binding(subject_type, &payload, &stable_hash, subject)
        .map_err(|error| anyhow!("governance_subject_binding_invalid:{did}:{error}"))?;
    let issuer_lease = acquire_credential_issuer_lease(state).await?;
    issue_root_authorization_credential(
        state,
        subject_type,
        &payload,
        &stable_hash,
        issuer_lease.as_ref(),
    )
    .await?;
    Ok(())
}

fn root_authorization_vc_path(did: &str) -> String {
    format!(
        "root-authorization-vcs/{}.json",
        did_to_file_name(did).trim_end_matches(".json")
    )
}

fn root_issue_control(state: &AppState, did: &str) -> CredentialIssueControl {
    let current_credential_id = current_authorization_state(state)
        .credential_issuance
        .get(did)
        .and_then(|issuance| issuance.ledger.current_credential_id.clone())
        .or_else(|| {
            state
                .data
                .read::<Value>(root_authorization_vc_path(did))
                .ok()
                .and_then(|credential| {
                    oan_credentials::validate_current_credential_structure(&credential)
                        .ok()
                        .and_then(|_| {
                            credential
                                .get("id")
                                .and_then(Value::as_str)
                                .map(str::to_owned)
                        })
                })
        });
    CredentialIssueControl {
        operation: if current_credential_id.is_some() {
            CredentialIssueOperation::Reissue
        } else {
            CredentialIssueOperation::InitialIssue
        },
        current_credential_id,
        idempotency_key: request_id("root-credential-issue"),
    }
}

async fn root_authorization_vc_is_valid(
    state: &AppState,
    subject_type: GovernanceSubjectType,
    did: &str,
    subject: &GovernanceSubjectRecord,
) -> bool {
    let credential: OanInfrastructureAuthorizationCredential =
        match state.data.read(root_authorization_vc_path(did)) {
            Ok(value) => value,
            Err(_) => return false,
        };
    let expected_role = subject_type.label();
    let expected_resource_type = format!("{expected_role}_node");
    let expected_domains: &[String] = if matches!(
        subject_type,
        GovernanceSubjectType::Registrar | GovernanceSubjectType::Discovery
    ) {
        &subject.authorized_domains
    } else {
        &[]
    };
    let Ok(root_document) = state.data.read::<DidDocument>("did-document.json") else {
        return false;
    };
    let credential_value = serde_json::to_value(&credential).unwrap_or_default();
    credential.issuer == state.root_did
        && credential.credential_subject.id == did
        && credential.credential_subject.role == expected_role
        && credential.credential_subject.resource_type == expected_resource_type
        && credential.credential_subject.authorized_domains == *expected_domains
        && credential.credential_subject.did_document_hash
            == normalize_chain_metadata_hash(&subject.metadata_hash)
        && validate_infrastructure_authorization_credential(&credential).is_ok()
        && verify_eddsa_jcs_credential_with_did_document(&credential_value, &root_document).is_ok()
}

fn credential_signing_method(state: &AppState) -> Result<String> {
    let document: DidDocument = state.data.read("did-document.json")?;
    let expected_multibase = ed25519_public_key_multibase(&state.signing_key.verifying_key())?;
    document
        .verification_method
        .iter()
        .find(|method| {
            method.method_type == "Multikey"
                && method.controller == state.root_did
                && method.public_key_jwk.is_none()
                && method.public_key_multibase.as_deref() == Some(expected_multibase.as_str())
                && document
                    .assertion_method
                    .iter()
                    .any(|method_id| method_id == &method.id)
        })
        .map(|method| method.id.clone())
        .ok_or_else(|| anyhow!("root_credential_multikey_missing"))
}

async fn ensure_governance_active(
    state: &AppState,
    subject_type: GovernanceSubjectType,
    did: &str,
) -> std::result::Result<GovernanceDecision, String> {
    if !state.config.security.trust_indexer.enabled {
        return Ok(GovernanceDecision {
            governance_active: true,
            authorized: true,
            reason: "trust_indexer_disabled".to_owned(),
            subject_type: subject_type.label().to_owned(),
            subject_type_code: subject_type.code(),
            subject_did: did.to_owned(),
            status: Some("not_checked".to_owned()),
        });
    }
    let endpoint = state
        .config
        .security
        .trust_indexer
        .endpoint
        .as_deref()
        .ok_or_else(|| "trust_indexer_endpoint_missing".to_owned())?
        .trim_end_matches('/')
        .to_owned();
    let encoded_did = url::form_urlencoded::byte_serialize(did.as_bytes()).collect::<String>();
    let url = format!(
        "{endpoint}/v1/subjects/{}/{encoded_did}/governance-active",
        subject_type.code()
    );
    let response = match state.trust_indexer_client.get(url).send().await {
        Ok(response) => response,
        Err(err) => {
            return governance_unavailable_decision(state, subject_type, did, err.to_string());
        }
    };
    if !response.status().is_success() {
        return governance_unavailable_decision(
            state,
            subject_type,
            did,
            format!("trust_indexer_status_{}", response.status().as_u16()),
        );
    }
    let decision = match response.json::<GovernanceDecision>().await {
        Ok(decision) => decision,
        Err(err) => {
            return governance_unavailable_decision(state, subject_type, did, err.to_string());
        }
    };
    if decision.governance_active {
        Ok(decision)
    } else {
        Err(format!(
            "governance_inactive:{}",
            if decision.reason.is_empty() {
                "not_active"
            } else {
                decision.reason.as_str()
            }
        ))
    }
}

async fn fetch_governance_subject_record(
    state: &AppState,
    subject_type: GovernanceSubjectType,
    did: &str,
) -> std::result::Result<GovernanceSubjectRecord, String> {
    if !state.config.security.trust_indexer.enabled {
        return Ok(GovernanceSubjectRecord {
            subject_type: subject_type.code(),
            subject_type_label: subject_type.label().to_owned(),
            subject_did: did.to_owned(),
            status: 1,
            status_label: "active".to_owned(),
            authorized_domains: Vec::new(),
            policy_hash: String::new(),
            metadata_hash: String::new(),
            effective_from_ms: 0,
            expires_at_ms: 0,
            version: 0,
            updated_at_ms: 0,
            last_sequence: 0,
            last_event_digest: String::new(),
        });
    }
    let endpoint = state
        .config
        .security
        .trust_indexer
        .endpoint
        .as_deref()
        .ok_or_else(|| "trust_indexer_endpoint_missing".to_owned())?
        .trim_end_matches('/')
        .to_owned();
    let encoded_did = url::form_urlencoded::byte_serialize(did.as_bytes()).collect::<String>();
    let url = format!(
        "{endpoint}/v1/subjects/{}/{encoded_did}",
        subject_type.code()
    );
    let response = state
        .trust_indexer_client
        .get(url)
        .send()
        .await
        .map_err(|err| format!("trust_indexer_subject_unavailable:{err}"))?;
    if !response.status().is_success() {
        return Err(format!(
            "trust_indexer_subject_status_{}",
            response.status().as_u16()
        ));
    }
    response
        .json::<GovernanceSubjectRecord>()
        .await
        .map_err(|err| format!("trust_indexer_subject_decode_failed:{err}"))
}

async fn fetch_trust_indexer_status(
    state: &AppState,
) -> std::result::Result<TrustIndexerStatus, String> {
    if !state.config.security.trust_indexer.enabled {
        return Ok(TrustIndexerStatus::default());
    }
    let endpoint = state
        .config
        .security
        .trust_indexer
        .endpoint
        .as_deref()
        .ok_or_else(|| "trust_indexer_endpoint_missing".to_owned())?
        .trim_end_matches('/')
        .to_owned();
    let url = format!("{endpoint}/v1/status");
    let response = state
        .trust_indexer_client
        .get(url)
        .send()
        .await
        .map_err(|err| format!("trust_indexer_status_unavailable:{err}"))?;
    if !response.status().is_success() {
        return Err(format!(
            "trust_indexer_status_status_{}",
            response.status().as_u16()
        ));
    }
    let status = response
        .json::<TrustIndexerStatus>()
        .await
        .map_err(|err| format!("trust_indexer_status_decode_failed:{err}"))?;
    if status.sequence_gap_detected || status.digest_gap_detected {
        return Err("trust_indexer_status_not_healthy".to_owned());
    }
    Ok(status)
}

fn validate_governance_subject_binding(
    subject_type: GovernanceSubjectType,
    payload: &InfrastructureAuthorizationVcIssuePayload,
    did_document_stable_hash: &str,
    subject: &GovernanceSubjectRecord,
) -> std::result::Result<(), String> {
    if subject.subject_type != subject_type.code() {
        return Err("governance_subject_type_mismatch".to_owned());
    }
    if subject.subject_did != payload.subject_did {
        return Err("governance_subject_did_mismatch".to_owned());
    }
    if subject.status_label != "active" && subject.status != 1 {
        return Err(format!(
            "governance_subject_not_active:{}",
            subject.status_label
        ));
    }
    let chain_hash = normalize_chain_metadata_hash(&subject.metadata_hash);
    if chain_hash.is_empty() {
        return Err("governance_subject_metadata_hash_missing".to_owned());
    }
    if chain_hash != did_document_stable_hash {
        return Err("governance_subject_metadata_hash_mismatch".to_owned());
    }
    if matches!(
        subject_type,
        GovernanceSubjectType::Registrar | GovernanceSubjectType::Discovery
    ) {
        let mut payload_domains = payload.authorized_domains.clone();
        let mut chain_domains = subject.authorized_domains.clone();
        payload_domains.sort();
        chain_domains.sort();
        if payload_domains != chain_domains {
            return Err("governance_authorized_domains_mismatch".to_owned());
        }
    }
    if subject_type == GovernanceSubjectType::VcIssuer {
        let policy = payload
            .vc_issuer_policy
            .as_ref()
            .ok_or_else(|| "vc_issuer_policy_required".to_owned())?;
        validate_vc_issuer_policy(policy)?;
        let policy_hash = format!(
            "sha256:{}",
            hash_json_with_suite(CryptoSuite::Ed25519Sha256, policy)
                .map_err(|_| "vc_issuer_policy_hash_failed".to_owned())?
        );
        if normalize_chain_metadata_hash(&subject.policy_hash) != policy_hash {
            return Err("governance_vc_issuer_policy_hash_mismatch".to_owned());
        }
    } else if payload.vc_issuer_policy.is_some() {
        return Err("vc_issuer_policy_forbidden".to_owned());
    }
    Ok(())
}

fn validate_vc_issuer_policy(
    policy: &VcIssuerAuthorizationPolicy,
) -> std::result::Result<(), String> {
    if policy.authorized_credential_types.is_empty()
        || policy.authorized_credential_types.len() > 64
        || policy
            .authorized_credential_types
            .iter()
            .any(|value| value.trim().is_empty() || value != value.trim() || value.len() > 256)
        || policy
            .authorized_credential_types
            .windows(2)
            .any(|pair| pair[0] >= pair[1])
    {
        return Err("vc_issuer_authorized_credential_types_invalid".to_owned());
    }
    let endpoint = reqwest::Url::parse(&policy.credential_status_endpoint)
        .map_err(|_| "vc_issuer_status_endpoint_invalid".to_owned())?;
    if endpoint.scheme() != "https"
        || endpoint.host_str().is_none()
        || !endpoint.username().is_empty()
        || endpoint.password().is_some()
        || endpoint.query().is_some()
        || endpoint.fragment().is_some()
        || endpoint.as_str() != policy.credential_status_endpoint
    {
        return Err("vc_issuer_status_endpoint_invalid".to_owned());
    }
    Ok(())
}

fn governance_unavailable_decision(
    state: &AppState,
    subject_type: GovernanceSubjectType,
    did: &str,
    detail: String,
) -> std::result::Result<GovernanceDecision, String> {
    match state.config.security.trust_indexer.fail_mode.as_str() {
        "open" | "fail-open" => Ok(GovernanceDecision {
            governance_active: true,
            authorized: true,
            reason: format!("trust_indexer_unavailable_fail_open:{detail}"),
            subject_type: subject_type.label().to_owned(),
            subject_type_code: subject_type.code(),
            subject_did: did.to_owned(),
            status: Some("unknown".to_owned()),
        }),
        _ => Err(format!("trust_indexer_unavailable:{detail}")),
    }
}

fn mark_local_governance_inactive(
    state: &AppState,
    subject_type: GovernanceSubjectType,
    did: &str,
    reason: &str,
) -> Result<()> {
    if reason.starts_with("trust_indexer_unavailable") {
        eprintln!(
            "skip marking {} {} as governance_inactive because Trust Indexer is unavailable: {}",
            subject_type.label(),
            did,
            reason
        );
        return Ok(());
    }
    let mut authorization_state = current_authorization_state(state);
    match subject_type {
        GovernanceSubjectType::Registrar => {
            if let Some(entry) = authorization_state.registrars.get_mut(did) {
                if entry.status == "active" {
                    entry.status = "governance_inactive".to_owned();
                    entry.updated_at = Utc::now();
                }
            }
        }
        GovernanceSubjectType::Discovery => {
            if let Some(entry) = authorization_state.discovery_nodes.get_mut(did) {
                if entry.status == "active" {
                    entry.status = "governance_inactive".to_owned();
                    entry.updated_at = Utc::now();
                }
            }
            if state.sqlite.is_some() || state.postgres.is_some() {
                sync_discovery_target_state(state, did, "governance_inactive")?;
            }
        }
        GovernanceSubjectType::VcIssuer => {
            if let Some(entry) = authorization_state.vc_issuers.get_mut(did) {
                if entry.status == "active" {
                    entry.status = "governance_inactive".to_owned();
                    entry.updated_at = Utc::now();
                }
            }
        }
    }
    if reason == "governance_inactive:revoked" {
        credential_revocation::record_root_authorization_revocation(
            state,
            &mut authorization_state,
            did,
        )?;
    }
    persist_authorization_state(state, authorization_state)?;
    eprintln!(
        "marked {} {} as governance_inactive: {}",
        subject_type.label(),
        did,
        reason
    );
    Ok(())
}

async fn ensure_sqlite_column(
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

async fn initialize_root_sqlite(sqlite: &SqliteJsonStore) -> Result<()> {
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

async fn initialize_controller_continuity_sqlite(sqlite: &SqliteJsonStore) -> Result<()> {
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

async fn initialize_controller_continuity_postgres(postgres: &PostgresJsonStore) -> Result<()> {
    run_controller_continuity_postgres(postgres, None)
        .await
        .map(|_| ())
}

async fn run_controller_continuity_postgres(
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

async fn initialize_root_postgres(postgres: &PostgresJsonStore) -> Result<()> {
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

async fn bootstrap_root_bulletin_from_json(state: &AppState) -> Result<()> {
    repository::bootstrap_root_bulletin_from_json_impl(state).await
}

async fn health(State(state): State<AppState>) -> Json<HealthResponse> {
    Json(HealthResponse {
        status: "ok".to_owned(),
        node_type: "root".to_owned(),
        did: Some(state.root_did),
    })
}

async fn ready(State(state): State<AppState>) -> Response {
    let issuer_ready = match &state.credential_issuer {
        Some(runtime) => runtime.acquire(Utc::now().timestamp_millis()).await.is_ok(),
        None => true,
    };
    let status = if issuer_ready {
        StatusCode::OK
    } else {
        StatusCode::SERVICE_UNAVAILABLE
    };
    (
        status,
        Json(json!({
            "status": if issuer_ready { "ready" } else { "not_ready" },
            "credentialIssuerReady": issuer_ready,
        })),
    )
        .into_response()
}

async fn acquire_credential_issuer_lease(
    state: &AppState,
) -> Result<Option<CredentialIssuerLease>> {
    match &state.credential_issuer {
        Some(runtime) => runtime
            .acquire(Utc::now().timestamp_millis())
            .await
            .map(Some)
            .map_err(Into::into),
        None => Ok(None),
    }
}

async fn assert_credential_issuer_lease(
    state: &AppState,
    lease: Option<&CredentialIssuerLease>,
) -> Result<()> {
    match (&state.credential_issuer, lease) {
        (Some(runtime), Some(lease)) => runtime
            .assert_current(lease, Utc::now().timestamp_millis())
            .await
            .map_err(Into::into),
        (None, None) => Ok(()),
        _ => Err(anyhow!("credential_issuer_lease_missing")),
    }
}

async fn credential_write_fence(
    State(state): State<AppState>,
    request: Request,
    next: Next,
) -> Response {
    if matches!(
        *request.method(),
        Method::GET | Method::HEAD | Method::OPTIONS
    ) || state.credential_issuer.is_none()
    {
        return next.run(request).await;
    }
    match acquire_credential_issuer_lease(&state).await {
        Ok(_) => next.run(request).await,
        Err(_) => ApiError::unavailable("credential_writer_not_ready").into_response(),
    }
}

fn block_on_sqlite<F, T>(future: F) -> Result<T>
where
    F: std::future::Future<Output = Result<T>> + Send,
    T: Send,
{
    if let Ok(handle) = tokio::runtime::Handle::try_current() {
        tokio::task::block_in_place(|| handle.block_on(future))
    } else {
        let runtime = tokio::runtime::Runtime::new()?;
        runtime.block_on(future)
    }
}

async fn root_did_document(State(state): State<AppState>) -> ApiResult<DidDocument> {
    state
        .data
        .read("did-document.json")
        .map(Json)
        .map_err(ApiError::internal)
}

async fn bulletin(State(state): State<AppState>) -> ApiResult<Bulletin> {
    read_bulletin(&state).map(Json).map_err(ApiError::internal)
}


async fn verify_resource_and_publish_raw(
    State(state): State<AppState>,
    Json(payload): Json<Value>,
) -> ApiResult<Value> {
    let raw_did_document = payload
        .get("didDocumentRaw")
        .cloned()
        .or_else(|| payload.pointer("/submission/didDocument").cloned())
        .ok_or_else(|| ApiError::bad_request("did_document_missing"))?;
    let verified_did_document = verify_resource_did_document_for_wire(raw_did_document).await?;
    let request: ResourceVerifyAndPublishRequest = serde_json::from_value(payload)
        .map_err(|error| ApiError::bad_request(error.to_string()))?;
    verify_resource_and_publish_with_raw_document(state, request, verified_did_document).await
}

async fn verify_resource_did_document_for_wire(
    raw_did_document: Value,
) -> std::result::Result<VerifiedWireDidDocument, ApiError> {
    verify_did_document_proof_compatible_value_isolated(raw_did_document)
        .await
        .map_err(|error| ApiError::bad_request(error.to_string()))
}

fn verify_did_document_for_wire_blocking(
    raw_did_document: Value,
) -> std::result::Result<(), ApiError> {
    match verify_did_document_proof_standard_value_blocking(raw_did_document.clone()) {
        Ok(()) => Ok(()),
        Err(standard_error) => {
            let did_document: DidDocument = serde_json::from_value(raw_did_document)
                .map_err(|error| ApiError::bad_request(error.to_string()))?;
            verify_did_document_proof(&did_document).map_err(|fallback_error| {
                ApiError::bad_request(format!(
                    "did_document_proof_invalid: {standard_error}; fallback: {fallback_error}"
                ))
            })
        }
    }
}

async fn verify_resource_and_publish_with_raw_document(
    state: AppState,
    request: ResourceVerifyAndPublishRequest,
    verified_did_document: VerifiedWireDidDocument,
) -> ApiResult<Value> {
    ensure_controller_continuity_ready(&state)
        .await
        .map_err(ApiError::busy)?;
    let raw_did_document = verified_did_document.into_value();
    let admission_started = Instant::now();
    let _admission_permit = tokio::time::timeout(
        TokioDuration::from_secs(state.config.security.workers.http_timeout_seconds.max(1)),
        state.admission_semaphore.clone().acquire_owned(),
    )
    .await
    .map_err(|_| {
        record_admission_busy(&state, admission_started.elapsed().as_millis());
        ApiError::busy("root_admission_busy")
    })?
    .map_err(ApiError::internal)?;
    record_admission_accepted(&state, admission_started.elapsed().as_millis());
    verify_resource_request_with_nonce_store(&state, &request)
        .await
        .map_err(ApiError::bad_request)?;
    ensure_governance_active(
        &state,
        GovernanceSubjectType::Registrar,
        &request.registrar_did,
    )
    .await
    .map_err(ApiError::forbidden)?;
    let registrar_entry = load_authorized_registrar_entry(&state, &request.registrar_did)
        .map_err(ApiError::forbidden)?;

    let mut metadata = build_resource_metadata(&request.submission)
        .map_err(|err| ApiError::bad_request(err.to_string()))?;
    validate_resource_authorized_domains(
        &metadata.authorized_domains,
        &registrar_entry.authorized_domains,
    )
    .map_err(ApiError::bad_request)?;
    let root_suite = state.signing_key.crypto_suite();
    let did_document_hash =
        hash_json_with_suite(root_suite.clone(), &request.submission.did_document)
            .map(|hash| format_hash(&request.submission.hash_algorithm, &hash))
            .map_err(ApiError::internal)?;
    metadata.metadata_hash.clear();
    metadata.package_hash.clear();
    let metadata_hash = hash_resource_metadata_with_suite(root_suite.clone(), &metadata)
        .map(|hash| format_hash(&request.submission.hash_algorithm, &hash))
        .map_err(ApiError::internal)?;
    if did_document_hash != request.submission.did_document_hash {
        return Err(ApiError::bad_request("did_document_hash_mismatch"));
    }
    if metadata_hash != request.submission.metadata_hash {
        return Err(ApiError::bad_request("metadata_hash_mismatch"));
    }
    metadata.metadata_hash = metadata_hash.clone();
    metadata.package_hash = request.submission.package_hash.clone();
    let package_hash = hash_json_with_suite(
        root_suite.clone(),
        &json!({
            "packageVersion": request.submission.package_version,
            "resourceDid": request.submission.resource_did,
            "resourceType": request.submission.resource_type,
            "didDocumentHash": request.submission.did_document_hash,
            "metadataHash": request.submission.metadata_hash,
            "hashAlgorithm": request.submission.hash_algorithm,
        }),
    )
    .map(|hash| format_hash(&request.submission.hash_algorithm, &hash))
    .map_err(ApiError::internal)?;
    if package_hash != request.submission.package_hash {
        return Err(ApiError::bad_request("package_hash_mismatch"));
    }

    let current =
        repository::current_accepted_resource_state_impl(&state, &request.submission.resource_did)
            .await
            .map_err(|error| ApiError::bad_request(error.to_string()))?;
    if let Some(current) = current.as_ref() {
        if current.current_version == request.submission.package_version {
            if current.did_document_hash == request.submission.did_document_hash
                && current.metadata_hash == request.submission.metadata_hash
                && current.package.package_hash == request.submission.package_hash
            {
                return Ok(resource_accepted_response(&current.package));
            }
            return Err(ApiError::conflict("resource_version_conflict"));
        }
    }
    if current.is_some() && state.sqlite.is_none() && state.postgres.is_none() {
        return Err(ApiError::internal(anyhow!(
            "resource_update_requires_transactional_storage"
        )));
    }
    let package_info = request
        .submission
        .did_document
        .oan_metadata
        .as_ref()
        .and_then(|metadata| metadata.package_info.as_ref())
        .ok_or_else(|| ApiError::bad_request("package_info_required"))?;
    match current.as_ref() {
        None if package_info.previous_version.is_some() => {
            return Err(ApiError::conflict("resource_previous_state_conflict"));
        }
        Some(current)
            if package_info.previous_version.as_deref()
                != Some(current.current_version.as_str()) =>
        {
            return Err(ApiError::conflict("resource_previous_state_conflict"));
        }
        _ => {}
    }
    let transition = verify_resource_transition_authorization(&state, &request, current)
        .await
        .map_err(ApiError::bad_request)?;

    let package_claims = ResourcePackageClaims {
        resource_did: request.submission.resource_did.clone(),
        resource_type: request.submission.resource_type.clone(),
        version: request.submission.package_version.clone(),
        did_document_hash: request.submission.did_document_hash.clone(),
        metadata_hash: request.submission.metadata_hash.clone(),
        package_hash: request.submission.package_hash.clone(),
        hash_algorithm: request.submission.hash_algorithm.clone(),
        lifecycle_state: metadata.lifecycle_state.clone(),
        authorized_domains: metadata.authorized_domains.clone(),
        bulletin_ref: None,
    };
    let claims_value = serde_json::to_value(&package_claims).map_err(ApiError::internal)?;
    let package = ResourcePackage {
        package_version: request.submission.package_version.clone(),
        resource_did: request.submission.resource_did.clone(),
        resource_type: request.submission.resource_type.clone(),
        did_document: request.submission.did_document.clone(),
        did_document_raw: Some(raw_did_document.clone()),
        did_document_hash: request.submission.did_document_hash.clone(),
        metadata_hash: request.submission.metadata_hash.clone(),
        package_hash: request.submission.package_hash.clone(),
        hash_algorithm: request.submission.hash_algorithm.clone(),
        metadata,
        root_proof: RootProof {
            root_did: state.root_did.clone(),
            bulletin_event_hash: None,
            signature: None,
            package_claims: Some(claims_value.clone()),
            proof: Some(
                build_data_integrity_proof(
                    &claims_value,
                    format!("{}#key-1", state.root_did),
                    format!("{}#key-1", state.root_did),
                    &state.signing_key,
                )
                .map_err(ApiError::internal)?,
            ),
            crypto_suite: Some(state.signing_key.crypto_suite()),
            hash_algorithm: Some(state.signing_key.crypto_suite().hash_algorithm().to_owned()),
        },
        created_at: Utc::now(),
    };
    package
        .verify_resource_type_consistency()
        .and_then(|_| package.verify_metadata_consistency())
        .and_then(|_| package.verify_root_claim_binding())
        .map_err(|err| ApiError::bad_request(err.to_string()))?;

    archive_resource_verified(&state, &package).map_err(ApiError::internal)?;
    persist_resource_transition(&state, &package, &transition)
        .await
        .map_err(map_resource_acceptance_error)?;

    Ok(resource_accepted_response(&package))
}

fn resource_accepted_response(package: &ResourcePackage) -> Json<Value> {
    Json(json!({
        "status": "resource-verified-and-queued",
        "resourceDid": package.resource_did,
        "resourceType": package.resource_type,
        "packageVersion": package.package_version,
        "didDocumentHash": package.did_document_hash,
        "metadataHash": package.metadata_hash,
        "packageHash": package.package_hash,
        "lifecycleState": package.metadata.lifecycle_state,
        "cdnDispatchStatus": "queued"
    }))
}

fn map_resource_acceptance_error(error: anyhow::Error) -> ApiError {
    let message = error.to_string();
    match message.as_str() {
        "resource_previous_state_conflict"
        | "controller_state_changed"
        | "resource_version_conflict"
        | "proof_nonce_replayed" => ApiError::conflict(message),
        _ => ApiError::internal(error),
    }
}

async fn ensure_controller_continuity_ready(state: &AppState) -> std::result::Result<(), String> {
    let status = if let Some(sqlite) = &state.sqlite {
        sqlx::query_scalar::<_, String>(&format!(
            "SELECT status FROM {ROOT_CONTINUITY_MIGRATION_TABLE} WHERE name = ?"
        ))
        .bind(ROOT_CONTINUITY_MIGRATION_NAME)
        .fetch_optional(sqlite.pool())
        .await
        .map_err(|error| error.to_string())?
    } else if let Some(postgres) = &state.postgres {
        sqlx::query_scalar::<_, String>(&format!(
            "SELECT status FROM {ROOT_CONTINUITY_MIGRATION_TABLE} WHERE name = $1"
        ))
        .bind(ROOT_CONTINUITY_MIGRATION_NAME)
        .fetch_optional(postgres.pool())
        .await
        .map_err(|error| error.to_string())?
    } else {
        Some("ready".to_owned())
    };
    if status.as_deref() == Some("ready") {
        Ok(())
    } else {
        Err("controller_continuity_migration_not_ready".to_owned())
    }
}

async fn authorize_registrar(
    headers: HeaderMap,
    State(state): State<AppState>,
    Json(request): Json<RootAuthorizeRequest>,
) -> ApiResult<Value> {
    let _principal = require_admin(&headers, &state)?;
    let suite = request
        .did_document
        .verification_method
        .iter()
        .find(|method| {
            request
                .did_document
                .assertion_method
                .iter()
                .any(|id| id == &method.id)
        })
        .and_then(|method| method.crypto_suite())
        .unwrap_or(CryptoSuite::Ed25519Sha256Legacy);
    let did_document_hash =
        hash_json_with_suite(suite, &request.did_document).map_err(ApiError::internal)?;
    append_event(
        &state,
        BulletinEventType::RegistrarAuthorized,
        &request.target_did,
        json!({
            "targetRole": request.target_role,
            "didDocumentHash": did_document_hash,
        }),
    )
    .map_err(ApiError::internal)?;
    let authorized_domains = request
        .did_document
        .oan_metadata
        .as_ref()
        .map(|metadata| metadata.authorized_domains.clone())
        .unwrap_or_default();
    update_authorization_state(
        &state,
        &request.target_did,
        NodeAuthorizationState {
            status: "active".to_owned(),
            updated_at: Utc::now(),
            did_document_hash,
            did_document_snapshot: Some(request.did_document),
            authorized_domains,
            authorized_credential_types: Vec::new(),
            credential_status_endpoint: None,
            governance_policy_hash: None,
        },
        &request.target_role,
        None,
    )
    .map_err(ApiError::internal)?;
    Ok(Json(json!({"status": "ok"})))
}

async fn authorize_discovery(
    headers: HeaderMap,
    State(state): State<AppState>,
    Json(request): Json<RootAuthorizeRequest>,
) -> ApiResult<Value> {
    let _principal = require_admin(&headers, &state)?;
    let suite = request
        .did_document
        .verification_method
        .iter()
        .find(|method| {
            request
                .did_document
                .assertion_method
                .iter()
                .any(|id| id == &method.id)
        })
        .and_then(|method| method.crypto_suite())
        .unwrap_or(CryptoSuite::Ed25519Sha256Legacy);
    let did_document_hash =
        hash_json_with_suite(suite, &request.did_document).map_err(ApiError::internal)?;
    append_event(
        &state,
        BulletinEventType::DiscoveryNodeAuthorized,
        &request.target_did,
        json!({
            "targetRole": request.target_role,
            "didDocumentHash": did_document_hash,
        }),
    )
    .map_err(ApiError::internal)?;
    update_discovery_authorization_state(
        &state,
        &request.target_did,
        DiscoveryAuthorizationState {
            status: "active".to_owned(),
            updated_at: Utc::now(),
            did_document_hash,
            did_document_snapshot: Some(request.did_document),
            authorized_domains: vec!["*".to_owned()],
            tag_tree_version: state.tag_tree.version,
        },
    )
    .map_err(ApiError::internal)?;
    Ok(Json(json!({"status": "ok"})))
}

async fn issue_infrastructure_authorization_vc(
    State(state): State<AppState>,
    Json(request): Json<InfrastructureAuthorizationVcIssueRequest>,
) -> ApiResult<Value> {
    let issuer_lease = acquire_credential_issuer_lease(&state)
        .await
        .map_err(|_| ApiError::unavailable("credential_issuer_not_ready"))?;
    let subject_type =
        governance_subject_type_for_role(&request.payload.role).map_err(ApiError::bad_request)?;
    let did_document_stable_hash = normalize_hash_claim(&request.payload.did_document_stable_hash)
        .map_err(ApiError::bad_request)?;
    validate_authorization_vc_issue_request(
        &state,
        &request,
        subject_type,
        &did_document_stable_hash,
    )
    .await
    .map_err(ApiError::bad_request)?;
    let did_document_hash = did_document_hash_for_root(&state, &request.payload.did_document)
        .map_err(ApiError::internal)?;
    let _governance = ensure_governance_active(&state, subject_type, &request.payload.subject_did)
        .await
        .map_err(ApiError::forbidden)?;
    let governance_subject =
        fetch_governance_subject_record(&state, subject_type, &request.payload.subject_did)
            .await
            .map_err(ApiError::forbidden)?;
    validate_governance_subject_binding(
        subject_type,
        &request.payload,
        &did_document_stable_hash,
        &governance_subject,
    )
    .map_err(ApiError::forbidden)?;
    let _indexer_status = fetch_trust_indexer_status(&state)
        .await
        .map_err(ApiError::forbidden)?;
    let credential = issue_root_authorization_credential(
        &state,
        subject_type,
        &request.payload,
        &did_document_stable_hash,
        issuer_lease.as_ref(),
    )
    .await
    .map_err(ApiError::internal)?;

    match subject_type {
        GovernanceSubjectType::Registrar | GovernanceSubjectType::VcIssuer => {
            update_authorization_state(
                &state,
                &request.payload.subject_did,
                NodeAuthorizationState {
                    status: "active".to_owned(),
                    updated_at: Utc::now(),
                    did_document_hash: did_document_hash.clone(),
                    did_document_snapshot: Some(request.payload.did_document.clone()),
                    authorized_domains: if subject_type == GovernanceSubjectType::Registrar {
                        request.payload.authorized_domains.clone()
                    } else {
                        Vec::new()
                    },
                    authorized_credential_types: request
                        .payload
                        .vc_issuer_policy
                        .as_ref()
                        .map(|policy| policy.authorized_credential_types.clone())
                        .unwrap_or_default(),
                    credential_status_endpoint: request
                        .payload
                        .vc_issuer_policy
                        .as_ref()
                        .map(|policy| policy.credential_status_endpoint.clone()),
                    governance_policy_hash: (subject_type == GovernanceSubjectType::VcIssuer)
                        .then(|| normalize_chain_metadata_hash(&governance_subject.policy_hash)),
                },
                subject_type.label(),
                None,
            )
            .map_err(ApiError::internal)?;
        }
        GovernanceSubjectType::Discovery => {
            update_discovery_authorization_state(
                &state,
                &request.payload.subject_did,
                DiscoveryAuthorizationState {
                    status: "active".to_owned(),
                    updated_at: Utc::now(),
                    did_document_hash: did_document_hash.clone(),
                    did_document_snapshot: Some(request.payload.did_document.clone()),
                    authorized_domains: request.payload.authorized_domains.clone(),
                    tag_tree_version: state.tag_tree.version,
                },
            )
            .map_err(ApiError::internal)?;
        }
    }

    Ok(Json(json!({
        "status": "issued",
        "subjectDid": request.payload.subject_did,
        "role": subject_type.label(),
        "didDocumentHash": did_document_hash,
        "didDocumentStableHash": did_document_stable_hash,
        "credential": credential
    })))
}

async fn update_discovery_domains(
    headers: HeaderMap,
    State(state): State<AppState>,
    axum::extract::Path(did): axum::extract::Path<String>,
    Json(payload): Json<Value>,
) -> ApiResult<Value> {
    let _principal = require_admin(&headers, &state)?;
    let domains = payload["authorizedDomains"]
        .as_array()
        .cloned()
        .unwrap_or_default()
        .into_iter()
        .filter_map(|value| value.as_str().map(ToOwned::to_owned))
        .collect::<Vec<_>>();
    append_event(
        &state,
        BulletinEventType::DiscoveryNodeDomainsUpdated,
        &did,
        payload,
    )
    .map_err(ApiError::internal)?;
    let mut authorization_state = current_authorization_state(&state);
    if let Some(entry) = authorization_state.discovery_nodes.get_mut(&did) {
        entry.authorized_domains = domains;
        entry.tag_tree_version = state.tag_tree.version;
        entry.updated_at = Utc::now();
        persist_authorization_state(&state, authorization_state).map_err(ApiError::internal)?;
    }
    Ok(Json(json!({"status": "ok"})))
}

async fn revoke_node(
    headers: HeaderMap,
    State(state): State<AppState>,
    axum::extract::Path(did): axum::extract::Path<String>,
    Json(_payload): Json<Value>,
) -> ApiResult<Value> {
    let _principal = require_admin(&headers, &state)?;
    let _ = did;
    Err(ApiError {
        status: StatusCode::CONFLICT,
        message: "governance_confirmation_required".to_owned(),
    })
}

async fn api_status(State(state): State<AppState>) -> ApiResult<Value> {
    let authorization_state = current_authorization_state(&state);
    if let Some(counts) = cached_root_status_counts_from_database(&state)
        .await
        .map_err(ApiError::internal)?
    {
        return Ok(Json(json!({
            "rootDid": state.root_did,
            "bulletinEventCount": counts.bulletin_event_count,
            "latestVersionCount": counts.latest_version_count,
            "cdnQueueCount": counts.cdn_ready_queue_count,
            "cdnReadyQueueCount": counts.cdn_ready_queue_count,
            "cdnActiveQueueCount": counts.cdn_active_queue_count,
            "cdnOutboxCount": counts.cdn_outbox_active_count,
            "cdnOutboxReadyCount": counts.cdn_outbox_ready_count,
            "cdnOutboxActiveCount": counts.cdn_outbox_active_count,
            "discoveryQueueCount": counts.discovery_ready_queue_count,
            "discoveryReadyQueueCount": counts.discovery_ready_queue_count,
            "discoveryPendingQueueCount": counts.discovery_pending_queue_count,
            "discoveryItemPendingCount": counts.discovery_item_pending_count,
            "statusBackend": counts.backend,
            "capabilityTreeVersion": state.tag_tree.version,
            "registrarAuthorizationCount": authorization_state.registrars.len(),
            "discoveryAuthorizationCount": authorization_state.discovery_nodes.len(),
            "vcIssuerAuthorizationCount": authorization_state.vc_issuers.len(),
            "workerProfile": worker_profile_json(&state.config.security.workers),
            "workerRuntime": worker_runtime_json(&state),
            "eventRuntime": event_runtime_json(&state),
            "admissionRuntime": admission_runtime_json(&state),
            "trustIndexer": {
                "enabled": state.config.security.trust_indexer.enabled,
                "endpoint": state.config.security.trust_indexer.endpoint,
                "failMode": state.config.security.trust_indexer.fail_mode,
                "pollIntervalMs": state.config.security.trust_indexer.poll_interval_ms,
                "timeoutMs": state.config.security.trust_indexer.timeout_ms
            }
        })));
    }
    let bulletin = read_bulletin(&state).map_err(ApiError::internal)?;
    let latest_versions = read_latest_versions(&state).map_err(ApiError::internal)?;
    let cdn_queue = read_ready_cdn_queue(&state)
        .await
        .map_err(ApiError::internal)?;
    let cdn_active_queue = read_cdn_queue(&state).await.map_err(ApiError::internal)?;
    let discovery_pending_queue = read_discovery_queue(&state)
        .await
        .map_err(ApiError::internal)?;
    let discovery_ready_queue = read_ready_discovery_queue(&state)
        .await
        .map_err(ApiError::internal)?;
    Ok(Json(json!({
        "rootDid": state.root_did,
        "bulletinEventCount": bulletin.events.len(),
        "latestVersionCount": latest_versions.len(),
        "cdnQueueCount": cdn_queue.len(),
        "cdnReadyQueueCount": cdn_queue.len(),
        "cdnActiveQueueCount": cdn_active_queue.len(),
        "cdnOutboxCount": 0,
        "cdnOutboxReadyCount": 0,
        "cdnOutboxActiveCount": 0,
        "discoveryQueueCount": discovery_ready_queue.len(),
        "discoveryReadyQueueCount": discovery_ready_queue.len(),
        "discoveryPendingQueueCount": discovery_pending_queue.len(),
        "discoveryItemPendingCount": 0,
        "capabilityTreeVersion": state.tag_tree.version,
        "registrarAuthorizationCount": authorization_state.registrars.len(),
        "discoveryAuthorizationCount": authorization_state.discovery_nodes.len(),
        "vcIssuerAuthorizationCount": authorization_state.vc_issuers.len(),
        "workerProfile": worker_profile_json(&state.config.security.workers),
        "workerRuntime": worker_runtime_json(&state),
        "eventRuntime": event_runtime_json(&state),
        "admissionRuntime": admission_runtime_json(&state),
        "trustIndexer": {
            "enabled": state.config.security.trust_indexer.enabled,
            "endpoint": state.config.security.trust_indexer.endpoint,
            "failMode": state.config.security.trust_indexer.fail_mode,
            "pollIntervalMs": state.config.security.trust_indexer.poll_interval_ms,
            "timeoutMs": state.config.security.trust_indexer.timeout_ms
        }
    })))
}

fn worker_profile_json(workers: &WorkerSecurityConfig) -> Value {
    json!({
        "enabled": workers.enabled,
        "cdnIntervalMs": workers.cdn_interval_ms,
        "discoveryIntervalMs": workers.discovery_interval_ms,
        "cdnBatchSize": workers.cdn_batch_size,
        "discoveryBatchSize": workers.discovery_batch_size,
        "cdnConcurrency": workers.cdn_concurrency,
        "discoveryConcurrency": workers.discovery_concurrency,
        "admissionConcurrency": workers.admission_concurrency,
        "leaseSeconds": workers.lease_seconds,
        "retryBackoffSeconds": workers.retry_backoff_seconds,
        "httpTimeoutSeconds": workers.http_timeout_seconds
    })
}

fn worker_runtime_json(state: &AppState) -> Value {
    state
        .worker_runtime
        .lock()
        .map(|runtime| serde_json::to_value(&*runtime).unwrap_or_else(|_| json!({})))
        .unwrap_or_else(|_| json!({"status": "unavailable"}))
}

fn event_runtime_json(state: &AppState) -> Value {
    state
        .event_runtime
        .lock()
        .map(|runtime| serde_json::to_value(&*runtime).unwrap_or_else(|_| json!({})))
        .unwrap_or_else(|_| json!({"status": "unavailable"}))
}

fn admission_runtime_json(state: &AppState) -> Value {
    state
        .admission_runtime
        .lock()
        .map(|runtime| serde_json::to_value(&*runtime).unwrap_or_else(|_| json!({})))
        .unwrap_or_else(|_| json!({"status": "unavailable"}))
}

fn invalidate_status_counts_cache(state: &AppState) {
    if let Ok(mut cache) = state.status_counts_cache.lock() {
        *cache = None;
    }
}

fn effective_worker_batch_size(
    configured: usize,
    ready_depth: usize,
    max_multiplier: usize,
) -> usize {
    let base = configured.max(1);
    if ready_depth > base * 4 {
        base.saturating_mul(max_multiplier.max(1)).min(5_000)
    } else if ready_depth > base * 2 {
        base.saturating_mul(2).min(5_000)
    } else {
        base
    }
}

fn effective_discovery_target_item_batch_size(
    configured: usize,
    _claimed_target_count: usize,
    _concurrency: usize,
    _claimed_cursor_lag: i64,
) -> usize {
    configured.max(1)
}

fn record_discovery_worker_runtime(state: &AppState, sample: DiscoveryWorkerRuntimeSample) {
    if let Ok(mut runtime) = state.worker_runtime.lock() {
        let trigger_type = runtime.discovery_last_trigger_type.clone().or_else(|| {
            if runtime.discovery_event_trigger_count > runtime.discovery_timer_trigger_count {
                Some("event".to_owned())
            } else if runtime.discovery_timer_trigger_count > 0 {
                Some("timer".to_owned())
            } else {
                None
            }
        });
        runtime.discovery_last_elapsed_ms = sample.elapsed_ms;
        runtime.discovery_last_success_count = sample.success_count;
        runtime.discovery_last_failed_count = sample.failed_count;
        if sample.success_count > 0 || sample.failed_count > 0 {
            runtime.discovery_last_progress_elapsed_ms = sample.elapsed_ms;
            runtime.discovery_last_progress_success_count = sample.success_count;
            runtime.discovery_last_progress_failed_count = sample.failed_count;
            runtime.discovery_last_progress_trigger_type = trigger_type;
        }
        runtime.discovery_last_claim_elapsed_ms = sample.stage_metrics.claim_elapsed_ms;
        runtime.discovery_last_prepare_elapsed_ms = sample.stage_metrics.prepare_elapsed_ms;
        runtime.discovery_last_notify_elapsed_ms = sample.stage_metrics.notify_elapsed_ms;
        runtime.discovery_effective_batch_size = sample.batch_size;
        runtime.discovery_effective_item_batch_size = sample.outcome_metrics.item_batch_size;
        runtime.discovery_effective_concurrency = sample.concurrency;
        runtime.discovery_last_claimed_target_count = sample.outcome_metrics.claimed_target_count;
        runtime.discovery_last_carry_forward_count = sample.outcome_metrics.carry_forward_count;
        runtime.discovery_last_ready_queue_depth_after =
            sample.outcome_metrics.ready_queue_depth_after;
        runtime.discovery_last_pending_queue_depth_after =
            sample.outcome_metrics.pending_queue_depth_after;
        runtime.discovery_last_claimed_cursor_lag = sample.outcome_metrics.claimed_cursor_lag;
        runtime.updated_at = Some(Utc::now());
    }
}

fn record_admission_accepted(state: &AppState, wait_ms: u128) {
    if let Ok(mut runtime) = state.admission_runtime.lock() {
        runtime.last_wait_ms = wait_ms;
        runtime.max_wait_ms = runtime.max_wait_ms.max(wait_ms);
        runtime.accepted_count = runtime.accepted_count.saturating_add(1);
        runtime.last_error = None;
        runtime.updated_at = Some(Utc::now());
    }
}

fn record_admission_busy(state: &AppState, wait_ms: u128) {
    if let Ok(mut runtime) = state.admission_runtime.lock() {
        runtime.last_wait_ms = wait_ms;
        runtime.max_wait_ms = runtime.max_wait_ms.max(wait_ms);
        runtime.busy_rejected_count = runtime.busy_rejected_count.saturating_add(1);
        runtime.last_error = Some("root_admission_busy".to_owned());
        runtime.updated_at = Some(Utc::now());
    }
}

fn record_cdn_worker_runtime(
    state: &AppState,
    elapsed_ms: u128,
    success_count: usize,
    failed_count: usize,
    batch_size: usize,
    concurrency: usize,
    stage_metrics: CdnWorkerStageMetrics,
) {
    if let Ok(mut runtime) = state.worker_runtime.lock() {
        let trigger_type = runtime.cdn_last_trigger_type.clone().or_else(|| {
            if runtime.cdn_event_trigger_count > runtime.cdn_timer_trigger_count {
                Some("event".to_owned())
            } else if runtime.cdn_timer_trigger_count > 0 {
                Some("timer".to_owned())
            } else {
                None
            }
        });
        runtime.cdn_last_elapsed_ms = elapsed_ms;
        runtime.cdn_last_success_count = success_count;
        runtime.cdn_last_failed_count = failed_count;
        if success_count > 0 || failed_count > 0 {
            runtime.cdn_last_progress_elapsed_ms = elapsed_ms;
            runtime.cdn_last_progress_success_count = success_count;
            runtime.cdn_last_progress_failed_count = failed_count;
            runtime.cdn_last_progress_trigger_type = trigger_type;
        }
        runtime.cdn_last_claim_elapsed_ms = stage_metrics.claim_elapsed_ms;
        runtime.cdn_last_publish_elapsed_ms = stage_metrics.publish_elapsed_ms;
        runtime.cdn_last_mark_published_elapsed_ms = stage_metrics.mark_published_elapsed_ms;
        runtime.cdn_last_mark_retry_elapsed_ms = stage_metrics.mark_retry_elapsed_ms;
        runtime.cdn_effective_batch_size = batch_size;
        runtime.cdn_effective_concurrency = concurrency;
        runtime.updated_at = Some(Utc::now());
    }
}

fn record_worker_trigger(state: &AppState, cdn_worker: bool, trigger: WorkerTriggerType) {
    if let Ok(mut runtime) = state.worker_runtime.lock() {
        match (cdn_worker, trigger) {
            (true, WorkerTriggerType::Event) => {
                runtime.cdn_event_trigger_count = runtime.cdn_event_trigger_count.saturating_add(1);
                runtime.cdn_last_trigger_type = Some("event".to_owned());
            }
            (true, WorkerTriggerType::Timer) => {
                runtime.cdn_timer_trigger_count = runtime.cdn_timer_trigger_count.saturating_add(1);
                runtime.cdn_last_trigger_type = Some("timer".to_owned());
            }
            (false, WorkerTriggerType::Event) => {
                runtime.discovery_event_trigger_count =
                    runtime.discovery_event_trigger_count.saturating_add(1);
                runtime.discovery_last_trigger_type = Some("event".to_owned());
            }
            (false, WorkerTriggerType::Timer) => {
                runtime.discovery_timer_trigger_count =
                    runtime.discovery_timer_trigger_count.saturating_add(1);
                runtime.discovery_last_trigger_type = Some("timer".to_owned());
            }
        }
        runtime.updated_at = Some(Utc::now());
    }
}

fn signal_worker_event(state: &AppState, cdn_worker: bool) {
    if let Ok(mut wake_state) = state.worker_wake_state.lock() {
        if cdn_worker {
            wake_state.cdn_last_event_signal_at = Some(Instant::now());
            wake_state.cdn_pending_event_signal_count =
                wake_state.cdn_pending_event_signal_count.saturating_add(1);
        } else {
            wake_state.discovery_last_event_signal_at = Some(Instant::now());
            wake_state.discovery_pending_event_signal_count = wake_state
                .discovery_pending_event_signal_count
                .saturating_add(1);
        }
    }
    if cdn_worker {
        state.cdn_worker_notify.notify_one();
    } else {
        state.discovery_worker_notify.notify_one();
    }
}

fn consume_pending_worker_signal_trigger(state: &AppState, cdn_worker: bool) -> bool {
    let had_pending_signal = if let Ok(mut wake_state) = state.worker_wake_state.lock() {
        if cdn_worker {
            if wake_state.cdn_pending_event_signal_count > 0 {
                wake_state.cdn_pending_event_signal_count -= 1;
                true
            } else {
                false
            }
        } else if wake_state.discovery_pending_event_signal_count > 0 {
            wake_state.discovery_pending_event_signal_count -= 1;
            true
        } else {
            false
        }
    } else {
        false
    };
    if had_pending_signal {
        record_worker_trigger(state, cdn_worker, WorkerTriggerType::Event);
        if let Some(delay_ms) = take_worker_event_delay_ms(state, cdn_worker) {
            record_worker_event_delay(state, cdn_worker, delay_ms);
        }
    }
    had_pending_signal
}

fn take_worker_event_delay_ms(state: &AppState, cdn_worker: bool) -> Option<u128> {
    let signaled_at = state
        .worker_wake_state
        .lock()
        .ok()
        .and_then(|mut wake_state| {
            if cdn_worker {
                wake_state.cdn_pending_event_signal_count =
                    wake_state.cdn_pending_event_signal_count.saturating_sub(1);
                if wake_state.cdn_pending_event_signal_count == 0 {
                    wake_state.cdn_last_event_signal_at.take()
                } else {
                    wake_state.cdn_last_event_signal_at
                }
            } else {
                wake_state.discovery_pending_event_signal_count = wake_state
                    .discovery_pending_event_signal_count
                    .saturating_sub(1);
                if wake_state.discovery_pending_event_signal_count == 0 {
                    wake_state.discovery_last_event_signal_at.take()
                } else {
                    wake_state.discovery_last_event_signal_at
                }
            }
        })?;
    Some(signaled_at.elapsed().as_millis())
}

fn record_worker_event_delay(state: &AppState, cdn_worker: bool, delay_ms: u128) {
    if let Ok(mut runtime) = state.worker_runtime.lock() {
        if cdn_worker {
            runtime.cdn_last_event_to_cycle_start_ms = delay_ms;
        } else {
            runtime.discovery_last_event_to_cycle_start_ms = delay_ms;
        }
        runtime.updated_at = Some(Utc::now());
    }
}

fn record_worker_oldest_pending_age(state: &AppState, cdn_worker: bool, age_ms: u128) {
    if let Ok(mut runtime) = state.worker_runtime.lock() {
        if cdn_worker {
            runtime.cdn_oldest_pending_age_ms = age_ms;
        } else {
            runtime.discovery_oldest_pending_age_ms = age_ms;
        }
        runtime.updated_at = Some(Utc::now());
    }
}

fn resource_package_oldest_age_ms(items: &[ResourcePackage]) -> u128 {
    let now = Utc::now();
    items
        .iter()
        .filter_map(|item| (now - item.created_at).to_std().ok())
        .map(|duration| duration.as_millis())
        .max()
        .unwrap_or(0)
}

fn discovery_queue_oldest_age_ms(items: &[Value]) -> u128 {
    let now = Utc::now();
    items
        .iter()
        .filter_map(|item| item.get("updatedAt").and_then(Value::as_str))
        .filter_map(|value| chrono::DateTime::parse_from_rfc3339(value).ok())
        .map(|value| now.signed_duration_since(value.with_timezone(&Utc)))
        .filter_map(|duration| duration.to_std().ok())
        .map(|duration| duration.as_millis())
        .max()
        .unwrap_or(0)
}

fn record_worker_noop_cycle(state: &AppState, cdn_worker: bool) {
    if let Ok(mut runtime) = state.worker_runtime.lock() {
        if cdn_worker {
            runtime.cdn_noop_cycle_count = runtime.cdn_noop_cycle_count.saturating_add(1);
        } else {
            runtime.discovery_noop_cycle_count =
                runtime.discovery_noop_cycle_count.saturating_add(1);
        }
        runtime.updated_at = Some(Utc::now());
    }
}

fn record_mark_published_runtime(state: &AppState, sample: MarkPublishedRuntimeSample) {
    if let Ok(mut runtime) = state.worker_runtime.lock() {
        runtime.mark_published_last_job_count = sample.job_count;
        runtime.mark_published_last_fetch_elapsed_ms = sample.fetch_elapsed_ms;
        runtime.mark_published_last_fetch_sql_elapsed_ms = sample.fetch_sql_elapsed_ms;
        runtime.mark_published_last_watermark_match_elapsed_ms = sample.watermark_match_elapsed_ms;
        runtime.mark_published_last_update_elapsed_ms = sample.update_elapsed_ms;
        runtime.mark_published_last_watermark_elapsed_ms = sample.watermark_elapsed_ms;
        runtime.mark_published_last_store_items_elapsed_ms = sample.store_items_elapsed_ms;
        runtime.mark_published_last_upsert_targets_elapsed_ms = sample.upsert_targets_elapsed_ms;
        runtime.mark_published_last_delete_jobs_elapsed_ms = sample.delete_jobs_elapsed_ms;
        runtime.mark_published_last_total_elapsed_ms = sample.total_elapsed_ms;
        runtime.mark_published_total_call_count =
            runtime.mark_published_total_call_count.saturating_add(1);
        runtime.mark_published_max_update_elapsed_ms = runtime
            .mark_published_max_update_elapsed_ms
            .max(sample.update_elapsed_ms);
        runtime.mark_published_max_total_elapsed_ms = runtime
            .mark_published_max_total_elapsed_ms
            .max(sample.total_elapsed_ms);
        runtime.updated_at = Some(Utc::now());
    }
}

fn record_event_publish_success(state: &AppState) {
    if let Ok(mut runtime) = state.event_runtime.lock() {
        runtime.publish_success_count = runtime.publish_success_count.saturating_add(1);
        runtime.last_error = None;
        runtime.updated_at = Some(Utc::now());
    }
}

fn record_event_publish_failure(state: &AppState, error: &str) {
    if let Ok(mut runtime) = state.event_runtime.lock() {
        runtime.publish_failure_count = runtime.publish_failure_count.saturating_add(1);
        runtime.last_error = Some(error.to_owned());
        runtime.updated_at = Some(Utc::now());
    }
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

async fn cached_root_status_counts_from_database(
    state: &AppState,
) -> Result<Option<RootStatusCounts>> {
    if let Ok(cache) = state.status_counts_cache.lock() {
        if let Some(cached) = cache.as_ref() {
            if cached.captured_at.elapsed() <= StdDuration::from_millis(ROOT_STATUS_CACHE_TTL_MS) {
                return Ok(Some(cached.counts.clone()));
            }
        }
    }
    let counts = root_status_counts_from_database(state).await?;
    if let Some(counts) = counts.as_ref() {
        if let Ok(mut cache) = state.status_counts_cache.lock() {
            *cache = Some(CachedRootStatusCounts {
                captured_at: Instant::now(),
                counts: counts.clone(),
            });
        }
    }
    Ok(counts)
}

async fn root_status_counts_from_database(state: &AppState) -> Result<Option<RootStatusCounts>> {
    let now = Utc::now().to_rfc3339();
    if let Some(sqlite) = &state.sqlite {
        let bulletin_event_count =
            sqlx::query(&format!("SELECT COUNT(*) FROM {ROOT_BULLETIN_EVENT_TABLE}"))
                .fetch_one(sqlite.pool())
                .await?
                .get::<i64, _>(0);
        let latest_version_count =
            sqlx::query(&format!("SELECT COUNT(*) FROM {ROOT_SUBJECT_LATEST_TABLE}"))
                .fetch_one(sqlite.pool())
                .await?
                .get::<i64, _>(0);
        let cdn_ready_queue_count = sqlx::query(&format!(
            r#"
            SELECT COUNT(*) FROM {ROOT_CDN_JOB_TABLE}
            WHERE status = 'ready'
               OR (status = 'retry-wait' AND next_attempt_at <= ?)
               OR (status = 'leased' AND lease_expires_at IS NOT NULL AND lease_expires_at <= ?)
            "#
        ))
        .bind(&now)
        .bind(&now)
        .fetch_one(sqlite.pool())
        .await?
        .get::<i64, _>(0);
        let cdn_active_queue_count = sqlx::query(&format!(
            "SELECT COUNT(*) FROM {ROOT_CDN_JOB_TABLE} WHERE status IN ('ready', 'leased', 'retry-wait')"
        ))
        .fetch_one(sqlite.pool())
        .await?
        .get::<i64, _>(0);
        let cdn_outbox_ready_count = sqlx::query(&format!(
            r#"
            SELECT COUNT(*) FROM {ROOT_CDN_OUTBOX_TABLE}
            WHERE status = 'ready'
               OR (status = 'retry-wait' AND next_attempt_at <= ?)
               OR (status = 'leased' AND lease_expires_at IS NOT NULL AND lease_expires_at <= ?)
            "#
        ))
        .bind(&now)
        .bind(&now)
        .fetch_one(sqlite.pool())
        .await?
        .get::<i64, _>(0);
        let cdn_outbox_active_count = sqlx::query(&format!(
            "SELECT COUNT(*) FROM {ROOT_CDN_OUTBOX_TABLE} WHERE status IN ('ready', 'leased', 'retry-wait')"
        ))
        .fetch_one(sqlite.pool())
        .await?
        .get::<i64, _>(0);
        let discovery_ready_queue_count = sqlx::query(&format!(
            r#"
            SELECT COUNT(*) FROM {ROOT_DISCOVERY_TARGET_TABLE}
            WHERE status = 'active'
              AND pending_cursor > delivered_cursor
              AND next_attempt_at <= ?
              AND (lease_expires_at IS NULL OR lease_expires_at <= ?)
            "#
        ))
        .bind(&now)
        .bind(&now)
        .fetch_one(sqlite.pool())
        .await?
        .get::<i64, _>(0);
        let discovery_pending_queue_count = sqlx::query(&format!(
            "SELECT COUNT(*) FROM {ROOT_DISCOVERY_TARGET_TABLE} WHERE status = 'active' AND pending_cursor > delivered_cursor"
        ))
        .fetch_one(sqlite.pool())
        .await?
        .get::<i64, _>(0);
        let discovery_item_pending_count =
            sqlx::query(&format!("SELECT COUNT(*) FROM {ROOT_DISCOVERY_ITEM_TABLE}"))
                .fetch_one(sqlite.pool())
                .await?
                .get::<i64, _>(0);
        return Ok(Some(RootStatusCounts {
            backend: "sqlite",
            bulletin_event_count,
            latest_version_count,
            cdn_ready_queue_count,
            cdn_active_queue_count,
            cdn_outbox_ready_count,
            cdn_outbox_active_count,
            discovery_ready_queue_count,
            discovery_pending_queue_count,
            discovery_item_pending_count,
        }));
    }
    if let Some(postgres) = &state.postgres {
        let row = sqlx::query(&format!(
            r#"
            SELECT
                (SELECT COUNT(*) FROM {ROOT_BULLETIN_EVENT_TABLE}) AS bulletin_event_count,
                (SELECT COUNT(*) FROM {ROOT_SUBJECT_LATEST_TABLE}) AS latest_version_count,
                (
                    SELECT COUNT(*) FROM {ROOT_CDN_JOB_TABLE}
                    WHERE status = 'ready'
                       OR (status = 'retry-wait' AND next_attempt_at <= $1::timestamptz)
                       OR (status = 'leased' AND lease_expires_at IS NOT NULL AND lease_expires_at <= $1::timestamptz)
                ) AS cdn_ready_queue_count,
                (
                    SELECT COUNT(*) FROM {ROOT_CDN_JOB_TABLE}
                    WHERE status IN ('ready', 'leased', 'retry-wait')
                ) AS cdn_active_queue_count,
                (
                    SELECT COUNT(*) FROM {ROOT_CDN_OUTBOX_TABLE}
                    WHERE status = 'ready'
                       OR (status = 'retry-wait' AND next_attempt_at <= $1::timestamptz)
                       OR (status = 'leased' AND lease_expires_at IS NOT NULL AND lease_expires_at <= $1::timestamptz)
                ) AS cdn_outbox_ready_count,
                (
                    SELECT COUNT(*) FROM {ROOT_CDN_OUTBOX_TABLE}
                    WHERE status IN ('ready', 'leased', 'retry-wait')
                ) AS cdn_outbox_active_count,
                (
                    SELECT COUNT(*) FROM {ROOT_DISCOVERY_TARGET_TABLE}
                    WHERE status = 'active'
                      AND pending_cursor > delivered_cursor
                      AND next_attempt_at <= $1::timestamptz
                      AND (lease_expires_at IS NULL OR lease_expires_at <= $1::timestamptz)
                ) AS discovery_ready_queue_count,
                (
                    SELECT COUNT(*) FROM {ROOT_DISCOVERY_TARGET_TABLE}
                    WHERE status = 'active' AND pending_cursor > delivered_cursor
                ) AS discovery_pending_queue_count,
                (
                    SELECT COUNT(*) FROM {ROOT_DISCOVERY_ITEM_TABLE}
                ) AS discovery_item_pending_count
            "#
        ))
        .bind(&now)
        .fetch_one(postgres.pool())
        .await?;
        return Ok(Some(RootStatusCounts {
            backend: "postgres",
            bulletin_event_count: row.get::<i64, _>("bulletin_event_count"),
            latest_version_count: row.get::<i64, _>("latest_version_count"),
            cdn_ready_queue_count: row.get::<i64, _>("cdn_ready_queue_count"),
            cdn_active_queue_count: row.get::<i64, _>("cdn_active_queue_count"),
            cdn_outbox_ready_count: row.get::<i64, _>("cdn_outbox_ready_count"),
            cdn_outbox_active_count: row.get::<i64, _>("cdn_outbox_active_count"),
            discovery_ready_queue_count: row.get::<i64, _>("discovery_ready_queue_count"),
            discovery_pending_queue_count: row.get::<i64, _>("discovery_pending_queue_count"),
            discovery_item_pending_count: row.get::<i64, _>("discovery_item_pending_count"),
        }));
    }
    Ok(None)
}

async fn api_registrars(State(state): State<AppState>) -> ApiResult<Value> {
    let authorization_state = current_authorization_state(&state);
    let items: Vec<Value> = authorization_state
        .registrars
        .into_iter()
        .map(|(did, entry)| {
            json!({
                "did": did,
                "status": entry.status,
                "didDocumentHash": entry.did_document_hash,
                "authorizedDomains": entry.authorized_domains,
                "updatedAt": entry.updated_at
            })
        })
        .collect();
    let items = if items.is_empty() {
        let bulletin = read_bulletin(&state).map_err(ApiError::internal)?;
        bulletin
            .events
            .iter()
            .filter(|event| {
                matches!(
                    event.core.event_type,
                    BulletinEventType::RegistrarAuthorized | BulletinEventType::RegistrarRevoked
                )
            })
            .map(|event| {
                json!({
                    "did": event.core.subject_did,
                    "eventType": event.core.event_type,
                    "sequence": event.core.sequence,
                    "payload": event.core.payload
                })
            })
            .collect::<Vec<_>>()
    } else {
        items
    };
    Ok(Json(json!({ "items": items })))
}

async fn api_registrar_detail(
    State(state): State<AppState>,
    AxumPath(did): AxumPath<String>,
) -> ApiResult<Value> {
    let bulletin = read_bulletin(&state).map_err(ApiError::internal)?;
    let events: Vec<Value> = bulletin
        .events
        .iter()
        .filter(|event| event.core.subject_did == did)
        .map(|event| {
            json!({
                "sequence": event.core.sequence,
                "eventType": event.core.event_type,
                "payload": event.core.payload
            })
        })
        .collect();
    Ok(Json(json!({ "did": did, "events": events })))
}

async fn api_credential_status(
    State(state): State<AppState>,
    Query(query): Query<CredentialStatusQuery>,
) -> ApiResult<Value> {
    let subject_did = query.subject_did.clone().unwrap_or_default();
    let credential_id = query.credential_id.clone();
    if subject_did.is_empty() {
        return Ok(Json(json!({
            "issuerDid": state.root_did,
            "credentialId": credential_id,
            "subjectDid": subject_did,
            "status": "unknown",
            "reason": "subject_did_required",
            "observedAt": Utc::now(),
        })));
    }
    let authorization_state = current_authorization_state(&state);
    let entry = authorization_state
        .registrars
        .get(&subject_did)
        .map(|value| {
            (
                &value.status,
                &value.updated_at,
                &value.did_document_hash,
                None,
            )
        })
        .or_else(|| {
            authorization_state
                .discovery_nodes
                .get(&subject_did)
                .map(|value| {
                    (
                        &value.status,
                        &value.updated_at,
                        &value.did_document_hash,
                        None,
                    )
                })
        })
        .or_else(|| {
            authorization_state
                .vc_issuers
                .get(&subject_did)
                .map(|value| {
                    (
                        &value.status,
                        &value.updated_at,
                        &value.did_document_hash,
                        Some(value),
                    )
                })
        });
    let Some((status, updated_at, did_document_hash, vc_issuer)) = entry else {
        return Ok(Json(json!({
            "issuerDid": state.root_did,
            "credentialId": credential_id,
            "subjectDid": subject_did,
            "status": "unknown",
            "reason": "not_found",
            "observedAt": Utc::now(),
        })));
    };
    let bulletin = read_bulletin(&state).map_err(ApiError::internal)?;
    let event_sequence = bulletin
        .events
        .iter()
        .rev()
        .find(|event| event.core.subject_did == subject_did)
        .map(|event| event.core.sequence);
    let mut response = json!({
        "issuerDid": state.root_did,
        "credentialId": credential_id,
        "subjectDid": subject_did,
        "status": status,
        "observedAt": updated_at,
        "didDocumentHash": did_document_hash,
        "eventSequence": event_sequence,
    });
    if let Some(value) = vc_issuer {
        response["vcIssuerAuthorization"] = json!({
            "authorizedCredentialTypes": value.authorized_credential_types,
            "credentialStatusEndpoint": value.credential_status_endpoint,
            "governancePolicyHash": value.governance_policy_hash,
        });
    }
    Ok(Json(response))
}

async fn api_credential_status_by_id(
    State(state): State<AppState>,
    AxumPath(status_id): AxumPath<String>,
) -> ApiResult<Value> {
    if status_id.len() != 32 || !status_id.bytes().all(|value| value.is_ascii_hexdigit()) {
        return Err(ApiError::not_found("credential_status_not_found"));
    }
    let authorization_state = current_authorization_state(&state);
    for (subject_did, issuance) in &authorization_state.credential_issuance {
        if let Some(generation) = issuance
            .ledger
            .credentials
            .values()
            .find(|generation| generation.status_id == status_id)
        {
            let effective_state = if generation.status == CredentialGenerationStatus::Revoked {
                "revoked"
            } else if state.config.security.credential_revocation.enabled {
                authorization_credential_governance_state(
                    &authorization_state,
                    subject_did,
                    state.config.security.trust_indexer.enabled,
                )
            } else {
                "active"
            };
            let updated_at = generation.status_updated_at.unwrap_or(generation.issued_at);
            return Ok(Json(json!({
                "issuerDid": state.root_did,
                "credentialId": generation.credential_id,
                "subjectDid": subject_did,
                "state": effective_state,
                "reasonCode": generation.reason,
                "replacementCredentialId": generation.replacement_credential_id,
                "updatedAt": updated_at,
                "nextUpdate": Utc::now() + chrono::Duration::seconds(30),
            })));
        }
    }
    Err(ApiError::not_found("credential_status_not_found"))
}

fn authorization_credential_governance_state<'a>(
    authorization_state: &'a AuthorizationState,
    subject_did: &str,
    require_projection: bool,
) -> &'a str {
    let key_suffix = format!(":{subject_did}");
    if let Some(projection) = authorization_state
        .governance_projections
        .iter()
        .find_map(|(key, projection)| key.ends_with(&key_suffix).then_some(projection))
    {
        return match projection.status {
            1 => "active",
            2 => "suspended",
            3 => "revoked",
            _ => "unknown",
        };
    }
    if require_projection {
        return "unknown";
    }
    let local = authorization_state
        .registrars
        .get(subject_did)
        .map(|entry| entry.status.as_str())
        .or_else(|| {
            authorization_state
                .discovery_nodes
                .get(subject_did)
                .map(|entry| entry.status.as_str())
        })
        .or_else(|| {
            authorization_state
                .vc_issuers
                .get(subject_did)
                .map(|entry| entry.status.as_str())
        });
    match local {
        Some("active") => "active",
        Some("suspended") => "suspended",
        Some("revoked") => "revoked",
        _ => "unknown",
    }
}

async fn api_discovery_nodes(State(state): State<AppState>) -> ApiResult<Value> {
    let authorization_state = current_authorization_state(&state);
    let items: Vec<Value> = authorization_state
        .discovery_nodes
        .into_iter()
        .map(|(did, entry)| {
            json!({
                "did": did,
                "status": entry.status,
                "didDocumentHash": entry.did_document_hash,
                "authorizedDomains": entry.authorized_domains,
                "tagTreeVersion": entry.tag_tree_version,
                "updatedAt": entry.updated_at
            })
        })
        .collect();
    let items = if items.is_empty() {
        let bulletin = read_bulletin(&state).map_err(ApiError::internal)?;
        bulletin
            .events
            .iter()
            .filter(|event| {
                matches!(
                    event.core.event_type,
                    BulletinEventType::DiscoveryNodeAuthorized
                        | BulletinEventType::DiscoveryNodeDomainsUpdated
                        | BulletinEventType::DiscoveryNodeRevoked
                )
            })
            .map(|event| {
                json!({
                    "did": event.core.subject_did,
                    "eventType": event.core.event_type,
                    "sequence": event.core.sequence,
                    "payload": event.core.payload
                })
            })
            .collect::<Vec<_>>()
    } else {
        items
    };
    Ok(Json(json!({ "items": items })))
}

async fn api_discovery_detail(
    State(state): State<AppState>,
    AxumPath(did): AxumPath<String>,
) -> ApiResult<Value> {
    let bulletin = read_bulletin(&state).map_err(ApiError::internal)?;
    let latest_domains = bulletin
        .events
        .iter()
        .rev()
        .find(|event| {
            event.core.subject_did == did
                && matches!(
                    event.core.event_type,
                    BulletinEventType::DiscoveryNodeDomainsUpdated
                )
        })
        .map(|event| event.core.payload.clone())
        .unwrap_or_else(|| json!({"authorizedDomains": []}));
    Ok(Json(json!({
        "did": did,
        "status": latest_node_status(&bulletin, &did),
        "latestDomains": latest_domains,
        "events": bulletin.events.iter().filter(|event| event.core.subject_did == did).map(|event| json!({
            "sequence": event.core.sequence,
            "eventType": event.core.event_type,
            "payload": event.core.payload
        })).collect::<Vec<_>>()
    })))
}

async fn api_resource_versions(
    State(state): State<AppState>,
    AxumPath(did): AxumPath<String>,
    Query(query): Query<ResourceVersionsQuery>,
) -> ApiResult<Value> {
    let limit = query.limit.unwrap_or(ROOT_DEFAULT_PAGE_SIZE);
    if limit == 0 || limit > ROOT_MAX_PAGE_SIZE {
        return Err(ApiError::bad_request(
            "invalid_resource_versions_page_limit",
        ));
    }
    if state.sqlite.is_some() || state.postgres.is_some() {
        let page =
            repository::resource_versions_impl(&state, &did, query.after_version.as_deref(), limit)
                .await
                .map_err(ApiError::internal)?;
        return Ok(Json(json!({
            "did": did,
            "items": page.items,
            "count": page.items.len(),
            "nextVersion": page.next_version,
            "hasMore": page.has_more
        })));
    }
    let prefix = format!(
        "archive/{}",
        did_to_file_name(&did).trim_end_matches(".json")
    );
    let index = state
        .data
        .read::<Value>(format!("{prefix}/index.json"))
        .ok()
        .and_then(|value| value.as_array().cloned())
        .unwrap_or_default();
    let mut items = index;
    if let Some(after_version) = query.after_version.as_deref() {
        items.retain(|item| {
            item.get("packageVersion")
                .and_then(Value::as_str)
                .is_some_and(|version| version > after_version)
        });
    }
    let has_more = items.len() > limit as usize;
    items.truncate(limit as usize);
    let next_version = if has_more {
        items
            .last()
            .and_then(|item| item.get("packageVersion"))
            .cloned()
    } else {
        None
    };
    Ok(Json(json!({
        "did": did,
        "items": items,
        "count": items.len(),
        "nextVersion": next_version,
        "hasMore": has_more
    })))
}

async fn api_resource_version_detail(
    State(state): State<AppState>,
    AxumPath((did, version)): AxumPath<(String, String)>,
) -> ApiResult<Value> {
    if state.sqlite.is_some() || state.postgres.is_some() {
        let row = repository::resource_version_detail_impl(&state, &did, &version)
            .await
            .map_err(ApiError::internal)?;
        let Some((package, accepted_at)) = row else {
            return Ok(Json(json!({
                "did": did,
                "version": version,
                "didDocument": Value::Null,
                "metadata": Value::Null,
                "package": Value::Null
            })));
        };
        return Ok(Json(json!({
            "did": did,
            "version": version,
            "acceptedAt": accepted_at,
            "didDocument": package.did_document,
            "metadata": package.metadata,
            "package": package
        })));
    }
    let prefix = format!(
        "resources/{}/{}",
        did_to_file_name(&did).trim_end_matches(".json"),
        version
    );
    let did_document: Option<DidDocument> =
        state.data.read(format!("{prefix}/did-document.json")).ok();
    let metadata: Option<ResourceMetadata> =
        state.data.read(format!("{prefix}/metadata.json")).ok();
    let package: Option<ResourcePackage> = state
        .data
        .read(format!("{prefix}/resource-package.json"))
        .ok();
    Ok(Json(json!({
        "did": did,
        "version": version,
        "didDocument": did_document,
        "metadata": metadata,
        "package": package
    })))
}

async fn api_mark_cdn_publication_jobs_published(
    headers: HeaderMap,
    State(state): State<AppState>,
    Json(request): Json<MarkCdnPublicationJobsPublishedRequest>,
) -> ApiResult<Value> {
    let started = Instant::now();
    let _principal = require_admin(&headers, &state)?;
    if request.jobs.is_empty() {
        return Err(ApiError::bad_request("empty_jobs"));
    }
    if request.jobs.len() > MAX_CDN_PUBLICATION_JOB_REQUESTS {
        return Err(ApiError::bad_request("too_many_jobs"));
    }
    let job_keys = request
        .jobs
        .iter()
        .map(|job| job.job_key.trim().to_owned())
        .collect::<Vec<_>>();
    if job_keys.iter().any(|job_key| job_key.is_empty()) {
        return Err(ApiError::bad_request("empty_job_key"));
    }
    if job_keys
        .iter()
        .any(|job_key| job_key.len() > MAX_CDN_PUBLICATION_JOB_KEY_BYTES)
    {
        return Err(ApiError::bad_request("job_key_too_long"));
    }
    let authorization_state = current_authorization_state(&state);
    let completion = repository::complete_cdn_publication_jobs_impl(
        &state,
        &request.jobs,
        &authorization_state.discovery_nodes,
        &state.tag_tree,
    )
    .await
    .map_err(|err| {
        let message = err.to_string();
        if message.contains("unknown_cdn_publication_job") {
            ApiError::bad_request(message)
        } else {
            ApiError::internal(err)
        }
    })?;
    invalidate_status_counts_cache(&state);
    let total_elapsed_ms = started.elapsed().as_millis();
    record_mark_published_runtime(
        &state,
        MarkPublishedRuntimeSample {
            job_count: completion.marked_count,
            fetch_elapsed_ms: completion.fetch_elapsed_ms,
            fetch_sql_elapsed_ms: completion.fetch_sql_elapsed_ms,
            watermark_match_elapsed_ms: completion.watermark_match_elapsed_ms,
            update_elapsed_ms: completion.update_elapsed_ms,
            watermark_elapsed_ms: completion.watermark_elapsed_ms,
            store_items_elapsed_ms: completion.store_items_elapsed_ms,
            upsert_targets_elapsed_ms: completion.upsert_targets_elapsed_ms,
            delete_jobs_elapsed_ms: completion.delete_jobs_elapsed_ms,
            total_elapsed_ms,
        },
    );
    if completion.advanced_discovery_count > 0 {
        signal_worker_event(&state, false);
    }
    Ok(Json(json!({
        "status": "ok",
        "markedCount": completion.marked_count,
        "storedNotificationCount": completion.stored_notification_count,
        "advancedDiscoveryCount": completion.advanced_discovery_count,
        "timing": {
            "fetchElapsedMs": completion.fetch_elapsed_ms,
            "fetchSqlElapsedMs": completion.fetch_sql_elapsed_ms,
            "watermarkMatchElapsedMs": completion.watermark_match_elapsed_ms,
            "updateElapsedMs": completion.update_elapsed_ms,
            "watermarkElapsedMs": completion.watermark_elapsed_ms,
            "storeItemsElapsedMs": completion.store_items_elapsed_ms,
            "upsertTargetsElapsedMs": completion.upsert_targets_elapsed_ms,
            "deleteJobsElapsedMs": completion.delete_jobs_elapsed_ms,
            "totalElapsedMs": total_elapsed_ms
        }
    })))
}

async fn api_cdn_publication_jobs_packages(
    headers: HeaderMap,
    State(state): State<AppState>,
    Json(request): Json<CdnPublicationJobsPackageRequest>,
) -> ApiResult<Value> {
    let _principal = require_admin(&headers, &state)?;
    if request.jobs.is_empty() {
        return Err(ApiError::bad_request("empty_jobs"));
    }
    if request.jobs.len() > MAX_CDN_PUBLICATION_JOB_REQUESTS {
        return Err(ApiError::bad_request("too_many_jobs"));
    }
    let job_keys = request
        .jobs
        .iter()
        .map(|job| job.job_key.trim().to_owned())
        .collect::<Vec<_>>();
    if job_keys.iter().any(|job_key| job_key.is_empty()) {
        return Err(ApiError::bad_request("empty_job_key"));
    }
    if job_keys
        .iter()
        .any(|job_key| job_key.len() > MAX_CDN_PUBLICATION_JOB_KEY_BYTES)
    {
        return Err(ApiError::bad_request("job_key_too_long"));
    }
    let packages = resource_packages_for_jobs(&state, &job_keys)
        .await
        .map_err(|err| match err.to_string().as_str() {
            "resource_package_too_large" | "batch_response_too_large" => {
                ApiError::bad_request(err.to_string())
            }
            _ => ApiError::internal(err),
        })?;
    let mut response_bytes = 0_usize;
    let mut items = Vec::new();
    for job_key in &job_keys {
        let Some((package, publication_cursor)) = packages.get(job_key) else {
            continue;
        };
        let item = json!({
                    "jobKey": job_key,
                    "publicationCursor": publication_cursor,
                    "resourceDid": package.resource_did,
                    "packageVersion": package.package_version,
                    "packageHash": package.package_hash,
                    "didDocumentHash": package.did_document_hash,
                    "metadataHash": package.metadata_hash,
                    "package": package
        });
        let item_bytes = serde_json::to_vec(&item).map_err(ApiError::internal)?.len();
        if item_bytes > MAX_CDN_PUBLICATION_PACKAGE_BYTES {
            return Err(ApiError::bad_request("resource_package_too_large"));
        }
        if response_bytes.saturating_add(item_bytes) > MAX_CDN_PUBLICATION_RESPONSE_BYTES {
            return Err(ApiError::bad_request("batch_response_too_large"));
        }
        response_bytes = response_bytes.saturating_add(item_bytes);
        items.push(item);
    }
    Ok(Json(json!({
        "status": "ok",
        "requestedCount": request.jobs.len(),
        "foundCount": items.len(),
        "items": items
    })))
}

async fn api_cdn_publish_queue(State(state): State<AppState>) -> ApiResult<Value> {
    let queue = read_cdn_queue(&state).await.map_err(ApiError::internal)?;
    Ok(Json(json!({ "items": queue, "count": queue.len() })))
}

async fn api_discovery_notify_queue(State(state): State<AppState>) -> ApiResult<Value> {
    let queue = read_discovery_queue(&state)
        .await
        .map_err(ApiError::internal)?;
    Ok(Json(json!({ "items": queue, "count": queue.len() })))
}

async fn api_capability_tree(State(state): State<AppState>) -> ApiResult<CapabilityTagTree> {
    Ok(Json(state.tag_tree.as_ref().clone()))
}

async fn api_validate_tags(
    State(state): State<AppState>,
    Json(payload): Json<Value>,
) -> ApiResult<Value> {
    let tags = payload["capabilityTags"]
        .as_array()
        .cloned()
        .unwrap_or_default()
        .into_iter()
        .filter_map(|value| value.as_str().map(ToOwned::to_owned))
        .collect::<Vec<_>>();
    let custom_tags = tags
        .iter()
        .filter(|tag| state.tag_tree.normalize_tag(tag).is_none())
        .cloned()
        .collect::<Vec<_>>();
    let canonical_tags = tags
        .iter()
        .filter_map(|tag| state.tag_tree.normalize_tag(tag).map(ToOwned::to_owned))
        .collect::<Vec<_>>();
    Ok(Json(json!({
        "valid": true,
        "canonicalTags": canonical_tags,
        "customTags": custom_tags,
        "note": "Capability tree tags are recommended for network-wide coarse discovery. Custom tags are allowed and can be used for later fine-grained filtering."
    })))
}

async fn api_bulletin_events(
    State(state): State<AppState>,
    Query(query): Query<BulletinEventsQuery>,
) -> ApiResult<Value> {
    let limit = query.limit.unwrap_or(ROOT_DEFAULT_PAGE_SIZE);
    if limit == 0 || limit > ROOT_MAX_PAGE_SIZE {
        return Err(ApiError::bad_request("invalid_bulletin_page_limit"));
    }
    if state.sqlite.is_some() || state.postgres.is_some() {
        let page = repository::bulletin_events_page_impl(&state, query.after, limit)
            .map_err(ApiError::internal)?;
        return Ok(Json(json!({
            "items": page.items,
            "count": page.items.len(),
            "next": page.next,
            "hasMore": page.has_more
        })));
    }
    let bulletin = read_bulletin(&state).map_err(ApiError::internal)?;
    let mut items = bulletin
        .events
        .into_iter()
        .filter(|event| query.after.is_none_or(|after| event.core.sequence > after))
        .map(|event| serde_json::to_value(event).map_err(ApiError::internal))
        .collect::<Result<Vec<_>, _>>()?;
    let has_more = items.len() > limit as usize;
    items.truncate(limit as usize);
    let next = items
        .last()
        .and_then(|item| item.get("core"))
        .and_then(|core| core.get("sequence"))
        .cloned();
    Ok(Json(json!({
        "items": items,
        "count": items.len(),
        "next": if has_more { next } else { None },
        "hasMore": has_more
    })))
}

async fn api_bulletin_event_detail(
    State(state): State<AppState>,
    AxumPath(sequence): AxumPath<u64>,
) -> ApiResult<Value> {
    let bulletin = read_bulletin(&state).map_err(ApiError::internal)?;
    let event = bulletin
        .events
        .into_iter()
        .find(|event| event.core.sequence == sequence);
    Ok(Json(json!({ "event": event })))
}

fn latest_node_status(bulletin: &Bulletin, did: &str) -> String {
    if bulletin.events.iter().any(|event| {
        event.core.subject_did == did
            && matches!(event.core.event_type, BulletinEventType::NodeRevoked)
    }) {
        "revoked".to_owned()
    } else {
        "active".to_owned()
    }
}

fn load_authorized_registrar_entry(
    state: &AppState,
    did: &str,
) -> std::result::Result<NodeAuthorizationState, String> {
    let authorization_state = current_authorization_state(state);
    let entry = authorization_state
        .registrars
        .get(did)
        .cloned()
        .ok_or_else(|| "registrar_not_authorized".to_owned())?;
    if entry.status != "active" {
        return Err("registrar_not_authorized".to_owned());
    }
    Ok(entry)
}

fn load_authorized_registrar_document(state: &AppState, did: &str) -> Result<DidDocument> {
    let entry = load_authorized_registrar_entry(state, did).map_err(|err| anyhow!(err))?;
    entry
        .did_document_snapshot
        .ok_or_else(|| anyhow!("authorized_registrar_document_missing"))
}

fn validate_authorized_domain_list(domains: &[String]) -> std::result::Result<(), String> {
    if domains.iter().any(|domain| domain == "*") {
        return if domains.len() == 1 {
            Ok(())
        } else {
            Err("invalid_authorized_domains".to_owned())
        };
    }
    for domain in domains {
        if domain.trim().is_empty()
            || domain != domain.trim()
            || domain.contains("..")
            || domain.starts_with('.')
            || domain.ends_with('.')
        {
            return Err("invalid_authorized_domains".to_owned());
        }
    }
    if domains.windows(2).any(|pair| pair[0] >= pair[1]) {
        return Err("invalid_authorized_domains".to_owned());
    }
    Ok(())
}

fn authorized_domain_covers(granted: &str, requested: &str) -> bool {
    granted == requested
        || requested
            .strip_prefix(granted)
            .is_some_and(|suffix| suffix.starts_with('.'))
}

fn authorized_domains_cover(granted: &[String], requested: &[String]) -> bool {
    if requested.is_empty() {
        return true;
    }
    if granted.iter().any(|domain| domain == "*") {
        return true;
    }
    if granted.is_empty() {
        return false;
    }
    requested.iter().all(|requested_domain| {
        granted
            .iter()
            .any(|granted_domain| authorized_domain_covers(granted_domain, requested_domain))
    })
}

fn validate_resource_authorized_domains(
    resource_domains: &[String],
    registrar_domains: &[String],
) -> std::result::Result<(), String> {
    if resource_domains.is_empty() {
        return Err("resource_domains_required".to_owned());
    }
    validate_authorized_domain_list(resource_domains)?;
    validate_authorized_domain_list(registrar_domains)?;
    if !authorized_domains_cover(registrar_domains, resource_domains) {
        return Err("unauthorized_domains".to_owned());
    }
    Ok(())
}

fn governance_subject_type_for_role(
    role: &str,
) -> std::result::Result<GovernanceSubjectType, String> {
    match role {
        "registrar" | "Registrar" | "Registrar Node" | "registrar-node" => {
            Ok(GovernanceSubjectType::Registrar)
        }
        "discovery" | "Discovery" | "Discovery Node" | "discovery-node" => {
            Ok(GovernanceSubjectType::Discovery)
        }
        "vc_issuer" | "vc-issuer" | "VC Issuer" | "third-party-vc-issuer" => {
            Ok(GovernanceSubjectType::VcIssuer)
        }
        _ => Err("unsupported_infrastructure_role".to_owned()),
    }
}

async fn validate_authorization_vc_issue_request(
    state: &AppState,
    request: &InfrastructureAuthorizationVcIssueRequest,
    subject_type: GovernanceSubjectType,
    did_document_stable_hash: &str,
) -> std::result::Result<(), String> {
    request.payload.issuance.validate()?;
    if request.payload.subject_did.trim().is_empty() {
        return Err("missing_subject_did".to_owned());
    }
    if !request.payload.subject_did.starts_with("did:oan:") {
        return Err("unsupported_subject_did_method".to_owned());
    }
    validate_infrastructure_did_prefix(
        &state.root_did,
        subject_type,
        &request.payload.subject_did,
    )?;
    validate_infrastructure_suffix_prefix_unique(
        state,
        subject_type,
        &request.payload.subject_did,
    )?;
    if request.payload.did_document.id != request.payload.subject_did {
        return Err("did_document_subject_mismatch".to_owned());
    }
    if did_document_stable_hash.trim().is_empty() {
        return Err("missing_did_document_stable_hash".to_owned());
    }
    validate_infrastructure_did_document_profile(&request.payload, subject_type)?;
    let policy = TrustedUpstreamPolicy {
        expected_purpose: PURPOSE_INFRASTRUCTURE_AUTHORIZATION_VC_ISSUE.to_owned(),
        expected_method: "POST".to_owned(),
        expected_path: PATH_ROOT_INFRASTRUCTURE_AUTHORIZATION_VCS_ISSUE.to_owned(),
        expected_audience: state.root_did.clone(),
        max_clock_skew_seconds: state
            .config
            .security
            .trusted_upstream
            .max_clock_skew_seconds,
        nonce_ttl_seconds: state.config.security.trusted_upstream.nonce_ttl_seconds,
        nonce_store_path: state.config.paths.request_nonce_file.clone(),
    };
    verify_trusted_upstream_envelope(
        state,
        &request.upstream_auth,
        &request.payload,
        &request.payload.subject_did,
        &request.payload.did_document,
        &policy,
    )
    .await
    .map_err(|err| err.to_string())?;
    if matches!(
        subject_type,
        GovernanceSubjectType::Registrar | GovernanceSubjectType::Discovery
    ) && request.payload.authorized_domains.is_empty()
    {
        return Err("infrastructure_authorized_domains_required".to_owned());
    }
    if subject_type == GovernanceSubjectType::VcIssuer
        && !request.payload.authorized_domains.is_empty()
    {
        return Err("vc_issuer_authorized_domains_forbidden".to_owned());
    }
    if subject_type == GovernanceSubjectType::VcIssuer {
        validate_vc_issuer_policy(
            request
                .payload
                .vc_issuer_policy
                .as_ref()
                .ok_or_else(|| "vc_issuer_policy_required".to_owned())?,
        )?;
    } else if request.payload.vc_issuer_policy.is_some() {
        return Err("vc_issuer_policy_forbidden".to_owned());
    }
    if let Some(claimed_hash) =
        did_document_chain_governance_stable_hash(&request.payload.did_document)
    {
        if claimed_hash != did_document_stable_hash {
            return Err("did_document_stable_hash_claim_mismatch".to_owned());
        }
    }
    Ok(())
}

fn normalize_hash_claim(value: &str) -> std::result::Result<String, String> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return Err("missing_did_document_stable_hash".to_owned());
    }
    let normalized = if trimmed.starts_with("sha256:") {
        trimmed.to_owned()
    } else {
        format!("sha256:{trimmed}")
    };
    let hex = normalized.trim_start_matches("sha256:");
    if hex.len() != 64 || !hex.chars().all(|ch| ch.is_ascii_hexdigit()) {
        return Err("invalid_did_document_stable_hash".to_owned());
    }
    Ok(normalized.to_ascii_lowercase())
}

fn normalize_chain_metadata_hash(value: &str) -> String {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    if trimmed.starts_with("sha256:") {
        trimmed.to_ascii_lowercase()
    } else {
        format!("sha256:{}", trimmed.to_ascii_lowercase())
    }
}

fn validate_infrastructure_did_prefix(
    root_did: &str,
    _subject_type: GovernanceSubjectType,
    did: &str,
) -> std::result::Result<(), String> {
    let root =
        oan_did_oan::DidOan::parse(root_did).map_err(|_| "root_did_format_mismatch".to_owned())?;
    let subject = oan_did_oan::DidOan::parse(did)
        .map_err(|_| "infrastructure_did_format_mismatch".to_owned())?;
    if subject.routing_code() != root.suffix_code().get(..5).unwrap_or_default() {
        return Err("infrastructure_routing_code_mismatch".to_owned());
    }
    Ok(())
}

fn validate_infrastructure_suffix_prefix_unique(
    state: &AppState,
    subject_type: GovernanceSubjectType,
    did: &str,
) -> std::result::Result<(), String> {
    let subject = oan_did_oan::DidOan::parse(did)
        .map_err(|_| "infrastructure_did_format_mismatch".to_owned())?;
    let prefix = subject.suffix_code().get(..5).unwrap_or_default();
    let authorization_state = state
        .authorization_state
        .lock()
        .map_err(|_| "authorization_state_unavailable".to_owned())?;
    let documents = match subject_type {
        GovernanceSubjectType::Registrar => authorization_state
            .registrars
            .values()
            .filter_map(|entry| {
                (entry.status == "active")
                    .then_some(entry.did_document_snapshot.as_ref())
                    .flatten()
            })
            .collect::<Vec<_>>(),
        GovernanceSubjectType::Discovery => authorization_state
            .discovery_nodes
            .values()
            .filter_map(|entry| {
                (entry.status == "active")
                    .then_some(entry.did_document_snapshot.as_ref())
                    .flatten()
            })
            .collect::<Vec<_>>(),
        GovernanceSubjectType::VcIssuer => authorization_state
            .vc_issuers
            .values()
            .filter_map(|entry| {
                (entry.status == "active")
                    .then_some(entry.did_document_snapshot.as_ref())
                    .flatten()
            })
            .collect::<Vec<_>>(),
    };
    for document in documents {
        if document.id != did
            && oan_did_oan::DidOan::parse(&document.id)
                .ok()
                .map(|value| value.suffix_code()[..5].to_owned())
                == Some(prefix.to_owned())
        {
            return Err("infrastructure_suffix_prefix_conflict".to_owned());
        }
    }
    Ok(())
}

fn validate_infrastructure_did_document_profile(
    payload: &InfrastructureAuthorizationVcIssuePayload,
    subject_type: GovernanceSubjectType,
) -> std::result::Result<(), String> {
    let did_document = &payload.did_document;
    if did_document.verification_method.is_empty() {
        return Err("did_document_verification_method_required".to_owned());
    }
    let key_id = format!("{}#key-1", payload.subject_did);
    if !did_document
        .verification_method
        .iter()
        .any(|method| method.id == key_id && method.controller == payload.subject_did)
    {
        return Err("did_document_primary_key_required".to_owned());
    }
    if !did_document.authentication.iter().any(|id| id == &key_id) {
        return Err("did_document_authentication_key_required".to_owned());
    }
    if !did_document.assertion_method.iter().any(|id| id == &key_id) {
        return Err("did_document_assertion_key_required".to_owned());
    }
    let metadata = did_document
        .oan_metadata
        .as_ref()
        .ok_or_else(|| "did_document_oan_metadata_required".to_owned())?;
    if metadata.subject_type != SubjectType::InfrastructureNode {
        return Err("did_document_infrastructure_metadata_required".to_owned());
    }
    let expected_resource_type = match subject_type {
        GovernanceSubjectType::Registrar => ResourceType::RegistrarNode,
        GovernanceSubjectType::Discovery => ResourceType::DiscoveryNode,
        GovernanceSubjectType::VcIssuer => ResourceType::VcIssuerNode,
    };
    if metadata.resource_type != expected_resource_type {
        return Err("did_document_infrastructure_role_mismatch".to_owned());
    }
    did_document
        .validate_infrastructure_profile(expected_resource_type.clone())
        .map_err(|_| "did_document_infrastructure_profile_invalid".to_owned())?;
    verify_did_document_for_wire_blocking(
        serde_json::to_value(did_document).map_err(|_| "did_document_proof_invalid".to_owned())?,
    )
    .map_err(|_| "did_document_proof_invalid".to_owned())?;
    let expected_service_type = match subject_type {
        GovernanceSubjectType::Registrar => "OANRegistrarService",
        GovernanceSubjectType::Discovery => "OANDiscoveryService",
        GovernanceSubjectType::VcIssuer => "OANVcIssuerService",
    };
    let service = did_document
        .service
        .iter()
        .find(|service| service.service_type == expected_service_type)
        .ok_or_else(|| "did_document_service_type_mismatch".to_owned())?;
    if let Some(endpoint) = payload.endpoint.as_deref() {
        if service.service_endpoint != endpoint {
            return Err("did_document_endpoint_mismatch".to_owned());
        }
    }
    if matches!(
        subject_type,
        GovernanceSubjectType::Registrar | GovernanceSubjectType::Discovery
    ) {
        let metadata_domains = metadata.authorized_domains.clone();
        let mut request_domains = payload.authorized_domains.clone();
        let mut metadata_domains_sorted = metadata_domains;
        request_domains.sort();
        metadata_domains_sorted.sort();
        if request_domains != metadata_domains_sorted {
            return Err("did_document_authorized_domains_mismatch".to_owned());
        }
    }
    Ok(())
}

fn did_document_hash_for_root(state: &AppState, did_document: &DidDocument) -> Result<String> {
    hash_json_with_suite(state.signing_key.crypto_suite(), did_document)
        .map(|hash| format_hash("sha256", &hash))
        .map_err(Into::into)
}


fn did_document_chain_governance_stable_hash(did_document: &DidDocument) -> Option<String> {
    did_document
        .oan_metadata
        .as_ref()
        .and_then(|metadata| metadata.extra.get("chainGovernance"))
        .and_then(|value| value.get("didDocumentStableHash"))
        .and_then(Value::as_str)
        .map(ToOwned::to_owned)
}

async fn root_credential_issuance_fact_digest(
    state: &AppState,
    subject_type: GovernanceSubjectType,
    payload: &InfrastructureAuthorizationVcIssuePayload,
    did_document_stable_hash: &str,
) -> Result<String> {
    if !state.config.security.trust_indexer.enabled {
        return Ok(did_document_stable_hash.to_owned());
    }
    let governance = ensure_governance_active(state, subject_type, &payload.subject_did)
        .await
        .map_err(|error| anyhow!(error))?;
    let subject = fetch_governance_subject_record(state, subject_type, &payload.subject_did)
        .await
        .map_err(|error| anyhow!(error))?;
    validate_governance_subject_binding(subject_type, payload, did_document_stable_hash, &subject)
        .map_err(|error| anyhow!(error))?;
    let indexer = fetch_trust_indexer_status(state)
        .await
        .map_err(|error| anyhow!(error))?;
    let facts = json!({
        "didDocumentStableHash": did_document_stable_hash,
        "governance": governance,
        "subject": subject,
        "indexer": indexer,
    });
    Ok(format!(
        "sha256:{}",
        hash_json_with_suite(state.signing_key.crypto_suite(), &facts)?
    ))
}

async fn issue_root_authorization_credential(
    state: &AppState,
    subject_type: GovernanceSubjectType,
    payload: &InfrastructureAuthorizationVcIssuePayload,
    did_document_stable_hash: &str,
    issuer_lease: Option<&CredentialIssuerLease>,
) -> Result<OanInfrastructureAuthorizationCredential> {
    let request_digest = format!(
        "sha256:{}",
        hash_json_with_suite(state.signing_key.crypto_suite(), payload)?
    );
    let operation = match payload.issuance.operation {
        CredentialIssueOperation::InitialIssue => "initial_issue",
        CredentialIssueOperation::Reissue => "reissue",
    };
    let scope = format!(
        "{}|{}|{}|{}|{}",
        state.root_did,
        payload.subject_did,
        payload.role,
        operation,
        payload.issuance.idempotency_key
    );
    {
        let _guard = ROOT_CREDENTIAL_ISSUANCE_LOCK.lock().await;
        let authorization_state = current_authorization_state(state);
        if let Some(issuance) = authorization_state
            .credential_issuance
            .get(&payload.subject_did)
        {
            if let Some(result) = issuance.ledger.idempotency.get(&scope) {
                if result.request_digest != request_digest {
                    return Err(anyhow!("credential_issue_idempotency_conflict"));
                }
                let stored = issuance
                    .responses
                    .get(&scope)
                    .cloned()
                    .ok_or_else(|| anyhow!("credential_issue_result_missing"))?;
                let credential: OanInfrastructureAuthorizationCredential =
                    serde_json::from_value(stored).map_err(anyhow::Error::from)?;
                state.data.write(
                    root_authorization_vc_path(&payload.subject_did),
                    &credential,
                )?;
                return Ok(credential);
            }
        }
    }
    let issuance_fact_digest = root_credential_issuance_fact_digest(
        state,
        subject_type,
        payload,
        did_document_stable_hash,
    )
    .await?;
    let (intent_id, credential_id, status_id, issued_at) = {
        let _guard = ROOT_CREDENTIAL_ISSUANCE_LOCK.lock().await;
        let mut authorization_state = current_authorization_state(state);
        let issuance = root_issuance_state(state, &mut authorization_state, &payload.subject_did)?;
        if let Some(result) = issuance.ledger.idempotency.get(&scope) {
            if result.request_digest != request_digest {
                return Err(anyhow!("credential_issue_idempotency_conflict"));
            }
            let stored = issuance
                .responses
                .get(&scope)
                .cloned()
                .ok_or_else(|| anyhow!("credential_issue_result_missing"))?;
            let credential: OanInfrastructureAuthorizationCredential =
                serde_json::from_value(stored).map_err(anyhow::Error::from)?;
            state.data.write(
                root_authorization_vc_path(&payload.subject_did),
                &credential,
            )?;
            return Ok(credential);
        }
        if let Some(intent) = issuance.ledger.intents.values().find(|intent| {
            intent.status == CredentialIssuanceIntentStatus::Preparing
                && intent.idempotency_scope == scope
        }) {
            if intent.request_digest != request_digest {
                return Err(anyhow!("credential_issue_idempotency_conflict"));
            }
            (
                intent.intent_id.clone(),
                intent.credential_id.clone(),
                intent.status_id.clone(),
                intent.created_at,
            )
        } else {
            if issuance
                .ledger
                .intents
                .values()
                .any(|intent| intent.status == CredentialIssuanceIntentStatus::Preparing)
            {
                return Err(anyhow!("credential_issue_in_progress"));
            }
            issuance
                .ledger
                .validate_operation(&payload.issuance)
                .map_err(|error| anyhow!(error))?;
            let intent_id = request_id("root-credential-issue-intent");
            let credential_id = format!("urn:uuid:{}", random_uuid_v4());
            let status_id = random_opaque_status_id();
            let issued_at = Utc::now();
            let generation = issuance.ledger.generation + 1;
            issuance.ledger.intents.insert(
                intent_id.clone(),
                CredentialIssuanceIntent {
                    intent_id: intent_id.clone(),
                    operation: payload.issuance.operation,
                    idempotency_scope: scope.clone(),
                    request_digest: request_digest.clone(),
                    fact_digest: issuance_fact_digest.clone(),
                    generation,
                    credential_id: credential_id.clone(),
                    status_id: status_id.clone(),
                    status: CredentialIssuanceIntentStatus::Preparing,
                    created_at: issued_at,
                    completed_at: None,
                },
            );
            assert_credential_issuer_lease(state, issuer_lease).await?;
            persist_authorization_state(state, authorization_state)?;
            (intent_id, credential_id, status_id, issued_at)
        }
    };

    let credential = build_infrastructure_authorization_credential(
        state,
        subject_type,
        payload,
        did_document_stable_hash,
        credential_id,
        status_id,
        issued_at,
    )
    .await?;
    let credential_value = serde_json::to_value(&credential)?;
    let credential_digest = format!(
        "sha256:{}",
        hash_json_with_suite(state.signing_key.crypto_suite(), &credential_value)?
    );
    let response_digest = credential_digest.clone();
    let current_fact_digest = root_credential_issuance_fact_digest(
        state,
        subject_type,
        payload,
        did_document_stable_hash,
    )
    .await;
    {
        let _guard = ROOT_CREDENTIAL_ISSUANCE_LOCK.lock().await;
        let mut authorization_state = current_authorization_state(state);
        let issuance = authorization_state
            .credential_issuance
            .get_mut(&payload.subject_did)
            .ok_or_else(|| anyhow!("credential_issue_intent_missing"))?;
        let intent = issuance
            .ledger
            .intents
            .get(&intent_id)
            .ok_or_else(|| anyhow!("credential_issue_intent_missing"))?;
        if current_fact_digest
            .as_ref()
            .map(|digest| digest != &intent.fact_digest)
            .unwrap_or(true)
        {
            if let Some(intent) = issuance.ledger.intents.get_mut(&intent_id) {
                intent.status = CredentialIssuanceIntentStatus::Stale;
            }
            persist_authorization_state(state, authorization_state)?;
            return Err(anyhow!(
                "credential_issue_intent_stale:{}",
                current_fact_digest
                    .err()
                    .map(|error| error.to_string())
                    .unwrap_or_else(|| "governance_facts_changed".to_owned())
            ));
        }
        issuance
            .ledger
            .complete(&intent_id, credential_digest, response_digest, Utc::now())
            .map_err(|error| anyhow!(error))?;
        issuance.responses.insert(scope, credential_value);
        assert_credential_issuer_lease(state, issuer_lease).await?;
        persist_authorization_state(state, authorization_state)?;
    }
    state.data.write(
        root_authorization_vc_path(&payload.subject_did),
        &credential,
    )?;
    Ok(credential)
}

fn root_issuance_state<'a>(
    state: &AppState,
    authorization_state: &'a mut AuthorizationState,
    subject_did: &str,
) -> Result<&'a mut RootCredentialIssuanceState> {
    if !authorization_state
        .credential_issuance
        .contains_key(subject_did)
    {
        let mut issuance = RootCredentialIssuanceState::default();
        if let Ok(credential) = state
            .data
            .read::<Value>(root_authorization_vc_path(subject_did))
        {
            if oan_credentials::validate_current_credential_structure(&credential).is_ok() {
                let credential_id = credential
                    .get("id")
                    .and_then(Value::as_str)
                    .ok_or_else(|| anyhow!("current_credential_id_missing"))?
                    .to_owned();
                let status_url = credential
                    .pointer("/credentialStatus/id")
                    .and_then(Value::as_str)
                    .ok_or_else(|| anyhow!("current_credential_status_missing"))?;
                let status_id = status_url
                    .trim_end_matches('/')
                    .split('/')
                    .nth_back(1)
                    .ok_or_else(|| anyhow!("current_credential_status_invalid"))?
                    .to_owned();
                let issued_at = credential
                    .get("validFrom")
                    .and_then(Value::as_str)
                    .and_then(|value| DateTime::parse_from_rfc3339(value).ok())
                    .map(|value| value.with_timezone(&Utc))
                    .ok_or_else(|| anyhow!("current_credential_valid_from_invalid"))?;
                let digest = format!(
                    "sha256:{}",
                    hash_json_with_suite(state.signing_key.crypto_suite(), &credential)?
                );
                issuance.ledger.generation = 1;
                issuance.ledger.current_credential_id = Some(credential_id.clone());
                issuance.ledger.credentials.insert(
                    credential_id.clone(),
                    CredentialGenerationRecord {
                        generation: 1,
                        credential_id,
                        status_id,
                        status: CredentialGenerationStatus::Active,
                        reason: None,
                        previous_credential_id: None,
                        replacement_credential_id: None,
                        issued_at,
                        status_updated_at: Some(issued_at),
                        credential_digest: digest,
                    },
                );
            }
        }
        authorization_state
            .credential_issuance
            .insert(subject_did.to_owned(), issuance);
    }
    authorization_state
        .credential_issuance
        .get_mut(subject_did)
        .ok_or_else(|| anyhow!("credential_issue_state_missing"))
}

async fn build_infrastructure_authorization_credential(
    state: &AppState,
    subject_type: GovernanceSubjectType,
    payload: &InfrastructureAuthorizationVcIssuePayload,
    did_document_stable_hash: &str,
    credential_id: String,
    status_id: String,
    issuance_date: DateTime<Utc>,
) -> Result<OanInfrastructureAuthorizationCredential> {
    let verification_method = credential_signing_method(state)?;
    let credential_status = CredentialStatusReference {
        id: format!(
            "{}/credentials/{}/status",
            state
                .config
                .server
                .endpoint
                .as_deref()
                .unwrap_or("http://127.0.0.1:8000"),
            status_id
        ),
        status_type: VC_INFRASTRUCTURE_AUTHORIZATION_STATUS.to_owned(),
        credential_id: Some(credential_id.clone()),
        subject_did: Some(payload.subject_did.clone()),
        issuer_did: Some(state.root_did.clone()),
        extra: Default::default(),
    };
    let vc_issuer_policy = if subject_type == GovernanceSubjectType::VcIssuer {
        Some(
            payload
                .vc_issuer_policy
                .as_ref()
                .ok_or_else(|| anyhow!("vc_issuer_policy_required"))?,
        )
    } else {
        None
    };
    let governance_policy_hash = vc_issuer_policy
        .map(|policy| {
            hash_json_with_suite(CryptoSuite::Ed25519Sha256, policy)
                .map(|value| format!("sha256:{value}"))
        })
        .transpose()?;
    let subject = InfrastructureAuthorizationCredentialSubject {
        id: payload.subject_did.clone(),
        role: subject_type.label().to_owned(),
        subject_type: "infrastructure_node".to_owned(),
        resource_type: format!("{}_node", subject_type.label()),
        endpoint: payload.endpoint.clone(),
        authorized_domains: payload.authorized_domains.clone(),
        did_document_hash: did_document_stable_hash.to_owned(),
        authorized_credential_types: vc_issuer_policy
            .map(|policy| policy.authorized_credential_types.clone()),
        credential_status_endpoint: vc_issuer_policy
            .map(|policy| policy.credential_status_endpoint.clone()),
        governance_policy_hash,
    };
    let unsigned = OanInfrastructureAuthorizationCredential {
        context: OAN_VC_CONTEXTS
            .iter()
            .map(|value| (*value).to_owned())
            .collect(),
        id: credential_id,
        credential_type: vec![
            "VerifiableCredential".to_owned(),
            if subject_type == GovernanceSubjectType::VcIssuer {
                VC_ISSUER_AUTHORIZATION.to_owned()
            } else {
                VC_INFRASTRUCTURE_AUTHORIZATION.to_owned()
            },
        ],
        issuer: state.root_did.clone(),
        valid_from: issuance_date,
        valid_until: Some(issuance_date + chrono::Duration::days(365)),
        credential_subject: subject,
        credential_status: Some(credential_status),
        credential_schema: Some(CredentialSchemaReference {
            id: if subject_type == GovernanceSubjectType::VcIssuer {
                VC_ISSUER_AUTHORIZATION_SCHEMA.to_owned()
            } else {
                format!("https://www.openagenet.xyz/schemas/credentials/{VC_INFRASTRUCTURE_AUTHORIZATION}.json")
            },
            schema_type: "JsonSchema".to_owned(),
        }),
        proof: CredentialProof {
            context: OAN_VC_CONTEXTS.map(str::to_owned).to_vec(),
            proof_type: "DataIntegrityProof".to_owned(),
            cryptosuite: "eddsa-jcs-2022".to_owned(),
            created: issuance_date,
            proof_purpose: "assertionMethod".to_owned(),
            proof_value: "z".to_owned(),
            verification_method: verification_method.clone(),
        },
    };
    let mut payload_without_proof = serde_json::to_value(&unsigned)?;
    payload_without_proof
        .as_object_mut()
        .expect("credential serializes as object")
        .remove("proof");
    let proof = sign_eddsa_jcs_credential(
        &payload_without_proof,
        verification_method,
        issuance_date,
        &state.signing_key,
    )?;
    let credential = OanInfrastructureAuthorizationCredential { proof, ..unsigned };
    validate_infrastructure_authorization_credential(&credential)
        .map_err(|error| anyhow!("invalid infrastructure authorization credential: {error}"))?;
    Ok(credential)
}

fn random_uuid_v4() -> String {
    use rand::RngCore;
    let mut bytes = [0u8; 16];
    rand::rngs::OsRng.fill_bytes(&mut bytes);
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
        bytes[8], bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15]
    )
}

fn random_opaque_status_id() -> String {
    use rand::RngCore;
    let mut bytes = [0u8; 16];
    rand::rngs::OsRng.fill_bytes(&mut bytes);
    bytes.iter().map(|value| format!("{value:02x}")).collect()
}

async fn api_resource_detail(
    State(state): State<AppState>,
    AxumPath(did): AxumPath<String>,
) -> ApiResult<Value> {
    if state.sqlite.is_some() || state.postgres.is_some() {
        let package = repository::latest_resource_detail_impl(&state, &did)
            .await
            .map_err(ApiError::internal)?;
        return Ok(Json(json!({ "resourceDid": did, "package": package })));
    }
    let package: Option<ResourcePackage> = state
        .data
        .read(format!("resource-packages/{}", did_to_file_name(&did)))
        .ok();
    Ok(Json(json!({ "resourceDid": did, "package": package })))
}

async fn api_identity_directory(State(state): State<AppState>) -> ApiResult<Value> {
    let items = read_identity_directory_projections(&state)
        .await
        .map_err(ApiError::internal)?;
    let generated_at = Utc::now().to_rfc3339();
    Ok(Json(json!({
        "version": "1.0",
        "rootDid": state.root_did,
        "generatedAt": generated_at,
        "sourceVersion": items.iter().map(|item| item.directory_revision).max().unwrap_or_default(),
        "nextCursor": null,
        "items": items,
    })))
}

async fn read_identity_directory_projections(
    state: &AppState,
) -> Result<Vec<ForumIdentityDirectoryItem>> {
    if let Some(sqlite) = &state.sqlite {
        let rows = sqlx::query(&format!(
            r#"
            SELECT identity_did, status, resource_count, public_keys_json,
                   updated_at, directory_revision
            FROM {ROOT_IDENTITY_DIRECTORY_TABLE}
            ORDER BY identity_did
            "#
        ))
        .fetch_all(sqlite.pool())
        .await?;
        return rows
            .into_iter()
            .map(|row| {
                Ok(ForumIdentityDirectoryItem {
                    did: row.get::<String, _>(0),
                    status: row.get::<String, _>(1),
                    resource_count: row.get::<i64, _>(2).max(0) as usize,
                    public_keys: serde_json::from_str(&row.get::<String, _>(3))?,
                    updated_at: row.get::<String, _>(4),
                    directory_revision: row.get::<i64, _>(5),
                })
            })
            .collect();
    }
    if let Some(postgres) = &state.postgres {
        let rows = sqlx::query(&format!(
            r#"
            SELECT identity_did, status, resource_count, public_keys_json::text,
                   to_char(updated_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"'),
                   directory_revision
            FROM {ROOT_IDENTITY_DIRECTORY_TABLE}
            ORDER BY identity_did
            "#
        ))
        .fetch_all(postgres.pool())
        .await?;
        return rows
            .into_iter()
            .map(|row| {
                Ok(ForumIdentityDirectoryItem {
                    did: row.get::<String, _>(0),
                    status: row.get::<String, _>(1),
                    resource_count: row.get::<i64, _>(2).max(0) as usize,
                    public_keys: serde_json::from_str(&row.get::<String, _>(3))?,
                    updated_at: row.get::<String, _>(4),
                    directory_revision: row.get::<i64, _>(5),
                })
            })
            .collect();
    }
    Ok(Vec::new())
}

fn parse_identity_timestamp(value: &str) -> Result<DateTime<Utc>> {
    Ok(DateTime::parse_from_rfc3339(value)?.with_timezone(&Utc))
}

fn identity_did_for_package(package: &ResourcePackage) -> Option<String> {
    package
        .did_document
        .oan_metadata
        .as_ref()
        .and_then(|metadata| {
            metadata
                .controller_did
                .as_deref()
                .or(metadata.publisher_did.as_deref())
        })
        .filter(|did| did.starts_with("did:oan:"))
        .map(ToOwned::to_owned)
        .or_else(|| {
            package
                .metadata
                .subject_did
                .as_ref()
                .filter(|did| did.starts_with("did:oan:"))
                .cloned()
        })
        .or_else(|| {
            package
                .resource_did
                .starts_with("did:oan:")
                .then(|| package.resource_did.clone())
        })
}

async fn bootstrap_identity_directory_projection(state: &AppState) -> Result<()> {
    if state.sqlite.is_none() && state.postgres.is_none() {
        return Ok(());
    }
    if identity_directory_is_empty(state).await? {
        upsert_identity_bootstrap_state(state, "resource_projection", "running", 0, None).await?;
        upsert_identity_bootstrap_state(state, "binding_projection", "running", 0, None).await?;
    }
    backfill_identity_resource_projections(state, 100).await?;
    bootstrap_identity_binding_projections(state).await
}

async fn identity_directory_is_empty(state: &AppState) -> Result<bool> {
    if let Some(sqlite) = &state.sqlite {
        return Ok(sqlx::query(&format!(
            "SELECT 1 FROM {ROOT_IDENTITY_DIRECTORY_TABLE} LIMIT 1"
        ))
        .fetch_optional(sqlite.pool())
        .await?
        .is_none());
    }
    if let Some(postgres) = &state.postgres {
        return Ok(sqlx::query(&format!(
            "SELECT 1 FROM {ROOT_IDENTITY_DIRECTORY_TABLE} LIMIT 1"
        ))
        .fetch_optional(postgres.pool())
        .await?
        .is_none());
    }
    Ok(true)
}

async fn bootstrap_identity_binding_projections(state: &AppState) -> Result<()> {
    if identity_bootstrap_status(state, "binding_projection")
        .await?
        .as_deref()
        == Some("complete")
    {
        return Ok(());
    }
    let result = async {
        for binding in load_verified_authority_bindings(state)?.into_values() {
            if binding.status == "active" {
                upsert_identity_binding_projection(state, &binding).await?;
            }
        }
        Ok::<(), anyhow::Error>(())
    }
    .await;
    match result {
        Ok(()) => {
            upsert_identity_bootstrap_state(state, "binding_projection", "complete", 0, None).await
        }
        Err(err) => {
            upsert_identity_bootstrap_state(
                state,
                "binding_projection",
                "failed",
                0,
                Some(&err.to_string()),
            )
            .await?;
            Err(err)
        }
    }
}

async fn identity_bootstrap_status(state: &AppState, name: &str) -> Result<Option<String>> {
    if let Some(sqlite) = &state.sqlite {
        let row = sqlx::query(&format!(
            "SELECT status FROM {ROOT_IDENTITY_BOOTSTRAP_STATE_TABLE} WHERE name = ?"
        ))
        .bind(name)
        .fetch_optional(sqlite.pool())
        .await?;
        return Ok(row.map(|row| row.get::<String, _>(0)));
    }
    if let Some(postgres) = &state.postgres {
        let row = sqlx::query(&format!(
            "SELECT status FROM {ROOT_IDENTITY_BOOTSTRAP_STATE_TABLE} WHERE name = $1"
        ))
        .bind(name)
        .fetch_optional(postgres.pool())
        .await?;
        return Ok(row.map(|row| row.get::<String, _>(0)));
    }
    Ok(None)
}

async fn identity_bootstrap_last_cursor(state: &AppState, name: &str) -> Result<i64> {
    if let Some(sqlite) = &state.sqlite {
        let row = sqlx::query(&format!(
            "SELECT last_cursor FROM {ROOT_IDENTITY_BOOTSTRAP_STATE_TABLE} WHERE name = ?"
        ))
        .bind(name)
        .fetch_optional(sqlite.pool())
        .await?;
        return Ok(row.map(|row| row.get::<i64, _>(0)).unwrap_or_default());
    }
    if let Some(postgres) = &state.postgres {
        let row = sqlx::query(&format!(
            "SELECT last_cursor FROM {ROOT_IDENTITY_BOOTSTRAP_STATE_TABLE} WHERE name = $1"
        ))
        .bind(name)
        .fetch_optional(postgres.pool())
        .await?;
        return Ok(row.map(|row| row.get::<i64, _>(0)).unwrap_or_default());
    }
    Ok(0)
}

async fn upsert_identity_bootstrap_state(
    state: &AppState,
    name: &str,
    status: &str,
    last_cursor: i64,
    last_error: Option<&str>,
) -> Result<()> {
    let updated_at = Utc::now().to_rfc3339();
    if let Some(sqlite) = &state.sqlite {
        sqlx::query(&format!(
            r#"
            INSERT INTO {ROOT_IDENTITY_BOOTSTRAP_STATE_TABLE}(
                name, status, last_cursor, updated_at, last_error
            )
            VALUES (?, ?, ?, ?, ?)
            ON CONFLICT(name)
            DO UPDATE SET
                status = excluded.status,
                last_cursor = excluded.last_cursor,
                updated_at = excluded.updated_at,
                last_error = excluded.last_error
            "#
        ))
        .bind(name)
        .bind(status)
        .bind(last_cursor)
        .bind(&updated_at)
        .bind(last_error)
        .execute(sqlite.pool())
        .await?;
        return Ok(());
    }
    if let Some(postgres) = &state.postgres {
        sqlx::query(&format!(
            r#"
            INSERT INTO {ROOT_IDENTITY_BOOTSTRAP_STATE_TABLE}(
                name, status, last_cursor, updated_at, last_error
            )
            VALUES ($1, $2, $3, $4::timestamptz, $5)
            ON CONFLICT(name)
            DO UPDATE SET
                status = excluded.status,
                last_cursor = excluded.last_cursor,
                updated_at = excluded.updated_at,
                last_error = excluded.last_error
            "#
        ))
        .bind(name)
        .bind(status)
        .bind(last_cursor)
        .bind(&updated_at)
        .bind(last_error)
        .execute(postgres.pool())
        .await?;
    }
    Ok(())
}

async fn bootstrap_resource_projection_done(state: &AppState) -> Result<bool> {
    Ok(identity_bootstrap_status(state, "resource_projection")
        .await?
        .as_deref()
        == Some("complete"))
}

async fn mark_resource_projection_failed(
    state: &AppState,
    cursor: i64,
    error: &anyhow::Error,
) -> Result<()> {
    upsert_identity_bootstrap_state(
        state,
        "resource_projection",
        "failed",
        cursor,
        Some(&error.to_string()),
    )
    .await
}

async fn mark_resource_projection_progress(state: &AppState, cursor: i64) -> Result<()> {
    upsert_identity_bootstrap_state(state, "resource_projection", "running", cursor, None).await
}

async fn mark_resource_projection_complete(state: &AppState, cursor: i64) -> Result<()> {
    upsert_identity_bootstrap_state(state, "resource_projection", "complete", cursor, None).await
}

async fn backfill_identity_resource_projections(state: &AppState, batch_size: i64) -> Result<()> {
    if bootstrap_resource_projection_done(state).await? {
        return Ok(());
    }
    let mut after_cursor = identity_bootstrap_last_cursor(state, "resource_projection").await?;
    loop {
        let batch = latest_identity_backfill_batch(state, after_cursor, batch_size).await?;
        if batch.is_empty() {
            mark_resource_projection_complete(state, after_cursor).await?;
            break;
        }
        for item in batch {
            let item_cursor = item.publication_cursor;
            if let Err(err) = upsert_identity_resource_projection(state, &item.package).await {
                mark_resource_projection_failed(state, after_cursor, &err).await?;
                return Err(err);
            }
            after_cursor = item_cursor;
            mark_resource_projection_progress(state, after_cursor).await?;
        }
    }
    Ok(())
}

struct IdentityBackfillPackage {
    publication_cursor: i64,
    package: ResourcePackage,
}

async fn latest_identity_backfill_batch(
    state: &AppState,
    after_cursor: i64,
    limit: i64,
) -> Result<Vec<IdentityBackfillPackage>> {
    if let Some(sqlite) = &state.sqlite {
        let rows = sqlx::query(&format!(
            r#"
            SELECT versions.publication_cursor, versions.package_json
            FROM {ROOT_SUBJECT_LATEST_TABLE} AS latest
            JOIN {ROOT_SUBJECT_VERSION_TABLE} AS versions
              ON versions.subject_did = latest.subject_did
             AND versions.version = latest.current_version
            WHERE versions.publication_cursor > ?
            ORDER BY versions.publication_cursor
            LIMIT ?
            "#
        ))
        .bind(after_cursor)
        .bind(limit)
        .fetch_all(sqlite.pool())
        .await?;
        return rows
            .into_iter()
            .map(|row| {
                Ok(IdentityBackfillPackage {
                    publication_cursor: row.get::<i64, _>(0),
                    package: serde_json::from_str::<ResourcePackage>(&row.get::<String, _>(1))?,
                })
            })
            .collect();
    }
    if let Some(postgres) = &state.postgres {
        let rows = sqlx::query(&format!(
            r#"
            SELECT versions.publication_cursor, versions.package_json::text
            FROM {ROOT_SUBJECT_LATEST_TABLE} AS latest
            JOIN {ROOT_SUBJECT_VERSION_TABLE} AS versions
              ON versions.subject_did = latest.subject_did
             AND versions.version = latest.current_version
            WHERE versions.publication_cursor > $1
            ORDER BY versions.publication_cursor
            LIMIT $2
            "#
        ))
        .bind(after_cursor)
        .bind(limit)
        .fetch_all(postgres.pool())
        .await?;
        return rows
            .into_iter()
            .map(|row| {
                Ok(IdentityBackfillPackage {
                    publication_cursor: row.get::<i64, _>(0),
                    package: serde_json::from_str::<ResourcePackage>(&row.get::<String, _>(1))?,
                })
            })
            .collect();
    }
    Ok(Vec::new())
}

fn resource_type_label(resource_type: &ResourceType) -> String {
    serde_json::to_value(resource_type)
        .ok()
        .and_then(|value| value.as_str().map(ToOwned::to_owned))
        .unwrap_or_else(|| "unknown".to_owned())
}

fn identity_projection_from_package(
    package: &ResourcePackage,
) -> Option<IdentityResourceProjection> {
    let identity_did = identity_did_for_package(package)?;
    Some(IdentityResourceProjection {
        identity_did,
        resource_did: package.resource_did.clone(),
        resource_type: resource_type_label(&package.resource_type),
        did_document_hash: package.did_document_hash.clone(),
        package_version: package.package_version.clone(),
        publication_cursor: 0,
        accepted_at: Utc::now(),
        eligible: true,
    })
}

async fn upsert_identity_resource_projection(
    state: &AppState,
    package: &ResourcePackage,
) -> Result<()> {
    let Some(mut projection) = identity_projection_from_package(package) else {
        return Ok(());
    };
    let previous_identity_did =
        current_identity_did_for_resource(state, &package.resource_did).await?;
    projection.accepted_at = current_latest_accepted_at(state, &package.resource_did)
        .await?
        .unwrap_or(projection.accepted_at);
    projection.publication_cursor = current_latest_publication_cursor(state, &package.resource_did)
        .await?
        .unwrap_or_default();
    projection.eligible = true;
    let updated_at = Utc::now();
    if let Some(sqlite) = &state.sqlite {
        sqlx::query(&format!(
            r#"
            INSERT INTO {ROOT_IDENTITY_RESOURCE_TABLE}(
                resource_did, identity_did, resource_type, did_document_hash,
                package_version, publication_cursor, accepted_at, eligible, updated_at
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(resource_did)
            DO UPDATE SET
                identity_did = excluded.identity_did,
                resource_type = excluded.resource_type,
                did_document_hash = excluded.did_document_hash,
                package_version = excluded.package_version,
                publication_cursor = excluded.publication_cursor,
                accepted_at = excluded.accepted_at,
                eligible = excluded.eligible,
                updated_at = excluded.updated_at
            "#
        ))
        .bind(&projection.resource_did)
        .bind(&projection.identity_did)
        .bind(&projection.resource_type)
        .bind(&projection.did_document_hash)
        .bind(&projection.package_version)
        .bind(projection.publication_cursor)
        .bind(projection.accepted_at.to_rfc3339())
        .bind(if projection.eligible { 1_i64 } else { 0_i64 })
        .bind(updated_at.to_rfc3339())
        .execute(sqlite.pool())
        .await?;
    } else if let Some(postgres) = &state.postgres {
        sqlx::query(&format!(
            r#"
            INSERT INTO {ROOT_IDENTITY_RESOURCE_TABLE}(
                resource_did, identity_did, resource_type, did_document_hash,
                package_version, publication_cursor, accepted_at, eligible, updated_at
            )
            VALUES ($1, $2, $3, $4, $5, $6, $7::timestamptz, $8, $9::timestamptz)
            ON CONFLICT(resource_did)
            DO UPDATE SET
                identity_did = excluded.identity_did,
                resource_type = excluded.resource_type,
                did_document_hash = excluded.did_document_hash,
                package_version = excluded.package_version,
                publication_cursor = excluded.publication_cursor,
                accepted_at = excluded.accepted_at,
                eligible = excluded.eligible,
                updated_at = excluded.updated_at
            "#
        ))
        .bind(&projection.resource_did)
        .bind(&projection.identity_did)
        .bind(&projection.resource_type)
        .bind(&projection.did_document_hash)
        .bind(&projection.package_version)
        .bind(projection.publication_cursor)
        .bind(projection.accepted_at.to_rfc3339())
        .bind(projection.eligible)
        .bind(updated_at.to_rfc3339())
        .execute(postgres.pool())
        .await?;
    }
    if projection.eligible {
        let keys = public_keys_from_did_document(&package.did_document, &projection.identity_did);
        upsert_identity_directory_entry(state, &projection.identity_did, keys).await?;
    } else {
        refresh_identity_directory_entry_if_exists(state, &projection.identity_did).await?;
    }
    if previous_identity_did.as_deref() != Some(projection.identity_did.as_str()) {
        if let Some(previous_identity_did) = previous_identity_did {
            refresh_identity_directory_entry_if_exists(state, &previous_identity_did).await?;
        }
    }
    Ok(())
}

async fn current_identity_did_for_resource(
    state: &AppState,
    resource_did: &str,
) -> Result<Option<String>> {
    if let Some(sqlite) = &state.sqlite {
        let row = sqlx::query(&format!(
            "SELECT identity_did FROM {ROOT_IDENTITY_RESOURCE_TABLE} WHERE resource_did = ?"
        ))
        .bind(resource_did)
        .fetch_optional(sqlite.pool())
        .await?;
        return Ok(row.map(|row| row.get::<String, _>(0)));
    }
    if let Some(postgres) = &state.postgres {
        let row = sqlx::query(&format!(
            "SELECT identity_did FROM {ROOT_IDENTITY_RESOURCE_TABLE} WHERE resource_did = $1"
        ))
        .bind(resource_did)
        .fetch_optional(postgres.pool())
        .await?;
        return Ok(row.map(|row| row.get::<String, _>(0)));
    }
    Ok(None)
}

fn public_keys_from_did_document(
    document: &DidDocument,
    identity_did: &str,
) -> Vec<ForumIdentityPublicKey> {
    document
        .verification_method
        .iter()
        .filter(|method| method.controller == identity_did)
        .map(|method| ForumIdentityPublicKey {
            id: method.id.clone(),
            controller: method.controller.clone(),
            public_key_jwk: method.public_key_jwk.clone(),
            public_key_multibase: method.public_key_multibase.clone(),
        })
        .collect()
}

async fn refresh_identity_directory_entry_if_exists(
    state: &AppState,
    identity_did: &str,
) -> Result<()> {
    let exists = if let Some(sqlite) = &state.sqlite {
        sqlx::query(&format!(
            "SELECT 1 FROM {ROOT_IDENTITY_DIRECTORY_TABLE} WHERE identity_did = ?"
        ))
        .bind(identity_did)
        .fetch_optional(sqlite.pool())
        .await?
        .is_some()
    } else if let Some(postgres) = &state.postgres {
        sqlx::query(&format!(
            "SELECT 1 FROM {ROOT_IDENTITY_DIRECTORY_TABLE} WHERE identity_did = $1"
        ))
        .bind(identity_did)
        .fetch_optional(postgres.pool())
        .await?
        .is_some()
    } else {
        false
    };
    if exists {
        upsert_identity_directory_entry(state, identity_did, Vec::new()).await?;
    }
    Ok(())
}

async fn upsert_identity_directory_entry(
    state: &AppState,
    identity_did: &str,
    additional_keys: Vec<ForumIdentityPublicKey>,
) -> Result<()> {
    let now = Utc::now().to_rfc3339();
    if let Some(sqlite) = &state.sqlite {
        let row = sqlx::query(&format!(
            "SELECT public_keys_json, directory_revision FROM {ROOT_IDENTITY_DIRECTORY_TABLE} WHERE identity_did = ?"
        ))
        .bind(identity_did)
        .fetch_optional(sqlite.pool())
        .await?;
        let mut keys: Vec<ForumIdentityPublicKey> = row
            .as_ref()
            .map(|row| serde_json::from_str(&row.get::<String, _>(0)))
            .transpose()?
            .unwrap_or_default();
        for key in additional_keys {
            if let Some(existing) = keys.iter_mut().find(|item| item.id == key.id) {
                *existing = key;
            } else {
                keys.push(key);
            }
        }
        let revision = row
            .as_ref()
            .map(|row| row.get::<i64, _>(1))
            .unwrap_or_default()
            + 1;
        let public_keys_json = serde_json::to_string(&keys)?;
        sqlx::query(&format!(
            r#"
            INSERT INTO {ROOT_IDENTITY_DIRECTORY_TABLE}(
                identity_did, status, resource_count, public_keys_json, updated_at, directory_revision
            )
            VALUES (?, 'active', (
                SELECT COUNT(*) FROM {ROOT_IDENTITY_RESOURCE_TABLE}
                WHERE identity_did = ? AND eligible = 1
            ), ?, ?, ?)
            ON CONFLICT(identity_did)
            DO UPDATE SET
                status = 'active',
                resource_count = (
                    SELECT COUNT(*) FROM {ROOT_IDENTITY_RESOURCE_TABLE}
                    WHERE identity_did = excluded.identity_did AND eligible = 1
                ),
                public_keys_json = excluded.public_keys_json,
                updated_at = excluded.updated_at,
                directory_revision = excluded.directory_revision
            "#
        ))
        .bind(identity_did)
        .bind(identity_did)
        .bind(public_keys_json)
        .bind(&now)
        .bind(revision)
        .execute(sqlite.pool())
        .await?;
        return Ok(());
    }
    if let Some(postgres) = &state.postgres {
        let row = sqlx::query(&format!(
            "SELECT public_keys_json::text, directory_revision FROM {ROOT_IDENTITY_DIRECTORY_TABLE} WHERE identity_did = $1"
        ))
        .bind(identity_did)
        .fetch_optional(postgres.pool())
        .await?;
        let mut keys: Vec<ForumIdentityPublicKey> = row
            .as_ref()
            .map(|row| serde_json::from_str(&row.get::<String, _>(0)))
            .transpose()?
            .unwrap_or_default();
        for key in additional_keys {
            if let Some(existing) = keys.iter_mut().find(|item| item.id == key.id) {
                *existing = key;
            } else {
                keys.push(key);
            }
        }
        let revision = row
            .as_ref()
            .map(|row| row.get::<i64, _>(1))
            .unwrap_or_default()
            + 1;
        let public_keys_json = serde_json::to_value(&keys)?;
        sqlx::query(&format!(
            r#"
            INSERT INTO {ROOT_IDENTITY_DIRECTORY_TABLE}(
                identity_did, status, resource_count, public_keys_json, updated_at, directory_revision
            )
            VALUES ($1, 'active', (
                SELECT COUNT(*) FROM {ROOT_IDENTITY_RESOURCE_TABLE}
                WHERE identity_did = $1 AND eligible = TRUE
            ), $2::jsonb, $3::timestamptz, $4)
            ON CONFLICT(identity_did)
            DO UPDATE SET
                status = 'active',
                resource_count = (
                    SELECT COUNT(*) FROM {ROOT_IDENTITY_RESOURCE_TABLE}
                    WHERE identity_did = excluded.identity_did AND eligible = TRUE
                ),
                public_keys_json = excluded.public_keys_json,
                updated_at = excluded.updated_at,
                directory_revision = excluded.directory_revision
            "#
        ))
        .bind(identity_did)
        .bind(public_keys_json)
        .bind(&now)
        .bind(revision)
        .execute(postgres.pool())
        .await?;
    }
    Ok(())
}

async fn current_latest_accepted_at(
    state: &AppState,
    resource_did: &str,
) -> Result<Option<DateTime<Utc>>> {
    if let Some(sqlite) = &state.sqlite {
        let row = sqlx::query(&format!(
            r#"
            SELECT versions.accepted_at
            FROM {ROOT_SUBJECT_LATEST_TABLE} AS latest
            JOIN {ROOT_SUBJECT_VERSION_TABLE} AS versions
              ON versions.subject_did = latest.subject_did
             AND versions.version = latest.current_version
            WHERE latest.subject_did = ?
            "#
        ))
        .bind(resource_did)
        .fetch_optional(sqlite.pool())
        .await?;
        return row
            .map(|row| parse_identity_timestamp(&row.get::<String, _>(0)))
            .transpose();
    }
    if let Some(postgres) = &state.postgres {
        let row = sqlx::query(&format!(
            r#"
            SELECT to_char(versions.accepted_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"')
            FROM {ROOT_SUBJECT_LATEST_TABLE} AS latest
            JOIN {ROOT_SUBJECT_VERSION_TABLE} AS versions
              ON versions.subject_did = latest.subject_did
             AND versions.version = latest.current_version
            WHERE latest.subject_did = $1
            "#
        ))
        .bind(resource_did)
        .fetch_optional(postgres.pool())
        .await?;
        return row
            .map(|row| parse_identity_timestamp(&row.get::<String, _>(0)))
            .transpose();
    }
    Ok(None)
}

async fn current_latest_publication_cursor(
    state: &AppState,
    resource_did: &str,
) -> Result<Option<i64>> {
    if let Some(sqlite) = &state.sqlite {
        let row = sqlx::query(&format!(
            r#"
            SELECT versions.publication_cursor
            FROM {ROOT_SUBJECT_LATEST_TABLE} AS latest
            JOIN {ROOT_SUBJECT_VERSION_TABLE} AS versions
              ON versions.subject_did = latest.subject_did
             AND versions.version = latest.current_version
            WHERE latest.subject_did = ?
            "#
        ))
        .bind(resource_did)
        .fetch_optional(sqlite.pool())
        .await?;
        return Ok(row.map(|row| row.get::<i64, _>(0)));
    }
    if let Some(postgres) = &state.postgres {
        let row = sqlx::query(&format!(
            r#"
            SELECT versions.publication_cursor
            FROM {ROOT_SUBJECT_LATEST_TABLE} AS latest
            JOIN {ROOT_SUBJECT_VERSION_TABLE} AS versions
              ON versions.subject_did = latest.subject_did
             AND versions.version = latest.current_version
            WHERE latest.subject_did = $1
            "#
        ))
        .bind(resource_did)
        .fetch_optional(postgres.pool())
        .await?;
        return Ok(row.map(|row| row.get::<i64, _>(0)));
    }
    Ok(None)
}

async fn upsert_identity_binding_projection(
    state: &AppState,
    binding: &VerifiedAuthorityBinding,
) -> Result<()> {
    let updated_at = Utc::now();
    if let Some(sqlite) = &state.sqlite {
        let public_key_jwk = binding
            .public_key_jwk
            .as_ref()
            .map(serde_json::to_string)
            .transpose()?;
        sqlx::query(&format!(
            r#"
            INSERT INTO {ROOT_IDENTITY_BINDING_TABLE}(
                controller_did, resource_did, verification_method, public_key_jwk,
                public_key_multibase, accepted_at, status, updated_at
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(controller_did, resource_did, verification_method)
            DO UPDATE SET
                public_key_jwk = excluded.public_key_jwk,
                public_key_multibase = excluded.public_key_multibase,
                accepted_at = excluded.accepted_at,
                status = excluded.status,
                updated_at = excluded.updated_at
            "#
        ))
        .bind(&binding.controller_did)
        .bind(&binding.resource_did)
        .bind(&binding.verification_method)
        .bind(public_key_jwk)
        .bind(&binding.public_key_multibase)
        .bind(binding.accepted_at.to_rfc3339())
        .bind(&binding.status)
        .bind(updated_at.to_rfc3339())
        .execute(sqlite.pool())
        .await?;
    } else if let Some(postgres) = &state.postgres {
        let public_key_jwk = binding
            .public_key_jwk
            .as_ref()
            .map(serde_json::to_string)
            .transpose()?;
        sqlx::query(&format!(
            r#"
            INSERT INTO {ROOT_IDENTITY_BINDING_TABLE}(
                controller_did, resource_did, verification_method, public_key_jwk,
                public_key_multibase, accepted_at, status, updated_at
            )
            VALUES ($1, $2, $3, $4::jsonb, $5, $6::timestamptz, $7, $8::timestamptz)
            ON CONFLICT(controller_did, resource_did, verification_method)
            DO UPDATE SET
                public_key_jwk = excluded.public_key_jwk,
                public_key_multibase = excluded.public_key_multibase,
                accepted_at = excluded.accepted_at,
                status = excluded.status,
                updated_at = excluded.updated_at
            "#
        ))
        .bind(&binding.controller_did)
        .bind(&binding.resource_did)
        .bind(&binding.verification_method)
        .bind(public_key_jwk)
        .bind(&binding.public_key_multibase)
        .bind(binding.accepted_at.to_rfc3339())
        .bind(&binding.status)
        .bind(updated_at.to_rfc3339())
        .execute(postgres.pool())
        .await?;
    }
    if binding.status == "active"
        && identity_has_eligible_resource(state, &binding.controller_did).await?
    {
        upsert_identity_directory_entry(
            state,
            &binding.controller_did,
            vec![ForumIdentityPublicKey {
                id: binding.verification_method.clone(),
                controller: binding.controller_did.clone(),
                public_key_jwk: binding.public_key_jwk.clone(),
                public_key_multibase: binding.public_key_multibase.clone(),
            }],
        )
        .await?;
    }
    Ok(())
}

async fn identity_has_eligible_resource(state: &AppState, identity_did: &str) -> Result<bool> {
    if let Some(sqlite) = &state.sqlite {
        return Ok(sqlx::query(&format!(
            "SELECT 1 FROM {ROOT_IDENTITY_RESOURCE_TABLE} WHERE identity_did = ? AND eligible = 1 LIMIT 1"
        ))
        .bind(identity_did)
        .fetch_optional(sqlite.pool())
        .await?
        .is_some());
    }
    if let Some(postgres) = &state.postgres {
        return Ok(sqlx::query(&format!(
            "SELECT 1 FROM {ROOT_IDENTITY_RESOURCE_TABLE} WHERE identity_did = $1 AND eligible = TRUE LIMIT 1"
        ))
        .bind(identity_did)
        .fetch_optional(postgres.pool())
        .await?
        .is_some());
    }
    Ok(false)
}


fn load_verified_authority_bindings(
    state: &AppState,
) -> Result<BTreeMap<String, VerifiedAuthorityBinding>> {
    Ok(state
        .data
        .read("authority-bindings/verified-controller-bindings.json")
        .unwrap_or_default())
}

async fn verify_resource_request_with_nonce_store(
    state: &AppState,
    request: &ResourceVerifyAndPublishRequest,
) -> std::result::Result<(), String> {
    let registrar_document = load_authorized_registrar_document(state, &request.registrar_did)
        .map_err(|_| "registrar_not_authorized".to_owned())?;
    let policy = trusted_upstream_policy(state, PATH_ROOT_RESOURCES_VERIFY_AND_PUBLISH);
    verify_trusted_upstream_envelope(
        state,
        &request.upstream_auth,
        &request.submission,
        &request.registrar_did,
        &registrar_document,
        &policy,
    )
    .await
    .map_err(|err| err.to_string())?;
    let admission_mode = state
        .config
        .security
        .infrastructure_admission
        .mode
        .parse::<AdmissionMode>()?;
    let upstream_envelope_digest = format!(
        "sha256:{}",
        hash_json_with_suite(CryptoSuite::Ed25519Sha256, &request.upstream_auth)
            .map_err(|error| error.to_string())?
    );
    if admission_mode != AdmissionMode::Disabled {
        if let Some(binding) = request.admission_binding.as_ref() {
            let proof_result = (|| {
                let method = find_relationship_method(
                    &registrar_document,
                    VerificationRelationship::Authentication,
                    Some(&binding.verification_method_id),
                )
                .map_err(|_| "admission_binding_invalid".to_owned())?;
                let verifying_key = verifying_key_from_method(method)
                    .map_err(|_| "admission_binding_invalid".to_owned())?;
                let mut unsigned = serde_json::to_value(binding)
                    .map_err(|_| "admission_binding_invalid".to_owned())?;
                unsigned
                    .as_object_mut()
                    .ok_or_else(|| "admission_binding_invalid".to_owned())?
                    .remove("proof");
                let input = canonical_json_value(&json!({
                    "profile": "oan-infrastructure-admission-signature-v1",
                    "document": unsigned,
                }));
                verify_bytes_multibase(&verifying_key, input.as_bytes(), &binding.proof.proof_value)
                    .map_err(|_| "admission_binding_invalid".to_owned())
            })();
            if admission_mode != AdmissionMode::Observe {
                proof_result?;
            }
        }
    }
    verify_business_binding(
        &state.infrastructure_admission,
        admission_mode,
        request.admission_binding.as_ref(),
        &request.registrar_did,
        &upstream_envelope_digest,
        state
            .config
            .security
            .infrastructure_admission
            .optional_legacy_subjects
            .contains(&request.registrar_did),
        state
            .config
            .security
            .trusted_upstream
            .max_clock_skew_seconds,
    )
    .await?;
    request.submission.validate_shape()?;
    validate_resource_routing_code(&request.submission.resource_did, &request.registrar_did)?;
    Ok(())
}





async fn resolve_controller_state(
    state: &AppState,
    controller_did: &str,
    registrar_did: &str,
) -> std::result::Result<CurrentAcceptedResourceState, String> {
    validate_resource_routing_code(controller_did, registrar_did)?;
    let controller = repository::current_accepted_resource_state_impl(state, controller_did)
        .await
        .map_err(|error| error.to_string())?
        .ok_or_else(|| "controller_not_registered".to_owned())?;
    if controller.package.metadata.lifecycle_state != "active" {
        return Err("controller_inactive".to_owned());
    }
    let (declared_controller, _) = controller
        .package
        .did_document
        .registration_controller()
        .map_err(|error| error.to_string())?;
    if declared_controller != controller.current_controller_did {
        return Err("controller_continuity_state_mismatch".to_owned());
    }
    Ok(controller)
}

fn dependency_from_state(state: &CurrentAcceptedResourceState) -> ControllerStateDependency {
    ControllerStateDependency {
        resource_did: state.resource_did.clone(),
        current_version: state.current_version.clone(),
        did_document_hash: state.did_document_hash.clone(),
        control_revision: state.control_revision,
    }
}

fn authorization_from_verified(
    signer_did: String,
    proof_kind: &'static str,
    nonce: String,
    expires_at: DateTime<Utc>,
    verified: VerifiedProof,
) -> VerifiedTransitionAuthorization {
    VerifiedTransitionAuthorization {
        authorizer_did: signer_did,
        verification_method: verified.verification_method,
        proof_hash: verified.proof_hash,
        proof_nonce: nonce,
        proof_kind,
        expires_at,
        verified_at: verified.verified_at,
    }
}

fn canonical_controller_method(
    document: &DidDocument,
) -> std::result::Result<&VerificationMethod, String> {
    find_relationship_method(
        document,
        VerificationRelationship::CapabilityInvocation,
        None,
    )
    .or_else(|_| {
        find_relationship_method(document, VerificationRelationship::AssertionMethod, None)
    })
    .map_err(|error| error.to_string())
}

async fn verify_resource_transition_authorization(
    state: &AppState,
    request: &ResourceVerifyAndPublishRequest,
    current: Option<CurrentAcceptedResourceState>,
) -> std::result::Result<ResourceAcceptanceTransition, String> {
    let submission = &request.submission;
    let (next_controller_did, next_is_external) = submission
        .did_document
        .registration_controller()
        .map_err(|error| error.to_string())?;
    let current_is_self = current
        .as_ref()
        .map(|value| value.current_controller_did == submission.resource_did)
        .unwrap_or(false);
    if let Some(current) = current.as_ref() {
        let (controller, _) = current
            .package
            .did_document
            .registration_controller()
            .map_err(|error| error.to_string())?;
        if controller != current.current_controller_did {
            return Err("resource_continuity_state_mismatch".to_owned());
        }
    }

    let subject_document = if current_is_self {
        &current
            .as_ref()
            .expect("current self-controlled state exists")
            .package
            .did_document
    } else {
        &submission.did_document
    };
    let subject_verified = verify_subject_control_proof_with_clock_skew(
        &submission.subject_control_proof,
        subject_document,
        &DidControlVerificationContext {
            expected_subject_did: &submission.resource_did,
            expected_did_document_hash: &submission.did_document_hash,
            expected_registrar_did: &request.registrar_did,
            expected_purpose: PURPOSE_RESOURCE_REGISTRATION,
            now: Utc::now(),
        },
        60,
    )
    .map_err(|error| error.to_string())?;
    let subject_authorization = authorization_from_verified(
        submission.resource_did.clone(),
        "subject-control",
        submission.subject_control_proof.challenge.nonce.clone(),
        submission.subject_control_proof.challenge.expires_at,
        subject_verified,
    );
    let mut authorizations = vec![subject_authorization.clone()];
    let mut dependencies = Vec::new();
    let mut transition_authorizer = subject_authorization;

    let required_external_authorizer = match current.as_ref() {
        Some(value) if value.current_controller_did != submission.resource_did => {
            Some(value.current_controller_did.clone())
        }
        None if next_is_external => Some(next_controller_did.clone()),
        _ => None,
    };
    if let Some(authorizer_did) = required_external_authorizer {
        let bundle = submission
            .controller_authorization_proof
            .as_ref()
            .ok_or_else(|| "controller_authorization_proof_required".to_owned())?;
        let controller_state =
            resolve_controller_state(state, &authorizer_did, &request.registrar_did).await?;
        let verified = verify_controller_authorization_proof_with_document(
            bundle,
            &controller_state.package.did_document,
            &ControllerAuthorizationVerificationContext {
                expected_resource_did: &submission.resource_did,
                expected_controller_did: &authorizer_did,
                expected_publisher_did: submission
                    .did_document
                    .oan_metadata
                    .as_ref()
                    .and_then(|metadata| metadata.publisher_did.as_deref()),
                expected_did_document_hash: &submission.did_document_hash,
                expected_metadata_hash: &submission.metadata_hash,
                expected_registrar_did: &request.registrar_did,
                expected_purpose: PURPOSE_CONTROLLER_AUTHORIZATION_REGISTRATION,
                max_clock_skew_seconds: 60,
                now: Utc::now(),
            },
        )
        .map_err(|error| error.to_string())?;
        transition_authorizer = authorization_from_verified(
            authorizer_did,
            "controller-authorization",
            bundle.challenge.nonce.clone(),
            bundle.challenge.expires_at,
            verified,
        );
        authorizations.push(transition_authorizer.clone());
        dependencies.push(dependency_from_state(&controller_state));
    }

    let next_controller_state = if next_is_external {
        let next =
            resolve_controller_state(state, &next_controller_did, &request.registrar_did).await?;
        dependencies.push(dependency_from_state(&next));
        Some(next)
    } else {
        None
    };

    if let Some(next) = next_controller_state.as_ref() {
        let mut visited = std::collections::BTreeSet::new();
        let mut cursor = next.clone();
        for _ in 0..MAX_CONTROLLER_CHAIN_DEPTH {
            if !visited.insert(cursor.resource_did.clone()) {
                return Err("controller_cycle_detected".to_owned());
            }
            if cursor.current_controller_did == cursor.resource_did {
                break;
            }
            if cursor.current_controller_did == submission.resource_did {
                return Err("controller_cycle_detected".to_owned());
            }
            cursor = resolve_controller_state(
                state,
                &cursor.current_controller_did,
                &request.registrar_did,
            )
            .await?;
            dependencies.push(dependency_from_state(&cursor));
        }
        if cursor.current_controller_did != cursor.resource_did {
            return Err("controller_chain_depth_exceeded".to_owned());
        }
    }

    dependencies.sort_by(|left, right| left.resource_did.cmp(&right.resource_did));
    dependencies.dedup_by(|left, right| left.resource_did == right.resource_did);

    let next_binding = if let Some(next) = next_controller_state.as_ref() {
        let method = canonical_controller_method(&next.package.did_document)?;
        Some(VerifiedAuthorityBinding {
            controller_did: next_controller_did.clone(),
            publisher_did: submission
                .did_document
                .oan_metadata
                .as_ref()
                .and_then(|metadata| metadata.publisher_did.clone()),
            resource_did: submission.resource_did.clone(),
            resource_type: submission.resource_type.clone(),
            package_version: submission.package_version.clone(),
            did_document_hash: submission.did_document_hash.clone(),
            metadata_hash: submission.metadata_hash.clone(),
            verification_method: method.id.clone(),
            public_key_jwk: method.public_key_jwk.clone(),
            public_key_multibase: method.public_key_multibase.clone(),
            proof_hash: transition_authorizer.proof_hash.clone(),
            verified_at: transition_authorizer.verified_at,
            accepted_at: Utc::now(),
            status: "active".to_owned(),
        })
    } else {
        None
    };

    Ok(ResourceAcceptanceTransition {
        expected_current: current,
        dependencies,
        authorizations,
        next_controller_did,
        next_binding,
        request_id: request.upstream_auth.request_id.clone(),
    })
}

fn build_resource_metadata(
    submission: &oan_protocol::ResourceRegistrationSubmission,
) -> Result<ResourceMetadata> {
    let oan_metadata = submission
        .did_document
        .oan_metadata
        .as_ref()
        .ok_or_else(|| anyhow!("missing_oan_metadata"))?;
    let description = oan_metadata.resource_description.as_ref();
    let metadata_value = &submission.metadata;
    let name = metadata_value["name"]
        .as_str()
        .map(ToOwned::to_owned)
        .or_else(|| description.and_then(|value| value.name.clone()))
        .unwrap_or_else(|| submission.resource_did.clone());
    let description_text = metadata_value["description"]
        .as_str()
        .map(ToOwned::to_owned)
        .or_else(|| description.and_then(|value| value.description.clone()))
        .unwrap_or_default();
    let capability_tags = if let Some(tags) = metadata_value["capabilityTags"].as_array() {
        tags.iter()
            .filter_map(|value| value.as_str().map(ToOwned::to_owned))
            .collect::<Vec<_>>()
    } else if !oan_metadata.capability_tags.is_empty() {
        oan_metadata.capability_tags.clone()
    } else {
        description
            .map(|value| value.capability_tags.clone())
            .unwrap_or_default()
    };
    let authorized_domains = if let Some(domains) = metadata_value["authorizedDomains"].as_array() {
        let domains = domains
            .iter()
            .filter_map(|value| value.as_str().map(ToOwned::to_owned))
            .collect::<Vec<_>>();
        if domains != oan_metadata.authorized_domains {
            return Err(anyhow!("authorized_domains_mismatch"));
        }
        domains
    } else {
        oan_metadata.authorized_domains.clone()
    };
    let lifecycle_state = metadata_value["lifecycleState"]
        .as_str()
        .unwrap_or_else(|| oan_metadata.lifecycle_state.as_deref().unwrap_or("active"))
        .to_owned();
    // `verifiedAt` is client-supplied metadata. Use the signed challenge time;
    // server verification time is recorded separately in transition audit data.
    let updated_at = submission.subject_control_proof.challenge.issued_at;
    Ok(ResourceMetadata {
        resource_did: submission.resource_did.clone(),
        resource_type: submission.resource_type.clone(),
        subject_type: oan_metadata.subject_type.clone(),
        publisher_did: oan_metadata.publisher_did.clone(),
        subject_did: Some(submission.resource_did.clone()),
        name,
        description: description_text,
        capability_tags,
        authorized_domains,
        protocol_bindings: oan_metadata
            .protocol_bindings
            .iter()
            .map(serde_json::to_value)
            .collect::<std::result::Result<Vec<_>, _>>()?,
        services: submission.did_document.service.clone(),
        lifecycle_state,
        package_version: submission.package_version.clone(),
        package_hash: submission.package_hash.clone(),
        metadata_hash: submission.metadata_hash.clone(),
        hash_algorithm: submission.hash_algorithm.clone(),
        updated_at,
    })
}

fn format_hash(algorithm: &str, hash: &str) -> String {
    if hash.starts_with(&format!("{algorithm}:")) {
        hash.to_owned()
    } else {
        format!("{algorithm}:{hash}")
    }
}

fn archive_resource_verified(state: &AppState, package: &ResourcePackage) -> Result<()> {
    if state.sqlite.is_some() || state.postgres.is_some() {
        return Ok(());
    }
    let name = did_to_file_name(&package.resource_did);
    let archive_root = format!("archive/{}", name.trim_end_matches(".json"));
    let prefix = format!(
        "resources/{}/{}",
        name.trim_end_matches(".json"),
        package.package_version
    );
    if let Ok(existing) = state
        .data
        .read::<ResourcePackage>(format!("{prefix}/resource-package.json"))
    {
        if existing.did_document_hash != package.did_document_hash {
            return Err(anyhow!("resource_version_conflict"));
        }
    }
    state
        .data
        .write(format!("{prefix}/did-document.json"), &package.did_document)?;
    state
        .data
        .write(format!("{prefix}/metadata.json"), &package.metadata)?;
    state
        .data
        .write(format!("{prefix}/resource-package.json"), package)?;
    state
        .data
        .write(format!("resource-packages/{name}"), package)?;
    let mut index = state
        .data
        .read::<BTreeMap<String, ResourcePackage>>("resource-packages/index.json")
        .unwrap_or_default();
    index.insert(package.resource_did.clone(), package.clone());
    state.data.write("resource-packages/index.json", &index)?;

    let mut version_index = state
        .data
        .read::<Vec<Value>>(format!("{archive_root}/index.json"))
        .unwrap_or_default();
    version_index.retain(|item| {
        item.get("packageVersion").and_then(Value::as_str) != Some(package.package_version.as_str())
    });
    version_index.push(json!({
        "packageVersion": package.package_version,
        "didDocumentHash": package.did_document_hash,
        "metadataHash": package.metadata_hash,
        "packageHash": package.package_hash,
        "acceptedAt": package.created_at,
    }));
    state
        .data
        .write(format!("{archive_root}/index.json"), &version_index)?;
    Ok(())
}

async fn persist_resource_transition(
    state: &AppState,
    package: &ResourcePackage,
    transition: &ResourceAcceptanceTransition,
) -> Result<()> {
    repository::persist_resource_transition_impl(state, package, transition).await?;
    if let Err(err) = upsert_identity_resource_projection(state, package).await {
        eprintln!(
            "identity directory resource projection skipped for {}: {err}",
            package.resource_did
        );
    }
    invalidate_status_counts_cache(state);
    signal_worker_event(state, true);
    Ok(())
}


async fn enqueue_resource_cdn(state: &AppState, package: &ResourcePackage) -> Result<()> {
    let mut queue: Vec<ResourcePackage> = state
        .data
        .read("queues/cdn-publish.json")
        .unwrap_or_default();
    queue.retain(|item| item.resource_did != package.resource_did);
    queue.push(package.clone());
    state.data.write("queues/cdn-publish.json", &queue)?;
    Ok(())
}




async fn publish_cdn_requested_outbox_event(
    state: &AppState,
    event: &CdnPublishRequestedEvent,
) -> Result<()> {
    match state.event_publisher.publish_cdn_requested(event).await {
        Ok(true) => record_event_publish_success(state),
        Ok(false) => {}
        Err(err) => {
            record_event_publish_failure(state, &err.to_string());
            return Err(err);
        }
    }
    Ok(())
}

fn read_bulletin(state: &AppState) -> Result<Bulletin> {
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

fn read_bulletin_from_store(state: &AppState) -> Result<Bulletin> {
    repository::read_bulletin_from_store_impl(state)
}

fn latest_bulletin_event(state: &AppState) -> Result<Option<BulletinEvent>> {
    repository::latest_bulletin_event_impl(state)
}

fn persist_bulletin_event(state: &AppState, event: &BulletinEvent) -> Result<()> {
    repository::persist_bulletin_event_impl(state, event)
}

fn load_authorization_state(path: &Path) -> Result<AuthorizationState> {
    let store = JsonStore::new(".");
    if path.exists() {
        store.read(path).map_err(Into::into)
    } else {
        Ok(AuthorizationState::default())
    }
}

fn current_authorization_state(state: &AppState) -> AuthorizationState {
    state
        .authorization_state
        .lock()
        .map(|value| value.clone())
        .unwrap_or_default()
}

fn persist_authorization_state(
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

fn update_authorization_state(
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

fn update_discovery_authorization_state(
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

fn sync_discovery_target_state(state: &AppState, did: &str, auth_status: &str) -> Result<()> {
    repository::sync_discovery_target_state_impl(state, did, auth_status)
}

fn write_bulletin(state: &AppState, bulletin: &Bulletin) -> Result<()> {
    JsonStore::new(".").write(&state.config.paths.bulletin_file, bulletin)?;
    Ok(())
}

fn append_event(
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

fn read_latest_versions(state: &AppState) -> Result<BTreeMap<String, Value>> {
    repository::read_latest_versions_impl(state)
}

async fn read_cdn_queue(state: &AppState) -> Result<Vec<ResourcePackage>> {
    repository::read_cdn_queue_impl(state).await
}

async fn read_ready_cdn_queue(state: &AppState) -> Result<Vec<ResourcePackage>> {
    repository::read_ready_cdn_queue_impl(state).await
}

async fn read_discovery_queue(state: &AppState) -> Result<Vec<Value>> {
    if state.sqlite.is_some() || state.postgres.is_some() {
        let targets = read_discovery_target_states(state).await?;
        return Ok(targets
            .into_iter()
            .filter(|item| item.pending_cursor > item.delivered_cursor)
            .map(|item| {
                json!({
                    "discoveryDid": item.discovery_did,
                    "pendingCursor": item.pending_cursor,
                    "deliveredCursor": item.delivered_cursor,
                    "status": item.status,
                    "attemptCount": item.attempt_count,
                    "nextAttemptAt": item.next_attempt_at,
                    "lastError": item.last_error,
                    "updatedAt": item.updated_at
                })
            })
            .collect());
    }
    Ok(state
        .data
        .read("queues/discovery-notify.json")
        .unwrap_or_default())
}

fn is_ready_discovery_target(item: &DiscoveryNotifyTargetState) -> bool {
    if item.status != "active" || item.pending_cursor <= item.delivered_cursor {
        return false;
    }
    let next_attempt_ready = chrono::DateTime::parse_from_rfc3339(&item.next_attempt_at)
        .map(|next_attempt_at| next_attempt_at.with_timezone(&Utc) <= Utc::now())
        .unwrap_or(true);
    if !next_attempt_ready {
        return false;
    }
    match &item.lease_expires_at {
        Some(lease_expires_at) => chrono::DateTime::parse_from_rfc3339(lease_expires_at)
            .map(|lease_expires_at| lease_expires_at.with_timezone(&Utc) <= Utc::now())
            .unwrap_or(true),
        None => true,
    }
}

async fn read_ready_discovery_queue(state: &AppState) -> Result<Vec<Value>> {
    if state.sqlite.is_some() || state.postgres.is_some() {
        let targets = read_discovery_target_states(state).await?;
        return Ok(targets
            .into_iter()
            .filter(is_ready_discovery_target)
            .map(|item| {
                json!({
                    "discoveryDid": item.discovery_did,
                    "pendingCursor": item.pending_cursor,
                    "deliveredCursor": item.delivered_cursor,
                    "status": item.status,
                    "attemptCount": item.attempt_count,
                    "nextAttemptAt": item.next_attempt_at,
                    "lastError": item.last_error,
                    "updatedAt": item.updated_at
                })
            })
            .collect());
    }
    read_discovery_queue(state).await
}

async fn export_root_debug_snapshot(state: &AppState) -> Result<()> {
    if state.sqlite.is_none() && state.postgres.is_none() {
        return Ok(());
    }
    let bulletin = read_bulletin_from_store(state)?;
    write_bulletin(state, &bulletin)?;
    let latest = read_latest_versions(state)?;
    state
        .data
        .write("indexes/latest-did-document-versions.json", &latest)?;
    let cdn_queue = read_cdn_queue(state).await?;
    state.data.write("queues/cdn-publish.json", &cdn_queue)?;
    let discovery_queue = read_discovery_queue(state).await?;
    state
        .data
        .write("queues/discovery-notify.json", &discovery_queue)?;
    Ok(())
}

async fn read_discovery_target_states(state: &AppState) -> Result<Vec<DiscoveryNotifyTargetState>> {
    repository::read_discovery_target_states_impl(state).await
}

async fn claim_discovery_targets(
    state: &AppState,
    worker_id: &str,
    limit: usize,
    lease_seconds: i64,
) -> Result<Vec<DiscoveryNotifyTargetLease>> {
    repository::claim_discovery_targets_impl(state, worker_id, limit, lease_seconds).await
}

async fn oldest_ready_discovery_target_age_ms(state: &AppState) -> Result<Option<u128>> {
    if state.sqlite.is_some() || state.postgres.is_some() {
        return repository::oldest_ready_discovery_target_age_ms_impl(state).await;
    }
    let queue = read_ready_discovery_queue(state).await?;
    Ok(Some(discovery_queue_oldest_age_ms(&queue)))
}

async fn mark_discovery_target_notified(
    state: &AppState,
    discovery_did: &str,
    delivered_cursor: i64,
    lease_owner: &str,
) -> Result<()> {
    repository::mark_discovery_target_notified_impl(
        state,
        discovery_did,
        delivered_cursor,
        lease_owner,
    )
    .await?;
    invalidate_status_counts_cache(state);
    Ok(())
}

async fn mark_discovery_target_retry(
    state: &AppState,
    discovery_did: &str,
    error: &str,
    lease_owner: &str,
) -> Result<()> {
    repository::mark_discovery_target_retry_impl(state, discovery_did, error, lease_owner).await?;
    invalidate_status_counts_cache(state);
    Ok(())
}


async fn resource_packages_for_jobs(
    state: &AppState,
    job_keys: &[String],
) -> Result<BTreeMap<String, (ResourcePackage, i64)>> {
    repository::resource_packages_for_jobs_impl(state, job_keys).await
}

async fn claim_cdn_outbox_events(
    state: &AppState,
    worker_id: &str,
    limit: i64,
    lease_seconds: i64,
) -> Result<Vec<(String, CdnPublishRequestedEvent)>> {
    repository::claim_cdn_outbox_events_impl(state, worker_id, limit, lease_seconds).await
}

async fn oldest_ready_cdn_outbox_age_ms(state: &AppState) -> Result<Option<u128>> {
    if state.sqlite.is_some() || state.postgres.is_some() {
        return repository::oldest_ready_cdn_outbox_age_ms_impl(state).await;
    }
    let queue = read_ready_cdn_queue(state).await?;
    Ok(Some(resource_package_oldest_age_ms(&queue)))
}

async fn mark_cdn_outbox_events_published_batch(
    state: &AppState,
    job_keys: &[String],
) -> Result<u64> {
    let updated = repository::mark_cdn_outbox_events_published_batch_impl(state, job_keys).await?;
    if updated > 0 {
        invalidate_status_counts_cache(state);
    }
    Ok(updated)
}

async fn mark_cdn_outbox_events_retry_batch(
    state: &AppState,
    jobs: &[(String, String)],
) -> Result<u64> {
    let updated = repository::mark_cdn_outbox_events_retry_batch_impl(state, jobs).await?;
    if updated > 0 {
        invalidate_status_counts_cache(state);
    }
    Ok(updated)
}


async fn authorized_discovery_summary_items(
    state: &AppState,
    discovery_did: &str,
    delivered_cursor: i64,
    target_cursor: i64,
    max_items: usize,
) -> Result<Vec<DiscoveryNotificationItem>> {
    repository::authorized_discovery_summary_items_impl(
        state,
        discovery_did,
        delivered_cursor,
        target_cursor,
        max_items,
    )
    .await
}

async fn run_cdn_outbox_relay_cycle(state: &AppState) -> Result<Value> {
    let started = std::time::Instant::now();
    if let Some(age_ms) = oldest_ready_cdn_outbox_age_ms(state).await? {
        record_worker_oldest_pending_age(state, true, age_ms);
    }
    let (ready_depth_before, active_depth_before) = cdn_queue_depths(state).await?;
    let batch_size = state
        .config
        .security
        .workers
        .cdn_batch_size
        .max(1)
        .saturating_mul(4)
        .min(5_000);
    let worker_id = request_id("root-cdn-outbox-relay");
    let claim_started = std::time::Instant::now();
    let claimed = claim_cdn_outbox_events(
        state,
        &worker_id,
        batch_size as i64,
        state.config.security.workers.lease_seconds,
    )
    .await?;
    let claimed = order_cdn_outbox_claims_by_publication_cursor(claimed);
    let claim_elapsed_ms = claim_started.elapsed().as_millis();
    let attempted_count = claimed.len();
    let concurrency = state.config.security.workers.cdn_concurrency.max(1);
    let mut published = Vec::new();
    let mut failed = Vec::new();
    let mut in_flight = JoinSet::new();
    let mut claimed_iter = claimed.into_iter();
    let publish_started = std::time::Instant::now();
    loop {
        while in_flight.len() < concurrency {
            let Some((job_key, event)) = claimed_iter.next() else {
                break;
            };
            let state = state.clone();
            in_flight.spawn(async move {
                let result = publish_cdn_requested_outbox_event(&state, &event).await;
                (job_key, result)
            });
        }
        if in_flight.is_empty() {
            break;
        }
        let Some(joined) = in_flight.join_next().await else {
            break;
        };
        let (job_key, result) =
            joined.map_err(|err| anyhow!("cdn_outbox_publish_task_failed:{err}"))?;
        match result {
            Ok(()) => published.push(job_key),
            Err(err) => failed.push(json!({
                "jobKey": job_key,
                "error": err.to_string(),
                "mode": state.config.events.failure_mode
            })),
        }
    }
    let failed_jobs = failed
        .iter()
        .filter_map(|item| {
            Some((
                item.get("jobKey")?.as_str()?.to_owned(),
                item.get("error")?.as_str()?.to_owned(),
            ))
        })
        .collect::<Vec<_>>();
    let publish_elapsed_ms = publish_started.elapsed().as_millis();
    let mark_published_started = std::time::Instant::now();
    let marked_published_count = mark_cdn_outbox_events_published_batch(state, &published).await?;
    let mark_published_elapsed_ms = mark_published_started.elapsed().as_millis();
    let mark_retry_started = std::time::Instant::now();
    let marked_retry_count = mark_cdn_outbox_events_retry_batch(state, &failed_jobs).await?;
    let mark_retry_elapsed_ms = mark_retry_started.elapsed().as_millis();
    let elapsed_ms = started.elapsed().as_millis();
    let (ready_depth_after, active_depth_after) = cdn_queue_depths(state).await?;
    record_cdn_worker_runtime(
        state,
        elapsed_ms,
        published.len(),
        failed.len(),
        batch_size,
        concurrency,
        CdnWorkerStageMetrics {
            claim_elapsed_ms,
            publish_elapsed_ms,
            mark_published_elapsed_ms,
            mark_retry_elapsed_ms,
        },
    );
    Ok(json!({
        "enabled": true,
        "attemptedCount": attempted_count,
        "publishedCount": published.len(),
        "failedCount": failed.len(),
        "concurrency": concurrency,
        "effectiveBatchSize": batch_size,
        "claimElapsedMs": claim_elapsed_ms,
        "publishElapsedMs": publish_elapsed_ms,
        "markPublishedElapsedMs": mark_published_elapsed_ms,
        "markRetryElapsedMs": mark_retry_elapsed_ms,
        "elapsedMs": elapsed_ms,
        "drainRatePerSec": drain_rate_per_sec(published.len(), elapsed_ms),
        "markedPublishedCount": marked_published_count,
        "markedRetryCount": marked_retry_count,
        "readyQueueDepthBefore": ready_depth_before,
        "activeQueueDepthBefore": active_depth_before,
        "readyQueueDepthAfter": ready_depth_after,
        "activeQueueDepthAfter": active_depth_after,
        "published": published,
        "failed": failed
    }))
}

fn order_cdn_outbox_claims_by_publication_cursor(
    mut claimed: Vec<(String, CdnPublishRequestedEvent)>,
) -> Vec<(String, CdnPublishRequestedEvent)> {
    claimed.sort_by(|a, b| {
        a.1.publication_cursor
            .cmp(&b.1.publication_cursor)
            .then_with(|| a.0.cmp(&b.0))
    });
    claimed
}

fn discovery_sync_url(
    discovery_did: &str,
    auth: &DiscoveryAuthorizationState,
    endpoint_overrides: &BTreeMap<String, String>,
) -> Result<String> {
    let did_document = auth
        .did_document_snapshot
        .as_ref()
        .ok_or_else(|| anyhow!("discovery_did_document_missing"))?;
    let logical_endpoint = did_document
        .service
        .iter()
        .find(|service| {
            service
                .service_type
                .eq_ignore_ascii_case("AgentDiscoveryService")
                || service
                    .service_type
                    .eq_ignore_ascii_case("OANDiscoveryService")
        })
        .map(|service| service.service_endpoint.trim_end_matches('/').to_owned())
        .ok_or_else(|| anyhow!("discovery_service_endpoint_missing"))?;
    let endpoint = endpoint_overrides
        .get(discovery_did)
        .map(|value| value.trim_end_matches('/').to_owned())
        .unwrap_or(logical_endpoint);
    Ok(format!("{endpoint}/discovery/resources/sync-authorized"))
}

fn load_discovery_delivery_endpoint_overrides() -> Result<BTreeMap<String, String>> {
    let Some(value) = std::env::var_os("OAN_DISCOVERY_DELIVERY_ENDPOINT_OVERRIDES") else {
        return Ok(BTreeMap::new());
    };
    let value = value
        .into_string()
        .map_err(|_| anyhow!("discovery_delivery_endpoint_overrides_invalid"))?;
    parse_discovery_delivery_endpoint_overrides(&value)
}

fn parse_discovery_delivery_endpoint_overrides(value: &str) -> Result<BTreeMap<String, String>> {
    let mut overrides = BTreeMap::new();
    for entry in value.split(',').filter(|entry| !entry.trim().is_empty()) {
        let (did, endpoint) = entry
            .split_once('=')
            .ok_or_else(|| anyhow!("discovery_delivery_endpoint_override_invalid"))?;
        let did = did.trim();
        let endpoint = endpoint.trim().trim_end_matches('/');
        if !did.starts_with("did:oan:")
            || !(endpoint.starts_with("http://") || endpoint.starts_with("https://"))
            || overrides
                .insert(did.to_owned(), endpoint.to_owned())
                .is_some()
        {
            return Err(anyhow!("discovery_delivery_endpoint_override_invalid"));
        }
    }
    Ok(overrides)
}

async fn run_discovery_notify_cycle(state: &AppState) -> Result<Value> {
    let started = std::time::Instant::now();
    if let Some(age_ms) = oldest_ready_discovery_target_age_ms(state).await? {
        record_worker_oldest_pending_age(state, false, age_ms);
    }
    let (ready_depth_before, pending_depth_before) = discovery_queue_depths(state).await?;
    let claim_started = std::time::Instant::now();
    let targets = claim_discovery_targets(
        state,
        "root-discovery-worker",
        effective_worker_batch_size(
            state.config.security.workers.discovery_batch_size,
            ready_depth_before,
            2,
        ),
        state.config.security.workers.lease_seconds,
    )
    .await?;
    let claim_elapsed_ms = claim_started.elapsed().as_millis();
    let claimed_count = targets.len();
    let claimed_cursor_lag: i64 = targets
        .iter()
        .map(|target| (target.target_cursor - target.delivered_cursor).max(0))
        .sum();
    let authorization_state = current_authorization_state(state);
    let mut notified = Vec::new();
    let mut failed = Vec::<Value>::new();
    let mut carry_forward_count = 0usize;
    let concurrency = state.config.security.workers.discovery_concurrency.max(1);
    let discovery_item_batch_size = effective_discovery_target_item_batch_size(
        state.config.security.workers.discovery_batch_size,
        claimed_count,
        concurrency,
        claimed_cursor_lag,
    );
    let mut in_flight = JoinSet::new();
    let mut target_iter = targets.into_iter();
    let notify_started = std::time::Instant::now();

    loop {
        while in_flight.len() < concurrency {
            let Some(lease) = target_iter.next() else {
                break;
            };
            let state = state.clone();
            let auth = authorization_state
                .discovery_nodes
                .get(&lease.discovery_did)
                .cloned();
            in_flight.spawn(async move {
                let Some(auth) = auth else {
                    mark_discovery_target_retry(
                        &state,
                        &lease.discovery_did,
                        "discovery_not_authorized",
                        &lease.lease_owner,
                    )
                    .await?;
                    return Ok::<Value, anyhow::Error>(json!({
                        "kind": "failed",
                        "discoveryDid": lease.discovery_did,
                        "error": "discovery_not_authorized"
                    }));
                };
                if auth.status != "active" {
                    mark_discovery_target_retry(
                        &state,
                        &lease.discovery_did,
                        "discovery_not_active",
                        &lease.lease_owner,
                    )
                    .await?;
                    return Ok(json!({
                        "kind": "failed",
                        "discoveryDid": lease.discovery_did,
                        "error": "discovery_not_active"
                    }));
                }
                if let Err(reason) = ensure_governance_active(
                    &state,
                    GovernanceSubjectType::Discovery,
                    &lease.discovery_did,
                )
                .await
                {
                    mark_discovery_target_retry(
                        &state,
                        &lease.discovery_did,
                        &reason,
                        &lease.lease_owner,
                    )
                    .await?;
                    mark_local_governance_inactive(
                        &state,
                        GovernanceSubjectType::Discovery,
                        &lease.discovery_did,
                        &reason,
                    )?;
                    return Ok(json!({
                        "kind": "failed",
                        "discoveryDid": lease.discovery_did,
                        "error": reason
                    }));
                }
                let sync_url = match discovery_sync_url(
                    &lease.discovery_did,
                    &auth,
                    &state.discovery_delivery_endpoint_overrides,
                ) {
                    Ok(url) => url,
                    Err(err) => {
                        mark_discovery_target_retry(
                            &state,
                            &lease.discovery_did,
                            &err.to_string(),
                            &lease.lease_owner,
                        )
                        .await?;
                        return Ok(json!({
                            "kind": "failed",
                            "discoveryDid": lease.discovery_did,
                            "error": err.to_string()
                        }));
                    }
                };
                let summary_items = authorized_discovery_summary_items(
                    &state,
                    &lease.discovery_did,
                    lease.delivered_cursor,
                    lease.target_cursor,
                    discovery_item_batch_size.max(1),
                )
                .await?;
                if summary_items.is_empty() {
                    let error = "discovery_summary_waiting_for_publication";
                    mark_discovery_target_retry(
                        &state,
                        &lease.discovery_did,
                        error,
                        &lease.lease_owner,
                    )
                    .await?;
                    return Ok(json!({
                        "kind": "deferred",
                        "discoveryDid": lease.discovery_did,
                        "error": error
                    }));
                }
                let max_items = discovery_item_batch_size.max(1);
                let batch_target_cursor = summary_items
                    .last()
                    .map(|item| item.publication_cursor)
                    .unwrap_or(lease.target_cursor)
                    .min(lease.target_cursor)
                    .max(lease.delivered_cursor);
                let mut notification = json!({
                    "maxPublications": max_items,
                    "cursorHint": batch_target_cursor,
                    "items": summary_items
                });
                let admission_mode = state
                    .config
                    .security
                    .infrastructure_admission
                    .mode
                    .parse::<AdmissionMode>()
                    .map_err(|error| anyhow!(error))?;
                let mut admission_session = None;
                if admission_mode != AdmissionMode::Disabled {
                    let session = state
                        .infrastructure_admission
                        .active_for_subject(
                            &lease.discovery_did,
                            InfrastructureNodeRole::Discovery,
                        )
                        .await;
                    if let Some(session) = session {
                        let binding = build_root_discovery_binding(&state, &session, &notification)?;
                        notification["admissionEpoch"] = json!(session.grant.admission_epoch);
                        notification["admissionBinding"] = serde_json::to_value(binding)?;
                        admission_session = Some(session);
                    } else if admission_mode == AdmissionMode::Required
                        || (admission_mode == AdmissionMode::Optional
                            && !state
                                .config
                                .security
                                .infrastructure_admission
                                .optional_legacy_subjects
                                .contains(&lease.discovery_did))
                    {
                        mark_discovery_target_retry(
                            &state,
                            &lease.discovery_did,
                            "admission_required",
                            &lease.lease_owner,
                        )
                        .await?;
                        return Ok(json!({
                            "kind": "deferred",
                            "discoveryDid": lease.discovery_did,
                            "error": "admission_required"
                        }));
                    }
                }
                let response = state
                    .client
                    .post(&sync_url)
                    .json(&notification)
                    .send()
                    .await;
                match response {
                    Ok(response) if response.status().is_success() => {
                        let response_body = response.json::<Value>().await.unwrap_or_else(|_| json!({}));
                        if let Some(session) = admission_session.as_ref() {
                            let confirmation = verify_discovery_sync_confirmation(
                                &state,
                                session,
                                &response_body,
                            );
                            if admission_mode != AdmissionMode::Observe {
                                if let Err(error) = confirmation {
                                    mark_discovery_target_retry(
                                        &state,
                                        &lease.discovery_did,
                                        "admission_binding_invalid",
                                        &lease.lease_owner,
                                    )
                                    .await?;
                                    return Ok(json!({
                                        "kind": "deferred",
                                        "discoveryDid": lease.discovery_did,
                                        "error": error.to_string()
                                    }));
                                }
                            }
                        }
                        let delivered_cursor = response_body
                            .get("toCursor")
                            .and_then(Value::as_i64);
                        let delivered_cursor = delivered_cursor
                            .unwrap_or(batch_target_cursor)
                            .min(batch_target_cursor)
                            .max(lease.delivered_cursor);
                        let rejected_count = response_body
                            .get("rejectedCount")
                            .and_then(Value::as_i64)
                            .unwrap_or(0);
                        let cursor_lag = response_body
                            .get("cursorLag")
                            .and_then(Value::as_i64)
                            .unwrap_or_else(|| batch_target_cursor.saturating_sub(delivered_cursor));
                        if delivered_cursor > lease.delivered_cursor {
                            mark_discovery_target_notified(
                                &state,
                                &lease.discovery_did,
                                delivered_cursor,
                                &lease.lease_owner,
                            )
                            .await?;
                            if delivered_cursor < lease.target_cursor {
                                signal_worker_event(&state, false);
                            }
                        }
                        if rejected_count > 0 {
                            let error = format!(
                                "discovery_partial_sync:delivered={delivered_cursor}:target={}:rejected={rejected_count}:cursorLag={cursor_lag}",
                                batch_target_cursor
                            );
                            mark_discovery_target_retry(
                                &state,
                                &lease.discovery_did,
                                &error,
                                &lease.lease_owner,
                            )
                            .await?;
                            return Ok(json!({
                                "kind": "partial",
                                "rootDid": state.root_did,
                                "targetDiscoveryDid": lease.discovery_did,
                                "authorizedDomains": auth.authorized_domains,
                                "itemCount": summary_items.len(),
                                "deliveredCursor": delivered_cursor,
                                "targetCursor": batch_target_cursor,
                                "pendingTargetCursor": lease.target_cursor,
                                "previousDeliveredCursor": lease.delivered_cursor,
                                "syncUrl": sync_url,
                                "syncResult": response_body,
                                "error": error,
                                "createdAt": Utc::now()
                            }));
                        }
                        if cursor_lag > 0 || delivered_cursor < batch_target_cursor {
                            return Ok(json!({
                                "kind": "notified",
                                "rootDid": state.root_did,
                                "targetDiscoveryDid": lease.discovery_did,
                                "authorizedDomains": auth.authorized_domains,
                                "itemCount": summary_items.len(),
                                "deliveredCursor": delivered_cursor,
                                "targetCursor": batch_target_cursor,
                                "pendingTargetCursor": lease.target_cursor,
                                "remainingCursorLag": lease.target_cursor.saturating_sub(delivered_cursor),
                                "previousDeliveredCursor": lease.delivered_cursor,
                                "syncUrl": sync_url,
                                "syncResult": response_body,
                                "partialProgress": true,
                                "createdAt": Utc::now()
                            }));
                        }
                        Ok(json!({
                            "kind": "notified",
                            "rootDid": state.root_did,
                            "targetDiscoveryDid": lease.discovery_did,
                            "authorizedDomains": auth.authorized_domains,
                            "itemCount": summary_items.len(),
                            "deliveredCursor": delivered_cursor,
                            "targetCursor": batch_target_cursor,
                            "pendingTargetCursor": lease.target_cursor,
                            "remainingCursorLag": lease.target_cursor.saturating_sub(delivered_cursor),
                            "previousDeliveredCursor": lease.delivered_cursor,
                            "syncUrl": sync_url,
                            "syncResult": response_body,
                            "createdAt": Utc::now()
                        }))
                    }
                    Ok(response) => {
                        let status = response.status().as_u16();
                        let body = response.text().await.unwrap_or_default();
                        let error = if body.is_empty() {
                            format!("status:{status}")
                        } else {
                            format!("status:{status}:{body}")
                        };
                        mark_discovery_target_retry(
                            &state,
                            &lease.discovery_did,
                            &error,
                            &lease.lease_owner,
                        )
                        .await?;
                        Ok(json!({
                            "kind": "failed",
                            "discoveryDid": lease.discovery_did,
                            "syncUrl": sync_url,
                            "status": status,
                            "error": error
                        }))
                    }
                    Err(err) => {
                        let error = err.to_string();
                        mark_discovery_target_retry(
                            &state,
                            &lease.discovery_did,
                            &error,
                            &lease.lease_owner,
                        )
                        .await?;
                        Ok(json!({
                            "kind": "failed",
                            "discoveryDid": lease.discovery_did,
                            "syncUrl": sync_url,
                            "error": error
                        }))
                    }
                }
            });
        }

        let Some(joined) = in_flight.join_next().await else {
            break;
        };
        match joined {
            Ok(Ok(result)) if result["kind"] == "notified" => {
                if result["remainingCursorLag"].as_i64().unwrap_or(0) > 0 {
                    carry_forward_count = carry_forward_count.saturating_add(1);
                }
                notified.push(result)
            }
            Ok(Ok(result)) => failed.push(result),
            Ok(Err(err)) => failed.push(json!({ "error": err.to_string() })),
            Err(err) => failed.push(json!({ "error": err.to_string() })),
        }
    }
    let elapsed_ms = started.elapsed().as_millis();
    let notify_elapsed_ms = notify_started.elapsed().as_millis();
    let prepare_elapsed_ms = elapsed_ms.saturating_sub(claim_elapsed_ms + notify_elapsed_ms);
    let (ready_depth_after, pending_depth_after) = discovery_queue_depths(state).await?;
    record_discovery_worker_runtime(
        state,
        DiscoveryWorkerRuntimeSample {
            elapsed_ms,
            success_count: notified.len(),
            failed_count: failed.len(),
            batch_size: effective_worker_batch_size(
                state.config.security.workers.discovery_batch_size,
                ready_depth_before,
                2,
            ),
            concurrency,
            stage_metrics: DiscoveryWorkerStageMetrics {
                claim_elapsed_ms,
                prepare_elapsed_ms,
                notify_elapsed_ms,
            },
            outcome_metrics: DiscoveryWorkerOutcomeMetrics {
                claimed_target_count: claimed_count,
                carry_forward_count,
                ready_queue_depth_after: ready_depth_after,
                pending_queue_depth_after: pending_depth_after,
                claimed_cursor_lag,
                item_batch_size: discovery_item_batch_size,
            },
        },
    );
    let result = json!({
        "status": if failed.is_empty() { "ok" } else { "partial" },
        "notificationMode": "worker-watermark-trigger",
        "claimedTargetCount": claimed_count,
        "targetCount": notified.len() + failed.len(),
        "successCount": notified.len(),
        "notifiedCount": notified.len(),
        "failedCount": failed.len(),
        "carryForwardCount": carry_forward_count,
        "claimElapsedMs": claim_elapsed_ms,
        "prepareElapsedMs": prepare_elapsed_ms,
        "notifyElapsedMs": notify_elapsed_ms,
        "elapsedMs": elapsed_ms,
        "drainRatePerSec": drain_rate_per_sec(notified.len(), elapsed_ms),
        "claimedCursorLag": claimed_cursor_lag,
        "itemBatchSize": discovery_item_batch_size,
        "concurrency": concurrency,
        "readyQueueDepthBefore": ready_depth_before,
        "pendingQueueDepthBefore": pending_depth_before,
        "readyQueueDepthAfter": ready_depth_after,
        "pendingQueueDepthAfter": pending_depth_after,
        "targets": notified,
        "failed": failed
    });
    write_queue_cycle_history(
        state,
        "discovery-notify-cycle-history",
        json!({
            "cycleType": "discovery-notify",
            "processedAt": Utc::now(),
            "trigger": "worker-cycle",
            "targetCount": result["targetCount"],
            "notifiedCount": result["notifiedCount"],
            "failed": result["failed"]
        }),
    )
    .await?;
    Ok(result)
}

fn drain_rate_per_sec(success_count: usize, elapsed_ms: u128) -> f64 {
    if success_count == 0 {
        return 0.0;
    }
    let elapsed_seconds = (elapsed_ms as f64 / 1000.0).max(0.001);
    success_count as f64 / elapsed_seconds
}

fn value_u64(result: &Value, field: &str) -> u64 {
    result.get(field).and_then(Value::as_u64).unwrap_or(0)
}

fn cdn_cycle_made_progress(result: &Value) -> bool {
    value_u64(result, "publishedCount") > 0 || value_u64(result, "failedCount") > 0
}

fn cdn_cycle_should_continue_immediately(result: &Value) -> bool {
    let ready_after = value_u64(result, "readyQueueDepthAfter");
    let attempted = value_u64(result, "attemptedCount");
    let effective_batch_size = value_u64(result, "effectiveBatchSize");
    ready_after > 0 || (effective_batch_size > 0 && attempted >= effective_batch_size)
}

fn discovery_cycle_made_progress(result: &Value) -> bool {
    discovery_cycle_advanced_cursor_count(result) > 0
}

fn discovery_cycle_should_continue_immediately(result: &Value) -> bool {
    discovery_cycle_advanced_cursor_count(result) > 0
}

fn discovery_cycle_advanced_cursor_count(result: &Value) -> u64 {
    result
        .get("targets")
        .and_then(Value::as_array)
        .map(|targets| {
            targets
                .iter()
                .filter(|target| {
                    let delivered = target
                        .get("deliveredCursor")
                        .and_then(Value::as_i64)
                        .unwrap_or_default();
                    let previous = target
                        .get("previousDeliveredCursor")
                        .and_then(Value::as_i64)
                        .unwrap_or_default();
                    delivered > previous
                })
                .count() as u64
        })
        .unwrap_or_default()
}

async fn cdn_queue_depths(state: &AppState) -> Result<(usize, usize)> {
    if let Some(counts) = root_status_counts_from_database(state).await? {
        return Ok((
            counts.cdn_outbox_ready_count.max(0) as usize,
            counts.cdn_outbox_active_count.max(0) as usize,
        ));
    }
    let ready = read_ready_cdn_queue(state).await?.len();
    let active = read_cdn_queue(state).await?.len();
    Ok((ready, active))
}

async fn discovery_queue_depths(state: &AppState) -> Result<(usize, usize)> {
    if let Some(counts) = root_status_counts_from_database(state).await? {
        return Ok((
            counts.discovery_ready_queue_count.max(0) as usize,
            counts.discovery_pending_queue_count.max(0) as usize,
        ));
    }
    Ok((
        read_ready_discovery_queue(state).await?.len(),
        read_discovery_queue(state).await?.len(),
    ))
}

async fn write_queue_cycle_history(state: &AppState, namespace: &str, item: Value) -> Result<()> {
    if let Some(sqlite) = &state.sqlite {
        sqlite
            .upsert_json(
                namespace,
                &format!("{}", Utc::now().timestamp_nanos_opt().unwrap_or_default()),
                &item,
            )
            .await?;
        return Ok(());
    }
    if let Some(postgres) = &state.postgres {
        postgres
            .upsert_json(
                namespace,
                &format!("{}", Utc::now().timestamp_nanos_opt().unwrap_or_default()),
                &item,
            )
            .await?;
        return Ok(());
    }
    let mut history: Vec<Value> = state
        .data
        .read(format!("indexes/{namespace}.json"))
        .unwrap_or_default();
    history.push(item);
    state
        .data
        .write(format!("indexes/{namespace}.json"), &history)?;
    Ok(())
}

fn default_tag_tree() -> CapabilityTagTree {
    CapabilityTagTree {
        version: 1,
        tags: vec![
            tag("text-processing", "Text Processing", None, &[]),
            tag(
                "translation",
                "Translation",
                Some("text-processing"),
                &["translate"],
            ),
            tag(
                "summarization",
                "Summarization",
                Some("text-processing"),
                &["summary"],
            ),
            tag("echo", "Echo", Some("text-processing"), &[]),
            tag("mcp", "MCP", None, &[]),
            tag("a2a", "A2A", None, &[]),
        ],
        tree: vec![],
    }
}

fn tag(id: &str, label: &str, parent: Option<&str>, aliases: &[&str]) -> CapabilityTag {
    CapabilityTag {
        id: id.to_owned(),
        label: label.to_owned(),
        parent: parent.map(ToOwned::to_owned),
        aliases: aliases.iter().map(|value| (*value).to_owned()).collect(),
    }
}

