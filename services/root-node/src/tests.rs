// Copyright (c) 2026 OpenAgenet contributors
//
// Initial author: JINLIANG XU
// Email: jlxufly@gmail.com

use super::*;
use axum::{body::Body, http::Request, routing::post, Router};
use chrono::Duration;
use oan_core::{
    CryptoSuite, ImplementationLink, OanMetadata, PackageInfo, ProtocolBinding,
    ResourceDescription, ResourceType, ServiceEndpoint, VerificationMethod,
};
use oan_crypto::{
    generate_ed25519_keypair, hash_json_with_suite, private_key_jwk, public_key_jwk,
    public_key_multibase, sign_oan_data_integrity, SigningKey as OanSigningKey,
    VerifyingKey as OanVerifyingKey,
};
use oan_protocol::{
    ControllerAuthorizationChallenge, ControllerAuthorizationProofBundle, DidControlChallenge,
    SubjectControlProofBundle, PURPOSE_RESOURCE_REGISTRATION,
};
use std::sync::OnceLock;
use tempfile::tempdir;
use tokio::sync::Mutex as TokioMutex;
use tower::ServiceExt;

static POSTGRES_CONTROLLER_TEST_LOCK: OnceLock<TokioMutex<()>> = OnceLock::new();

fn root_did() -> &'static str {
    "did:oan:AGRT7:5HkPq7Vm3RdT9Ya2WcX8Ns4Bf6GjLeZu"
}

fn registrar_did() -> &'static str {
    "did:oan:5HkPq:5HkPq7Vm3RdT9Ya2WcX8Ns4Bf6GjLeZu"
}

fn discovery_did() -> &'static str {
    "did:oan:5HkPq:8HkPq7Vm3RdT9Ya2WcX8Ns4Bf6GjLeZu"
}

fn resource_did() -> &'static str {
    "did:oan:5HkPq:7HkPq7Vm3RdT9Ya2WcX8Ns4Bf6GjLeZu"
}

fn test_ed25519_key(label: &str) -> ed25519_dalek::SigningKey {
    let mut seed = [0u8; 32];
    for (index, byte) in label.as_bytes().iter().enumerate() {
        let slot = index % seed.len();
        seed[slot] = seed[slot]
            .wrapping_add(*byte)
            .wrapping_add((index as u8).wrapping_mul(31));
    }
    ed25519_dalek::SigningKey::from_bytes(&seed)
}

fn openagenet_test_tag_tree() -> CapabilityTagTree {
    CapabilityTagTree {
        version: 1,
        tags: vec![
            tag("openagenet.local", "OpenAgenet Local", None, &[]),
            tag(
                "openagenet.local.agent",
                "OpenAgenet Local Agent",
                Some("openagenet.local"),
                &[],
            ),
            tag(
                "unassigned.openagenet.local.agent",
                "Unassigned OpenAgenet Agent",
                None,
                &[],
            ),
        ],
        tree: vec![],
    }
}

fn did_document_with_key(did: &str, key: &ed25519_dalek::SigningKey) -> DidDocument {
    let key_id = format!("{did}#key-1");
    let multikey_id = format!("{did}#key-multikey");
    let verifying_key = OanVerifyingKey::Ed25519 {
        suite: CryptoSuite::Ed25519Sha256,
        key: key.verifying_key(),
    };
    let document = DidDocument {
        context: vec![
            "https://www.w3.org/ns/did/v1".to_owned(),
            "https://openagenet.xyz/did-oan-specs/v1".to_owned(),
            "https://w3id.org/security/suites/ed25519-2020/v1".to_owned(),
        ],
        id: did.to_owned(),
        controller: Some(oan_core::DidController::Did(did.to_owned())),
        verification_method: vec![
            VerificationMethod {
                id: key_id.clone(),
                method_type: "Ed25519VerificationKey2020".to_owned(),
                controller: did.to_owned(),
                crypto_suite: Some(CryptoSuite::Ed25519Sha256),
                public_key_format: Some("multibase".to_owned()),
                public_key_multibase: Some(public_key_multibase(&verifying_key)),
                public_key_jwk: Some(public_key_jwk(&verifying_key)),
            },
            VerificationMethod {
                id: multikey_id.clone(),
                method_type: "Multikey".to_owned(),
                controller: did.to_owned(),
                crypto_suite: Some(CryptoSuite::Ed25519Sha256),
                public_key_format: Some("multibase".to_owned()),
                public_key_multibase: Some(ed25519_public_key_multibase(&verifying_key).unwrap()),
                public_key_jwk: None,
            },
        ],
        authentication: vec![key_id.clone(), multikey_id.clone()],
        assertion_method: vec![key_id.clone(), multikey_id],
        capability_invocation: vec![key_id.clone()],
        service: vec![],
        proof: None,
        oan_metadata: None,
    };
    sign_test_did_document(&document, key)
}

fn sign_test_did_document(document: &DidDocument, key: &ed25519_dalek::SigningKey) -> DidDocument {
    for _ in 0..10 {
        let mut unsigned = document.clone();
        unsigned.proof = None;
        let did = unsigned.id.clone();
        let signing_key = OanSigningKey::Ed25519 {
            suite: CryptoSuite::Ed25519Sha256,
            key: key.clone(),
        };
        let private_jwk = private_key_jwk(&signing_key);
        let signed = std::thread::Builder::new()
            .name("root-test-did-signer".to_owned())
            .stack_size(16 * 1024 * 1024)
            .spawn(move || {
                tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .unwrap()
                    .block_on(sign_oan_data_integrity(
                        serde_json::to_value(&unsigned).unwrap(),
                        &did,
                        private_jwk,
                    ))
            })
            .unwrap()
            .join()
            .unwrap()
            .unwrap();
        let signed_document = serde_json::from_value::<DidDocument>(signed).unwrap();
        if verify_did_document_proof_standard_value_blocking(
            serde_json::to_value(&signed_document).unwrap(),
        )
        .is_ok()
        {
            return signed_document;
        }
    }
    panic!("test DID document signer produced an invalid standard proof");
}

fn infrastructure_document_with_key(
    did: &str,
    key: &ed25519_dalek::SigningKey,
    role: GovernanceSubjectType,
    endpoint: &str,
    authorized_domains: Vec<String>,
) -> DidDocument {
    let mut document = did_document_with_key(did, key);
    let service_type = match role {
        GovernanceSubjectType::Registrar => "OANRegistrarService",
        GovernanceSubjectType::Discovery => "OANDiscoveryService",
        GovernanceSubjectType::VcIssuer => "OANVcIssuerService",
    };
    document.context = vec![
        "https://www.w3.org/ns/did/v1".to_owned(),
        "https://openagenet.xyz/did-oan-specs/v1".to_owned(),
        "https://w3id.org/security/suites/ed25519-2020/v1".to_owned(),
    ];
    document.service = vec![ServiceEndpoint {
        id: format!("{did}#service"),
        service_type: service_type.to_owned(),
        service_endpoint: endpoint.to_owned(),
        version: Some("1.0.0".to_owned()),
        protocol: Some("https".to_owned()),
        server_type: None,
        port: None,
    }];
    document.oan_metadata = Some(OanMetadata {
        subject_type: SubjectType::InfrastructureNode,
        resource_type: match role {
            GovernanceSubjectType::Registrar => ResourceType::RegistrarNode,
            GovernanceSubjectType::Discovery => ResourceType::DiscoveryNode,
            GovernanceSubjectType::VcIssuer => ResourceType::VcIssuerNode,
        },
        external_identifiers: vec![],
        identity_type: None,
        controller_did: None,
        publisher_did: None,
        issuer_did: None,
        ttl: None,
        resource_description: None,
        agent_description: None,
        capability_tags: Vec::new(),
        authorized_domains,
        protocol_bindings: Vec::new(),
        implementation_links: Vec::new(),
        credential_requirements: Vec::new(),
        package_info: None,
        service_policy: None,
        network_scope: None,
        lifecycle_state: Some("active".to_owned()),
        extra: BTreeMap::new(),
    });
    sign_test_did_document(&document, key)
}

fn resource_document_with_key(did: &str, key: &ed25519_dalek::SigningKey) -> DidDocument {
    let key_id = format!("{did}#key-1");
    let verifying_key = OanVerifyingKey::Ed25519 {
        suite: CryptoSuite::Ed25519Sha256,
        key: key.verifying_key(),
    };
    let document = DidDocument {
        context: vec![
            "https://www.w3.org/ns/did/v1".to_owned(),
            "https://openagenet.xyz/did-oan-specs/v1".to_owned(),
            "https://w3id.org/security/suites/ed25519-2020/v1".to_owned(),
        ],
        id: did.to_owned(),
        controller: Some(oan_core::DidController::Did(did.to_owned())),
        verification_method: vec![VerificationMethod {
            id: key_id.clone(),
            method_type: "Ed25519VerificationKey2020".to_owned(),
            controller: did.to_owned(),
            crypto_suite: Some(CryptoSuite::Ed25519Sha256),
            public_key_format: Some("multibase".to_owned()),
            public_key_multibase: Some(public_key_multibase(&verifying_key)),
            public_key_jwk: Some(public_key_jwk(&verifying_key)),
        }],
        authentication: vec![key_id.clone()],
        assertion_method: vec![key_id.clone()],
        capability_invocation: vec![key_id.clone()],
        service: vec![ServiceEndpoint {
            id: format!("{did}#download"),
            service_type: "SkillPackageDownload".to_owned(),
            service_endpoint: "https://example.org/skills/contract-review.json".to_owned(),
            version: Some("1.0.0".to_owned()),
            protocol: Some("https".to_owned()),
            server_type: None,
            port: None,
        }],
        proof: None,
        oan_metadata: Some(OanMetadata {
            subject_type: SubjectType::Skill,
            resource_type: ResourceType::Skill,
            external_identifiers: vec![],
            identity_type: None,
            controller_did: None,
            publisher_did: Some("did:oan:AGUS:8HkPq7Vm3RdT9Ya2WcX8Ns4Bf6GjLeZu".to_owned()),
            issuer_did: None,
            ttl: None,
            resource_description: Some(ResourceDescription {
                name: Some("Contract Review Skill".to_owned()),
                description: Some("Review contracts and flag risky clauses".to_owned()),
                capability_tags: vec!["legal.contract.review".to_owned()],
                use_case_examples: vec!["Review termination clause".to_owned()],
                ..Default::default()
            }),
            agent_description: None,
            capability_tags: vec!["legal.contract.review".to_owned()],
            authorized_domains: vec!["legal".to_owned()],
            protocol_bindings: vec![ProtocolBinding {
                id: format!("{did}#binding-https"),
                protocol: "https".to_owned(),
                version: None,
                transport: Some("http".to_owned()),
                service_ref: Some(format!("{did}#download")),
                schema_ref: None,
                extra: Default::default(),
            }],
            implementation_links: vec![ImplementationLink {
                relation: "download".to_owned(),
                target_did: did.to_owned(),
                target_type: Some(ResourceType::Skill),
                target_service: Some(format!("{did}#download")),
                version_constraint: Some("1".to_owned()),
            }],
            credential_requirements: vec![],
            package_info: None,
            service_policy: None,
            network_scope: None,
            lifecycle_state: Some("active".to_owned()),
            extra: Default::default(),
        }),
    };
    sign_test_did_document(&document, key)
}

fn app_state(dir: &std::path::Path) -> AppState {
    let root_key = test_ed25519_key(root_did());
    JsonStore::new(dir)
        .write(
            "did-document.json",
            &did_document_with_key(root_did(), &root_key),
        )
        .unwrap();
    let mut security = SecurityConfig::default();
    security.trust_indexer.enabled = false;
    AppState {
        data: JsonStore::new(dir),
        config: Config {
            runtime: Default::default(),
            database: Default::default(),
            server: ServerConfig {
                host: "127.0.0.1".to_owned(),
                port: 8001,
                endpoint: Some("http://127.0.0.1:8001".to_owned()),
            },
            cors: CorsConfig::default(),
            debug: DebugConfig::default(),
            events: EventStreamConfig::default(),
            security,
            paths: PathConfig {
                data_dir: dir.to_path_buf(),
                identity_file: dir.join("identity.json"),
                database_url: None,
                bulletin_file: dir.join("bulletin.json"),
                capability_tree_file: dir.join("capability-tree.json"),
                authorization_state_file: dir.join("authorization-state.json"),
                request_nonce_file: dir.join("request-nonces.json"),
                controller_authorization_nonce_file: dir
                    .join("controller-authorization-nonces.json"),
            },
        },
        root_did: root_did().to_owned(),
        signing_key: OanSigningKey::Ed25519 {
            suite: CryptoSuite::Ed25519Sha256,
            key: root_key,
        },
        credential_signing_key: CredentialSigningKey::Ed25519,
        tag_tree: Arc::new(default_tag_tree()),
        sqlite: None,
        postgres: None,
        request_nonce_store: RootRequestNonceBackend::LegacyFile(dir.join("request-nonces.json")),
        authorization_state: Arc::new(Mutex::new(AuthorizationState::default())),
        client: reqwest::Client::new(),
        trust_indexer_client: reqwest::Client::new(),
        event_publisher: EventPublisher::Succeed,
        worker_runtime: Arc::new(Mutex::new(WorkerRuntimeState::default())),
        event_runtime: Arc::new(Mutex::new(EventRuntimeState::default())),
        admission_runtime: Arc::new(Mutex::new(AdmissionRuntimeState::default())),
        status_counts_cache: Arc::new(Mutex::new(None)),
        worker_wake_state: Arc::new(Mutex::new(WorkerWakeState::default())),
        admission_semaphore: Arc::new(Semaphore::new(
            SecurityConfig::default()
                .workers
                .admission_concurrency
                .max(1),
        )),
        cdn_worker_notify: Arc::new(Notify::new()),
        discovery_worker_notify: Arc::new(Notify::new()),
        infrastructure_admission: AdmissionCoordinator::default(),
        admission_runtime_client: None,
        credential_issuer: None,
        discovery_delivery_endpoint_overrides: Arc::new(BTreeMap::new()),
    }
}






fn nested_shared_tag_tree() -> CapabilityTagTree {
    let mut tree = default_tag_tree();
    tree.tree = vec![oan_core::CapabilityTreeNode {
        id: "text-processing".to_owned(),
        label: "Text Processing".to_owned(),
        children: vec![oan_core::CapabilityTreeNode {
            id: "translation".to_owned(),
            label: "Translation".to_owned(),
            children: vec![],
        }],
    }];
    tree
}









fn package_from_request(
    state: &AppState,
    request: &ResourceVerifyAndPublishRequest,
) -> ResourcePackage {
    let metadata = build_resource_metadata(&request.submission).unwrap();
    ResourcePackage {
        package_version: request.submission.package_version.clone(),
        resource_did: request.submission.resource_did.clone(),
        resource_type: request.submission.resource_type.clone(),
        did_document: request.submission.did_document.clone(),
        did_document_raw: None,
        did_document_hash: request.submission.did_document_hash.clone(),
        metadata_hash: request.submission.metadata_hash.clone(),
        package_hash: request.submission.package_hash.clone(),
        hash_algorithm: request.submission.hash_algorithm.clone(),
        metadata,
        root_proof: RootProof {
            root_did: state.root_did.clone(),
            bulletin_event_hash: None,
            signature: None,
            package_claims: Some(json!({
                "resourceDid": request.submission.resource_did,
                "resourceType": request.submission.resource_type,
                "version": request.submission.package_version,
                "didDocumentHash": request.submission.did_document_hash,
                "metadataHash": request.submission.metadata_hash,
                "packageHash": request.submission.package_hash,
                "hashAlgorithm": request.submission.hash_algorithm,
                "lifecycleState": "active"
            })),
            proof: None,
            crypto_suite: Some(CryptoSuite::Ed25519Sha256),
            hash_algorithm: Some("sha256".to_owned()),
        },
        created_at: Utc::now(),
    }
}

#[derive(Clone)]
struct MockTrustIndexerState {
    active: bool,
    unhealthy: bool,
    subject_did: String,
    subject_type: GovernanceSubjectType,
    metadata_hash: String,
    authorized_domains: Vec<String>,
}

async fn mock_trust_indexer(
    active: bool,
    subject_type: GovernanceSubjectType,
    subject_did: String,
    metadata_hash: String,
    authorized_domains: Vec<String>,
) -> String {
    mock_trust_indexer_with_health(
        active,
        false,
        subject_type,
        subject_did,
        metadata_hash,
        authorized_domains,
    )
    .await
}

async fn mock_trust_indexer_with_health(
    active: bool,
    unhealthy: bool,
    subject_type: GovernanceSubjectType,
    subject_did: String,
    metadata_hash: String,
    authorized_domains: Vec<String>,
) -> String {
    async fn governance_handler(State(state): State<MockTrustIndexerState>) -> Json<Value> {
        Json(json!({
            "governance_active": state.active,
            "authorized": state.active,
            "reason": if state.active { "active" } else { "revoked" },
            "subject_type": state.subject_type.label(),
            "subject_type_code": state.subject_type.code(),
            "subject_did": state.subject_did,
            "status": if state.active { "active" } else { "revoked" },
            "scope": "chain_governance_state_only"
        }))
    }
    async fn subject_handler(
        State(state): State<MockTrustIndexerState>,
    ) -> (StatusCode, Json<Value>) {
        if !state.active {
            return (
                StatusCode::OK,
                Json(json!({
                    "subject_type": state.subject_type.code(),
                    "subject_type_label": state.subject_type.label(),
                    "subject_did": state.subject_did,
                    "status": 3,
                    "status_label": "revoked",
                    "authorized_domains": state.authorized_domains,
                    "policy_hash": "policy",
                    "metadata_hash": state.metadata_hash,
                    "effective_from_ms": 0,
                    "expires_at_ms": 0,
                    "version": 1,
                    "updated_at_ms": 1,
                    "last_sequence": 7,
                    "last_event_digest": "digest"
                })),
            );
        }
        (
            StatusCode::OK,
            Json(json!({
                "subject_type": state.subject_type.code(),
                "subject_type_label": state.subject_type.label(),
                "subject_did": state.subject_did,
                "status": 1,
                "status_label": "active",
                "authorized_domains": state.authorized_domains,
                "policy_hash": "policy",
                "metadata_hash": state.metadata_hash,
                "effective_from_ms": 0,
                "expires_at_ms": 0,
                "version": 1,
                "updated_at_ms": 1,
                "last_sequence": 7,
                "last_event_digest": "digest"
            })),
        )
    }
    async fn status_handler(State(state): State<MockTrustIndexerState>) -> Json<Value> {
        Json(json!({
            "package_id": "0xpackage",
            "bulletin_object_id": "0xbulletin",
            "sequence_gap_detected": state.unhealthy,
            "digest_gap_detected": state.unhealthy
        }))
    }
    let mock_state = MockTrustIndexerState {
        active,
        unhealthy,
        subject_did,
        subject_type,
        metadata_hash,
        authorized_domains,
    };
    let app = Router::new()
        .route(
            "/v1/subjects/{subject_type}/{subject_did}/governance-active",
            axum::routing::get(governance_handler),
        )
        .route(
            "/v1/subjects/{subject_type}/{subject_did}",
            axum::routing::get(subject_handler),
        )
        .route("/v1/status", axum::routing::get(status_handler))
        .with_state(mock_state);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    format!("http://{addr}")
}

fn enable_trust_indexer(state: &mut AppState, endpoint: String) {
    state.config.security.trust_indexer.enabled = true;
    state.config.security.trust_indexer.endpoint = Some(endpoint);
    state.config.security.trust_indexer.fail_mode = "closed".to_owned();
}

async fn enable_mock_registrar_indexer(state: &mut AppState, active: bool, metadata_hash: String) {
    let authorized_domains = vec!["*".to_owned()];
    let endpoint = mock_trust_indexer(
        active,
        GovernanceSubjectType::Registrar,
        registrar_did().to_owned(),
        metadata_hash,
        authorized_domains,
    )
    .await;
    enable_trust_indexer(state, endpoint);
}

fn enable_unreachable_trust_indexer(state: &mut AppState) {
    state.config.security.trust_indexer.enabled = true;
    state.config.security.trust_indexer.endpoint = Some("http://127.0.0.1:9".to_owned());
    state.config.security.trust_indexer.fail_mode = "closed".to_owned();
    state.trust_indexer_client = reqwest::Client::builder()
        .timeout(TokioDuration::from_millis(50))
        .build()
        .unwrap();
}

fn infrastructure_vc_issue_request(
    state: &AppState,
    subject_key: &ed25519_dalek::SigningKey,
    role: &str,
) -> InfrastructureAuthorizationVcIssueRequest {
    let subject_type = governance_subject_type_for_role(role).unwrap();
    let endpoint = "http://127.0.0.1:8101";
    let authorized_domains = match subject_type {
        GovernanceSubjectType::Registrar | GovernanceSubjectType::Discovery => {
            vec!["*".to_owned()]
        }
        GovernanceSubjectType::VcIssuer => Vec::new(),
    };
    let did_document = infrastructure_document_with_key(
        registrar_did(),
        subject_key,
        subject_type,
        endpoint,
        authorized_domains.clone(),
    );
    let did_document_stable_hash = stable_did_document_hash_for_root(state, &did_document).unwrap();
    let payload = InfrastructureAuthorizationVcIssuePayload {
        subject_did: registrar_did().to_owned(),
        role: role.to_owned(),
        did_document,
        did_document_stable_hash,
        authorized_domains,
        endpoint: Some(endpoint.to_owned()),
        vc_issuer_policy: None,
        issuance: CredentialIssueControl {
            operation: CredentialIssueOperation::InitialIssue,
            current_credential_id: None,
            idempotency_key: "test-infrastructure-credential-issue".to_owned(),
        },
    };
    let subject_signing_key = OanSigningKey::Ed25519 {
        suite: CryptoSuite::Ed25519Sha256,
        key: subject_key.clone(),
    };
    let upstream_auth = create_signed_request_envelope(SignedRequestEnvelopeInput {
        request_id: request_id("infrastructure-authorization-vc-issue"),
        protocol_version: OAN_RESOURCE_PROTOCOL_VERSION.to_owned(),
        purpose: PURPOSE_INFRASTRUCTURE_AUTHORIZATION_VC_ISSUE.to_owned(),
        method: "POST".to_owned(),
        path: PATH_ROOT_INFRASTRUCTURE_AUTHORIZATION_VCS_ISSUE.to_owned(),
        aud: state.root_did.clone(),
        payload: &payload,
        creator: registrar_did().to_owned(),
        verification_method: format!("{}#key-1", registrar_did()),
        signing_key: &subject_signing_key,
        nonce: request_nonce("infrastructure-authorization-vc-issue"),
    })
    .unwrap();
    InfrastructureAuthorizationVcIssueRequest {
        payload,
        upstream_auth,
    }
}

fn reauthorize_infrastructure_vc_issue_request(
    state: &AppState,
    request: &InfrastructureAuthorizationVcIssueRequest,
    subject_key: &ed25519_dalek::SigningKey,
) -> InfrastructureAuthorizationVcIssueRequest {
    let subject_signing_key = OanSigningKey::Ed25519 {
        suite: CryptoSuite::Ed25519Sha256,
        key: subject_key.clone(),
    };
    let upstream_auth = create_signed_request_envelope(SignedRequestEnvelopeInput {
        request_id: request_id("infrastructure-authorization-vc-issue"),
        protocol_version: OAN_RESOURCE_PROTOCOL_VERSION.to_owned(),
        purpose: PURPOSE_INFRASTRUCTURE_AUTHORIZATION_VC_ISSUE.to_owned(),
        method: "POST".to_owned(),
        path: PATH_ROOT_INFRASTRUCTURE_AUTHORIZATION_VCS_ISSUE.to_owned(),
        aud: state.root_did.clone(),
        payload: &request.payload,
        creator: registrar_did().to_owned(),
        verification_method: format!("{}#key-1", registrar_did()),
        signing_key: &subject_signing_key,
        nonce: request_nonce("infrastructure-authorization-vc-issue"),
    })
    .unwrap();
    InfrastructureAuthorizationVcIssueRequest {
        payload: request.payload.clone(),
        upstream_auth,
    }
}

async fn app_state_with_sqlite(dir: &std::path::Path) -> AppState {
    let mut state = app_state(dir);
    let sqlite_url = format!("sqlite:{}", dir.join("root-test.db").display());
    let sqlite = SqliteJsonStore::connect(&sqlite_url).await.unwrap();
    initialize_root_sqlite(&sqlite).await.unwrap();
    state.config.paths.database_url = Some(sqlite_url);
    state.sqlite = Some(sqlite);
    state
}

async fn app_state_with_postgres(dir: &std::path::Path) -> Option<AppState> {
    let database_url = std::env::var("OAN_TEST_POSTGRES_URL").ok()?;
    let safety_pool = sqlx::PgPool::connect(&database_url).await.unwrap();
    let database_name = sqlx::query_scalar::<_, String>("SELECT current_database()")
        .fetch_one(&safety_pool)
        .await
        .unwrap();
    assert!(
        database_name.to_ascii_lowercase().contains("test"),
        "OAN_TEST_POSTGRES_URL must select a dedicated database whose name contains 'test'"
    );
    safety_pool.close().await;

    let postgres = PostgresJsonStore::connect(&database_url).await.unwrap();
    initialize_root_postgres(&postgres).await.unwrap();
    postgres
        .execute_batch(&format!(
            r#"
                TRUNCATE TABLE
                    json_records,
                    {ROOT_BULLETIN_EVENT_TABLE},
                    {ROOT_SUBJECT_LATEST_TABLE},
                    {ROOT_SUBJECT_VERSION_TABLE},
                    {ROOT_PACKAGE_JOB_TABLE},
                    {ROOT_DISCOVERY_TARGET_TABLE},
                    {ROOT_DISCOVERY_ITEM_TABLE},
                    {ROOT_IDENTITY_RESOURCE_TABLE},
                    {ROOT_IDENTITY_BINDING_TABLE},
                    {ROOT_PROOF_NONCE_TABLE},
                    {ROOT_TRANSITION_AUDIT_TABLE},
                    {ROOT_CONTINUITY_MIGRATION_TABLE},
                    {ROOT_IDENTITY_BOOTSTRAP_STATE_TABLE},
                    {ROOT_IDENTITY_DIRECTORY_TABLE},
                    {ROOT_CDN_JOB_TABLE},
                    {ROOT_CDN_OUTBOX_TABLE}
                RESTART IDENTITY CASCADE;
                "#
        ))
        .await
        .unwrap();
    initialize_controller_continuity_postgres(&postgres)
        .await
        .unwrap();

    let mut state = app_state(dir);
    state.config.paths.database_url = Some(database_url);
    state.postgres = Some(postgres);
    Some(state)
}

async fn app_state_with_request_nonce_sqlite(dir: &std::path::Path) -> AppState {
    let mut state = app_state(dir);
    let store = RootRequestNonceStore::connect_and_migrate(
        &state.config.paths.request_nonce_file,
        state.config.security.trusted_upstream.nonce_ttl_seconds,
        Utc::now(),
    )
    .await
    .unwrap();
    state.request_nonce_store = RootRequestNonceBackend::Sqlite(store);
    state
}

fn authorize_registrar(state: &AppState, key: &ed25519_dalek::SigningKey) {
    authorize_registrar_with_domains(state, key, vec!["*".to_owned()]);
}

fn authorize_registrar_with_domains(
    state: &AppState,
    key: &ed25519_dalek::SigningKey,
    authorized_domains: Vec<String>,
) {
    let mut did_document = did_document_with_key(registrar_did(), key);
    did_document.oan_metadata = Some(OanMetadata {
        subject_type: SubjectType::InfrastructureNode,
        resource_type: ResourceType::RegistrarNode,
        external_identifiers: vec![],
        identity_type: None,
        controller_did: None,
        publisher_did: None,
        issuer_did: None,
        ttl: None,
        resource_description: None,
        agent_description: None,
        capability_tags: Vec::new(),
        authorized_domains: authorized_domains.clone(),
        protocol_bindings: Vec::new(),
        implementation_links: Vec::new(),
        credential_requirements: Vec::new(),
        package_info: None,
        service_policy: None,
        network_scope: None,
        lifecycle_state: Some("active".to_owned()),
        extra: Default::default(),
    });
    let did_document_hash =
        hash_json_with_suite(CryptoSuite::Ed25519Sha256, &did_document).unwrap();
    let entry = NodeAuthorizationState {
        status: "active".to_owned(),
        did_document_hash,
        did_document_snapshot: Some(did_document),
        updated_at: Utc::now(),
        authorized_domains,
        authorized_credential_types: Vec::new(),
        credential_status_endpoint: None,
        governance_policy_hash: None,
    };
    update_authorization_state(state, registrar_did(), entry, "registrar", None).unwrap();
}

fn authorize_discovery_with_endpoint(
    state: &AppState,
    key: &ed25519_dalek::SigningKey,
    endpoint: &str,
) {
    authorize_discovery_with_endpoint_and_domains(state, key, endpoint, vec!["*".to_owned()]);
}

fn authorize_discovery_with_endpoint_and_domains(
    state: &AppState,
    key: &ed25519_dalek::SigningKey,
    endpoint: &str,
    authorized_domains: Vec<String>,
) {
    let mut did_document = did_document_with_key(discovery_did(), key);
    did_document.service = vec![ServiceEndpoint {
        id: format!("{}#discovery", discovery_did()),
        service_type: "OANDiscoveryService".to_owned(),
        service_endpoint: endpoint.to_owned(),
        version: Some("1.0.0".to_owned()),
        protocol: Some("http".to_owned()),
        server_type: Some("test-discovery".to_owned()),
        port: None,
    }];
    let did_document_hash =
        hash_json_with_suite(CryptoSuite::Ed25519Sha256, &did_document).unwrap();
    update_discovery_authorization_state(
        state,
        discovery_did(),
        DiscoveryAuthorizationState {
            status: "active".to_owned(),
            updated_at: Utc::now(),
            did_document_hash,
            did_document_snapshot: Some(did_document),
            authorized_domains,
            tag_tree_version: 1,
        },
    )
    .unwrap();
}

fn overwrite_authorization_state_for_test(
    state: &AppState,
    mutate: impl FnOnce(&mut AuthorizationState),
) {
    let mut authorization_state = current_authorization_state(state);
    mutate(&mut authorization_state);
    persist_authorization_state(state, authorization_state).unwrap();
}

fn insert_pending_revocation_request_for_test(
    state: &AppState,
    issuer_did: &str,
    issuer_state_id: &str,
    publish_config_version: u64,
    idempotency_key: &str,
) {
    let payload = oan_protocol::CredentialRevocationPublishPayload {
        issuer_did: issuer_did.to_owned(),
        issuer_state_id: issuer_state_id.to_owned(),
        credential_id_digest: "44".repeat(32),
        idempotency_key: idempotency_key.to_owned(),
        publish_config_version,
    };
    let envelope = create_signed_request_envelope(SignedRequestEnvelopeInput {
        request_id: request_id("credential-revocation-pending-test"),
        protocol_version: OAN_RESOURCE_PROTOCOL_VERSION.to_owned(),
        purpose: oan_protocol::PURPOSE_CREDENTIAL_REVOCATION_PUBLISH.to_owned(),
        method: "POST".to_owned(),
        path: oan_protocol::PATH_ROOT_CREDENTIAL_REVOCATIONS_PUBLISH.to_owned(),
        aud: state.root_did.clone(),
        payload: &payload,
        creator: state.root_did.clone(),
        verification_method: format!("{}#key-1", state.root_did),
        signing_key: &state.signing_key,
        nonce: request_nonce("credential-revocation-pending-test"),
    })
    .unwrap();
    let request_id = envelope.request_id.clone();
    overwrite_authorization_state_for_test(state, |authorization_state| {
        authorization_state.revocation_requests.insert(
            format!("{issuer_did}|{idempotency_key}"),
            credential_revocation::RootRevocationRequestState {
                request: oan_protocol::CredentialRevocationPublishRequest { payload, envelope },
                response: oan_protocol::CredentialRevocationPublishResponse {
                    status: oan_protocol::CredentialRevocationPublishResultStatus::Pending,
                    request_id,
                    transaction_digest: None,
                    issuer_sequence: None,
                    checkpoint: None,
                    error_code: None,
                },
                attempts: 0,
                next_attempt_at: None,
                updated_at: Utc::now(),
            },
        );
    });
}

fn resource_verify_request(
    state: &AppState,
    registrar_key: &ed25519_dalek::SigningKey,
    resource_key: &ed25519_dalek::SigningKey,
    upstream_path: &str,
) -> ResourceVerifyAndPublishRequest {
    resource_verify_request_with_version(state, registrar_key, resource_key, upstream_path, "1")
}

fn resource_verify_request_with_version(
    state: &AppState,
    registrar_key: &ed25519_dalek::SigningKey,
    resource_key: &ed25519_dalek::SigningKey,
    upstream_path: &str,
    package_version: &str,
) -> ResourceVerifyAndPublishRequest {
    let mut did_document = resource_document_with_key(resource_did(), resource_key);
    let metadata_value = json!({
        "name": "Metadata Override Skill",
        "description": "Metadata supplied description",
        "capabilityTags": ["legal.override"],
        "lifecycleState": "active"
    });
    let placeholder_challenge = DidControlChallenge {
        challenge_id: "challenge-1".to_owned(),
        draft_id: "resource-draft-1".to_owned(),
        subject_did: resource_did().to_owned(),
        did_document_hash: String::new(),
        registrar_did: registrar_did().to_owned(),
        purpose: PURPOSE_RESOURCE_REGISTRATION.to_owned(),
        verification_method: format!("{}#key-1", resource_did()),
        nonce: format!("nonce-{package_version}"),
        issued_at: Utc::now(),
        expires_at: Utc::now() + Duration::seconds(300),
    };
    let placeholder_proof = SubjectControlProofBundle {
        challenge: placeholder_challenge.clone(),
        proof: did_document.proof.clone().unwrap(),
        verified_at: None,
        verified_verification_method: None,
        proof_hash: None,
    };
    let mut metadata = build_resource_metadata(&oan_protocol::ResourceRegistrationSubmission {
        resource_did: resource_did().to_owned(),
        resource_type: ResourceType::Skill,
        did_document: did_document.clone(),
        did_document_hash: String::new(),
        metadata: metadata_value.clone(),
        package_version: package_version.to_owned(),
        package_hash: String::new(),
        metadata_hash: String::new(),
        hash_algorithm: "sha256".to_owned(),
        registration_credential: json!({"status":"active"}),
        subject_control_proof: placeholder_proof,
        controller_authorization_proof: None,
    })
    .unwrap();
    metadata.metadata_hash.clear();
    metadata.package_hash.clear();
    let metadata_hash = hash_resource_metadata_with_suite(CryptoSuite::Ed25519Sha256, &metadata)
        .map(|hash| format!("sha256:{hash}"))
        .unwrap();
    did_document.oan_metadata.as_mut().unwrap().package_info = Some(PackageInfo {
        manifest_url: None,
        download_url: None,
        package_hash: None,
        metadata_hash: Some(metadata_hash.clone()),
        root_proof_ref: None,
        version: Some(package_version.to_owned()),
        version_scheme: Some("semver".to_owned()),
        previous_version: match package_version {
            "2" => Some("1".to_owned()),
            "1.1.0" => Some("1.0.0".to_owned()),
            _ => None,
        },
        release_notes_url: None,
        created_at: None,
        updated_at: None,
        expires_at: None,
    });
    did_document = sign_test_did_document(&did_document, resource_key);
    let did_document_hash = hash_json_with_suite(CryptoSuite::Ed25519Sha256, &did_document)
        .map(|hash| format!("sha256:{hash}"))
        .unwrap();
    let mut challenge = placeholder_challenge;
    challenge.did_document_hash = did_document_hash.clone();
    let resource_signing_key = OanSigningKey::Ed25519 {
        suite: CryptoSuite::Ed25519Sha256,
        key: resource_key.clone(),
    };
    let proof = build_data_integrity_proof(
        &challenge,
        resource_did().to_owned(),
        format!("{}#key-1", resource_did()),
        &resource_signing_key,
    )
    .unwrap();
    let proof_hash = hash_proof(&proof).unwrap();
    let proof_bundle = SubjectControlProofBundle {
        challenge,
        proof,
        verified_at: Some(Utc::now()),
        verified_verification_method: Some(format!("{}#key-1", resource_did())),
        proof_hash: Some(proof_hash),
    };
    let package_hash = hash_json_with_suite(
        CryptoSuite::Ed25519Sha256,
        &json!({
            "packageVersion": package_version,
            "resourceDid": resource_did(),
            "resourceType": ResourceType::Skill,
            "didDocumentHash": did_document_hash,
            "metadataHash": metadata_hash,
            "hashAlgorithm": "sha256",
        }),
    )
    .map(|hash| format!("sha256:{hash}"))
    .unwrap();
    let did_document_raw = Some(serde_json::to_value(&did_document).unwrap());
    let submission = oan_protocol::ResourceRegistrationSubmission {
        resource_did: resource_did().to_owned(),
        resource_type: ResourceType::Skill,
        did_document,
        did_document_hash,
        metadata: metadata_value,
        package_version: package_version.to_owned(),
        package_hash,
        metadata_hash,
        hash_algorithm: "sha256".to_owned(),
        registration_credential: json!({"status":"active"}),
        subject_control_proof: proof_bundle,
        controller_authorization_proof: None,
    };
    let registrar_signing_key = OanSigningKey::Ed25519 {
        suite: CryptoSuite::Ed25519Sha256,
        key: registrar_key.clone(),
    };
    let upstream_auth = create_signed_request_envelope(SignedRequestEnvelopeInput {
        request_id: request_id("resource-verify-and-publish"),
        protocol_version: OAN_RESOURCE_PROTOCOL_VERSION.to_owned(),
        purpose: PURPOSE_VERIFY_AND_PUBLISH.to_owned(),
        method: "POST".to_owned(),
        path: upstream_path.to_owned(),
        aud: state.root_did.clone(),
        payload: &submission,
        creator: registrar_did().to_owned(),
        verification_method: format!("{}#key-1", registrar_did()),
        signing_key: &registrar_signing_key,
        nonce: request_nonce("resource-verify-and-publish"),
    })
    .unwrap();
    ResourceVerifyAndPublishRequest {
        registrar_did: registrar_did().to_owned(),
        submission,
        did_document_raw,
        upstream_auth,
        admission_binding: None,
    }
}

fn resign_resource_verify_request(
    state: &AppState,
    request: &mut ResourceVerifyAndPublishRequest,
    registrar_key: &ed25519_dalek::SigningKey,
) {
    let registrar_signing_key = OanSigningKey::Ed25519 {
        suite: CryptoSuite::Ed25519Sha256,
        key: registrar_key.clone(),
    };
    request.upstream_auth = create_signed_request_envelope(SignedRequestEnvelopeInput {
        request_id: request_id("resource-verify-and-publish"),
        protocol_version: OAN_RESOURCE_PROTOCOL_VERSION.to_owned(),
        purpose: PURPOSE_VERIFY_AND_PUBLISH.to_owned(),
        method: "POST".to_owned(),
        path: PATH_ROOT_RESOURCES_VERIFY_AND_PUBLISH.to_owned(),
        aud: state.root_did.clone(),
        payload: &request.submission,
        creator: registrar_did().to_owned(),
        verification_method: format!("{}#key-1", registrar_did()),
        signing_key: &registrar_signing_key,
        nonce: request_nonce("resource-verify-and-publish"),
    })
    .unwrap();
}

fn refresh_resource_submission_hashes_for_test(
    request: &mut ResourceVerifyAndPublishRequest,
    resource_key: &ed25519_dalek::SigningKey,
) {
    let mut metadata = build_resource_metadata(&request.submission).unwrap();
    metadata.metadata_hash.clear();
    metadata.package_hash.clear();
    let metadata_hash = hash_resource_metadata_with_suite(CryptoSuite::Ed25519Sha256, &metadata)
        .map(|hash| format!("sha256:{hash}"))
        .unwrap();
    request.submission.metadata_hash = metadata_hash.clone();
    let package_info = request
        .submission
        .did_document
        .oan_metadata
        .as_mut()
        .unwrap()
        .package_info
        .get_or_insert(PackageInfo {
            manifest_url: None,
            download_url: None,
            package_hash: None,
            metadata_hash: None,
            root_proof_ref: None,
            version: None,
            version_scheme: Some("semver".to_owned()),
            previous_version: None,
            release_notes_url: None,
            created_at: None,
            updated_at: None,
            expires_at: None,
        });
    package_info.version = Some(request.submission.package_version.clone());
    package_info.metadata_hash = Some(metadata_hash.clone());
    request.submission.did_document =
        sign_test_did_document(&request.submission.did_document, resource_key);
    let did_document_hash =
        hash_json_with_suite(CryptoSuite::Ed25519Sha256, &request.submission.did_document)
            .map(|hash| format!("sha256:{hash}"))
            .unwrap();
    request.submission.did_document_hash = did_document_hash.clone();
    request
        .submission
        .subject_control_proof
        .challenge
        .did_document_hash = did_document_hash.clone();
    request.submission.package_hash = hash_json_with_suite(
        CryptoSuite::Ed25519Sha256,
        &json!({
            "packageVersion": request.submission.package_version,
            "resourceDid": request.submission.resource_did,
            "resourceType": request.submission.resource_type,
            "didDocumentHash": did_document_hash,
            "metadataHash": metadata_hash,
            "hashAlgorithm": request.submission.hash_algorithm,
        }),
    )
    .map(|hash| format!("sha256:{hash}"))
    .unwrap();
    let resource_signing_key = OanSigningKey::Ed25519 {
        suite: CryptoSuite::Ed25519Sha256,
        key: resource_key.clone(),
    };
    request.submission.subject_control_proof.proof = build_data_integrity_proof(
        &request.submission.subject_control_proof.challenge,
        request.submission.resource_did.clone(),
        format!("{}#key-1", request.submission.resource_did),
        &resource_signing_key,
    )
    .unwrap();
    request.submission.subject_control_proof.proof_hash =
        Some(hash_proof(&request.submission.subject_control_proof.proof).unwrap());
    request.did_document_raw =
        Some(serde_json::to_value(&request.submission.did_document).unwrap());
}

async fn attach_external_controller_proof(
    state: &AppState,
    request: &mut ResourceVerifyAndPublishRequest,
    registrar_key: &ed25519_dalek::SigningKey,
    resource_key: &ed25519_dalek::SigningKey,
    controller_did: &str,
) {
    let controller_key = generate_ed25519_keypair();
    let controller_method = format!("{controller_did}#key-1");
    let verifying_key = OanVerifyingKey::Ed25519 {
        suite: CryptoSuite::Ed25519Sha256,
        key: controller_key.verifying_key(),
    };
    let mut controller_document = DidDocument {
        context: vec![
            "https://www.w3.org/ns/did/v1".to_owned(),
            "https://openagenet.xyz/did-oan-specs/v1".to_owned(),
            "https://w3id.org/security/suites/ed25519-2020/v1".to_owned(),
        ],
        id: controller_did.to_owned(),
        controller: Some(oan_core::DidController::Did(controller_did.to_owned())),
        verification_method: vec![VerificationMethod {
            id: controller_method.clone(),
            method_type: "Ed25519VerificationKey2020".to_owned(),
            controller: controller_did.to_owned(),
            crypto_suite: Some(CryptoSuite::Ed25519Sha256),
            public_key_format: Some("multibase".to_owned()),
            public_key_multibase: Some(public_key_multibase(&verifying_key)),
            public_key_jwk: Some(public_key_jwk(&verifying_key)),
        }],
        authentication: vec![controller_method.clone()],
        assertion_method: vec![controller_method.clone()],
        capability_invocation: vec![controller_method.clone()],
        service: vec![],
        proof: None,
        oan_metadata: None,
    };
    controller_document = sign_test_did_document(&controller_document, &controller_key);
    if state.sqlite.is_some() || state.postgres.is_some() {
        let document_hash = hash_json_with_suite(CryptoSuite::Ed25519Sha256, &controller_document)
            .map(|hash| format!("sha256:{hash}"))
            .unwrap();
        let controller_package = ResourcePackage {
            package_version: "1".to_owned(),
            resource_did: controller_did.to_owned(),
            resource_type: ResourceType::AgentService,
            did_document: controller_document.clone(),
            did_document_raw: None,
            did_document_hash: document_hash,
            metadata_hash: "sha256:controller-metadata".to_owned(),
            package_hash: format!("sha256:controller-package-{controller_did}"),
            hash_algorithm: "sha256".to_owned(),
            metadata: ResourceMetadata {
                resource_did: controller_did.to_owned(),
                resource_type: ResourceType::AgentService,
                subject_type: SubjectType::AgentService,
                publisher_did: Some(controller_did.to_owned()),
                subject_did: Some(controller_did.to_owned()),
                name: "Test controller".to_owned(),
                description: String::new(),
                capability_tags: Vec::new(),
                authorized_domains: Vec::new(),
                protocol_bindings: Vec::new(),
                services: Vec::new(),
                lifecycle_state: "active".to_owned(),
                package_version: "1".to_owned(),
                package_hash: format!("sha256:controller-package-{controller_did}"),
                metadata_hash: "sha256:controller-metadata".to_owned(),
                hash_algorithm: "sha256".to_owned(),
                updated_at: Utc::now(),
            },
            root_proof: RootProof {
                root_did: state.root_did.clone(),
                bulletin_event_hash: None,
                signature: None,
                package_claims: None,
                proof: None,
                crypto_suite: Some(CryptoSuite::Ed25519Sha256),
                hash_algorithm: Some("sha256".to_owned()),
            },
            created_at: Utc::now(),
        };
        persist_resource_acceptance(state, &controller_package)
            .await
            .unwrap();
    }
    request.submission.did_document.controller =
        Some(oan_core::DidController::Did(controller_did.to_owned()));
    let metadata = request
        .submission
        .did_document
        .oan_metadata
        .as_mut()
        .unwrap();
    metadata.controller_did = Some(controller_did.to_owned());
    metadata.publisher_did = Some(controller_did.to_owned());
    request.submission.did_document =
        sign_test_did_document(&request.submission.did_document, resource_key);
    refresh_resource_submission_hashes_for_test(request, resource_key);
    let challenge = ControllerAuthorizationChallenge {
        challenge_id: "controller-auth-test".to_owned(),
        resource_did: request.submission.resource_did.clone(),
        controller_did: controller_did.to_owned(),
        publisher_did: Some(controller_did.to_owned()),
        did_document_hash: request.submission.did_document_hash.clone(),
        metadata_hash: request.submission.metadata_hash.clone(),
        registrar_did: request.registrar_did.clone(),
        purpose: PURPOSE_CONTROLLER_AUTHORIZATION_REGISTRATION.to_owned(),
        verification_method: controller_method.clone(),
        nonce: "controller-auth-nonce".to_owned(),
        issued_at: Utc::now(),
        expires_at: Utc::now() + Duration::seconds(300),
    };
    let controller_signing_key = OanSigningKey::Ed25519 {
        suite: CryptoSuite::Ed25519Sha256,
        key: controller_key,
    };
    let proof = build_data_integrity_proof(
        &challenge,
        controller_did.to_owned(),
        controller_method,
        &controller_signing_key,
    )
    .unwrap();
    request.submission.controller_authorization_proof = Some(ControllerAuthorizationProofBundle {
        challenge,
        controller_did_document: controller_document,
        proof,
    });
    resign_resource_verify_request(state, request, registrar_key);
}

async fn register_controller_resource_for_test(
    state: &AppState,
    controller_did: &str,
    controller_key: &ed25519_dalek::SigningKey,
) -> DidDocument {
    let mut document = did_document_with_key(controller_did, controller_key);
    document = sign_test_did_document(&document, controller_key);
    let document_hash = hash_json_with_suite(CryptoSuite::Ed25519Sha256, &document)
        .map(|hash| format!("sha256:{hash}"))
        .unwrap();
    let package_hash = format!("sha256:controller-package-{controller_did}");
    let package = ResourcePackage {
        package_version: "1".to_owned(),
        resource_did: controller_did.to_owned(),
        resource_type: ResourceType::AgentService,
        did_document: document.clone(),
        did_document_raw: None,
        did_document_hash: document_hash,
        metadata_hash: "sha256:controller-metadata".to_owned(),
        package_hash: package_hash.clone(),
        hash_algorithm: "sha256".to_owned(),
        metadata: ResourceMetadata {
            resource_did: controller_did.to_owned(),
            resource_type: ResourceType::AgentService,
            subject_type: SubjectType::AgentService,
            publisher_did: Some(controller_did.to_owned()),
            subject_did: Some(controller_did.to_owned()),
            name: "Test controller".to_owned(),
            description: String::new(),
            capability_tags: Vec::new(),
            authorized_domains: Vec::new(),
            protocol_bindings: Vec::new(),
            services: Vec::new(),
            lifecycle_state: "active".to_owned(),
            package_version: "1".to_owned(),
            package_hash,
            metadata_hash: "sha256:controller-metadata".to_owned(),
            hash_algorithm: "sha256".to_owned(),
            updated_at: Utc::now(),
        },
        root_proof: RootProof {
            root_did: state.root_did.clone(),
            bulletin_event_hash: None,
            signature: None,
            package_claims: None,
            proof: None,
            crypto_suite: Some(CryptoSuite::Ed25519Sha256),
            hash_algorithm: Some("sha256".to_owned()),
        },
        created_at: Utc::now(),
    };
    persist_resource_acceptance(state, &package).await.unwrap();
    document
}

async fn set_registered_controller_for_test(
    state: &AppState,
    resource_did: &str,
    resource_key: &ed25519_dalek::SigningKey,
    controller_did: &str,
) {
    let mut current = repository::current_accepted_resource_state_impl(state, resource_did)
        .await
        .unwrap()
        .unwrap();
    current.package.did_document.controller =
        Some(oan_core::DidController::Did(controller_did.to_owned()));
    current.package.did_document =
        sign_test_did_document(&current.package.did_document, resource_key);
    let document_hash =
        hash_json_with_suite(CryptoSuite::Ed25519Sha256, &current.package.did_document)
            .map(|hash| format!("sha256:{hash}"))
            .unwrap();
    current.package.did_document_hash = document_hash.clone();
    sqlx::query(&format!(
            "UPDATE {ROOT_SUBJECT_VERSION_TABLE} SET did_document_hash = ?, package_json = ? WHERE subject_did = ? AND version = '1'"
        ))
        .bind(&document_hash)
        .bind(serde_json::to_string(&current.package).unwrap())
        .bind(resource_did)
        .execute(state.sqlite.as_ref().unwrap().pool())
        .await
        .unwrap();
    sqlx::query(&format!(
            "UPDATE {ROOT_SUBJECT_LATEST_TABLE} SET did_document_hash = ?, current_controller_did = ?, control_revision = control_revision + 1 WHERE subject_did = ?"
        ))
        .bind(&document_hash)
        .bind(controller_did)
        .bind(resource_did)
        .execute(state.sqlite.as_ref().unwrap().pool())
        .await
        .unwrap();
}

#[allow(clippy::too_many_arguments)]
fn set_external_controller_authorization_for_test(
    state: &AppState,
    request: &mut ResourceVerifyAndPublishRequest,
    registrar_key: &ed25519_dalek::SigningKey,
    resource_key: &ed25519_dalek::SigningKey,
    next_controller_did: &str,
    authorizer_did: &str,
    authorizer_document: &DidDocument,
    authorizer_key: &ed25519_dalek::SigningKey,
    nonce: &str,
) {
    request.submission.did_document.controller =
        Some(oan_core::DidController::Did(next_controller_did.to_owned()));
    let metadata = request
        .submission
        .did_document
        .oan_metadata
        .as_mut()
        .unwrap();
    metadata.controller_did = Some(next_controller_did.to_owned());
    metadata.publisher_did = Some(next_controller_did.to_owned());
    refresh_resource_submission_hashes_for_test(request, resource_key);
    let method_id = format!("{authorizer_did}#key-1");
    let challenge = ControllerAuthorizationChallenge {
        challenge_id: format!("controller-auth-{nonce}"),
        resource_did: request.submission.resource_did.clone(),
        controller_did: authorizer_did.to_owned(),
        publisher_did: Some(next_controller_did.to_owned()),
        did_document_hash: request.submission.did_document_hash.clone(),
        metadata_hash: request.submission.metadata_hash.clone(),
        registrar_did: request.registrar_did.clone(),
        purpose: PURPOSE_CONTROLLER_AUTHORIZATION_REGISTRATION.to_owned(),
        verification_method: method_id.clone(),
        nonce: nonce.to_owned(),
        issued_at: Utc::now(),
        expires_at: Utc::now() + Duration::seconds(300),
    };
    let signing_key = OanSigningKey::Ed25519 {
        suite: CryptoSuite::Ed25519Sha256,
        key: authorizer_key.clone(),
    };
    let proof = build_data_integrity_proof(
        &challenge,
        authorizer_did.to_owned(),
        method_id,
        &signing_key,
    )
    .unwrap();
    request.submission.controller_authorization_proof = Some(ControllerAuthorizationProofBundle {
        challenge,
        controller_did_document: authorizer_document.clone(),
        proof,
    });
    resign_resource_verify_request(state, request, registrar_key);
}

fn set_next_controller_without_external_proof_for_test(
    state: &AppState,
    request: &mut ResourceVerifyAndPublishRequest,
    registrar_key: &ed25519_dalek::SigningKey,
    resource_key: &ed25519_dalek::SigningKey,
    next_controller_did: &str,
) {
    request.submission.did_document.controller =
        Some(oan_core::DidController::Did(next_controller_did.to_owned()));
    let metadata = request
        .submission
        .did_document
        .oan_metadata
        .as_mut()
        .unwrap();
    metadata.controller_did = (next_controller_did != request.submission.resource_did)
        .then(|| next_controller_did.to_owned());
    metadata.publisher_did = Some(next_controller_did.to_owned());
    request.submission.controller_authorization_proof = None;
    refresh_resource_submission_hashes_for_test(request, resource_key);
    resign_resource_verify_request(state, request, registrar_key);
}

fn set_previous_version_for_test(
    request: &mut ResourceVerifyAndPublishRequest,
    previous_version: &str,
) {
    request
        .submission
        .did_document
        .oan_metadata
        .as_mut()
        .unwrap()
        .package_info
        .as_mut()
        .unwrap()
        .previous_version = Some(previous_version.to_owned());
}















































































































































