// Copyright (c) 2026 OpenAgenet contributors
//
// Initial author: JINLIANG XU
// Email: jlxufly@gmail.com

use super::*;
use oan_core::{DidDocument, ResourceType};
use oan_crypto::{generate_keypair, SigningKey as OanSigningKey};
use oan_package::{ResourceMetadata, RootProof};
use oan_publication_events::CDN_PUBLISH_REQUESTED_EVENT_TYPE;
use std::sync::atomic::{AtomicUsize, Ordering};

fn test_state() -> AppState {
    let keypair = generate_keypair(CryptoSuite::Ed25519Sha256).unwrap();
    let signing_key = match keypair.signing_key {
        OanSigningKey::Ed25519 { .. } | OanSigningKey::Sm2 { .. } => keypair.signing_key,
    };
    AppState {
        config: Config {
            server: ServerConfig {
                host: "127.0.0.1".to_owned(),
                port: 0,
            },
            events: EventConfig {
                endpoint: "nats://127.0.0.1:4222".to_owned(),
                stream: "OAN_RESOURCE_PUBLICATION".to_owned(),
                subject: "oan.resource.cdn.publish.requested".to_owned(),
                durable_consumer: "oan-cdn-publisher".to_owned(),
                batch_size: 10,
                fetch_timeout_ms: 100,
                max_in_flight: 2,
            },
            root: RootConfig {
                endpoint: "http://127.0.0.1:8000".to_owned(),
                identity_file: PathBuf::new(),
                admin_token: None,
                package_batch_path: default_package_batch_path(),
                mark_published_path: default_mark_published_path(),
            },
            cdn: CdnConfig {
                endpoint: "http://127.0.0.1:8003".to_owned(),
                publish_batch_path: "/cdn/resources/batch".to_owned(),
                http_timeout_seconds: 5,
            },
        },
        root_did: "did:oan:AGRT:root".to_owned(),
        signing_key,
        client: reqwest::Client::new(),
        runtime: Arc::new(Mutex::new(PublisherRuntime::default())),
        pending_callbacks: Arc::new(Mutex::new(PendingCallbackBatch::default())),
    }
}

fn sample_package() -> ResourcePackage {
    ResourcePackage {
        package_version: "1.0.0".to_owned(),
        resource_did: "did:oan:AGUS:test".to_owned(),
        resource_type: ResourceType::AgentService,
        did_document: DidDocument {
            context: vec!["https://www.w3.org/ns/did/v1".to_owned()],
            id: "did:oan:AGUS:test".to_owned(),
            controller: Some(oan_core::DidController::Did("did:oan:AGUS:test".to_owned())),
            verification_method: vec![],
            authentication: vec![],
            assertion_method: vec![],
            capability_invocation: vec![],
            service: vec![],
            proof: None,
            oan_metadata: None,
        },
        did_document_raw: None,
        did_document_hash: "sha256:document".to_owned(),
        metadata_hash: "sha256:metadata".to_owned(),
        package_hash: "sha256:package".to_owned(),
        hash_algorithm: "sha256".to_owned(),
        metadata: ResourceMetadata {
            resource_did: "did:oan:AGUS:test".to_owned(),
            resource_type: ResourceType::AgentService,
            name: "Sample".to_owned(),
            description: "Sample resource".to_owned(),
            capability_tags: vec![],
            authorized_domains: vec![],
            protocol_bindings: vec![],
            services: vec![],
            publisher_did: Some("did:oan:AGRG:registrar".to_owned()),
            subject_type: oan_core::SubjectType::AgentService,
            subject_did: Some("did:oan:AGUS:test".to_owned()),
            updated_at: Utc::now(),
            metadata_hash: "sha256:metadata".to_owned(),
            package_hash: "sha256:package".to_owned(),
            lifecycle_state: "active".to_owned(),
            package_version: "1.0.0".to_owned(),
            hash_algorithm: "sha256".to_owned(),
        },
        root_proof: RootProof {
            root_did: "did:oan:AGRT:root".to_owned(),
            bulletin_event_hash: None,
            signature: None,
            package_claims: None,
            proof: None,
            crypto_suite: Some(CryptoSuite::Ed25519Sha256),
            hash_algorithm: Some("sha256".to_owned()),
        },
        created_at: Utc::now(),
    }
}

fn sample_event() -> CdnPublishRequestedEvent {
    CdnPublishRequestedEvent::new(CdnPublishRequestedEventInput {
        job_key: "did:oan:AGUS:test:1.0.0".to_owned(),
        resource_did: "did:oan:AGUS:test".to_owned(),
        package_version: "1.0.0".to_owned(),
        publication_cursor: 42,
        root_did: "did:oan:AGRT:root".to_owned(),
        package_hash: "sha256:package".to_owned(),
        did_document_hash: "sha256:document".to_owned(),
        metadata_hash: "sha256:metadata".to_owned(),
        created_at: Utc::now(),
    })
}

fn sample_event_for(index: usize) -> CdnPublishRequestedEvent {
    let mut event = sample_event();
    event.job_key = format!("did:oan:AGUS:test-{index}:1.0.0");
    event.resource_did = format!("did:oan:AGUS:test-{index}");
    event.publication_cursor = index as i64 + 1;
    event
}

fn sample_package_for(index: usize) -> ResourcePackage {
    let mut package = sample_package();
    package.resource_did = format!("did:oan:AGUS:test-{index}");
    package.did_document.id = package.resource_did.clone();
    package.metadata.resource_did = package.resource_did.clone();
    package
}



















