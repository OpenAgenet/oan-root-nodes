// Copyright (c) 2026 OpenAgenet contributors
//
// Initial author: JINLIANG XU
// Email: jlxufly@gmail.com

use super::*;
use oan_core::{
    CryptoSuite, OanMetadata, ResourceDescription, ResourceType, ServiceEndpoint,
    VerificationMethod,
};
use oan_crypto::{
    generate_ed25519_keypair, hash_json_with_suite, public_key_jwk, public_key_multibase,
    SigningKey as OanSigningKey, VerifyingKey as OanVerifyingKey,
};
use oan_package::{
    hash_resource_metadata_with_suite, ResourceMetadata, ResourcePackageClaims, RootProof,
};
use oan_service_security::{
    create_signed_request_envelope, request_id, request_nonce, NonceStore,
    SignedRequestEnvelopeInput, DEFAULT_MAX_NONCE_ENTRIES,
};
use std::collections::BTreeMap;
use tempfile::tempdir;

fn root_document_with_key(did: &str, signing_key: &ed25519_dalek::SigningKey) -> DidDocument {
    let key_id = format!("{did}#key-1");
    let verifying_key = OanVerifyingKey::Ed25519 {
        suite: CryptoSuite::Ed25519Sha256,
        key: signing_key.verifying_key(),
    };
    DidDocument {
        context: vec!["https://www.w3.org/ns/did/v1".to_owned()],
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
        assertion_method: vec![key_id],
        capability_invocation: vec![],
        service: vec![],
        proof: None,
        oan_metadata: Some(OanMetadata {
            subject_type: oan_core::SubjectType::InfrastructureNode,
            resource_type: ResourceType::RootNode,
            external_identifiers: vec![],
            identity_type: Some("root".to_owned()),
            controller_did: None,
            publisher_did: None,
            issuer_did: None,
            ttl: None,
            resource_description: None,
            agent_description: None,
            capability_tags: vec![],
            authorized_domains: vec!["*".to_owned()],
            protocol_bindings: vec![],
            implementation_links: vec![],
            credential_requirements: vec![],
            package_info: None,
            service_policy: None,
            network_scope: Some("oan-local".to_owned()),
            lifecycle_state: Some("active".to_owned()),
            extra: Default::default(),
        }),
    }
}

fn sample_resource_package() -> ResourcePackage {
    let resource_did = "did:oan:SKLG:5HkPq7Vm3RdT9Ya2WcX8Ns4Bf6GjLeZu";
    let did_document = oan_core::DidDocument {
        context: vec!["https://www.w3.org/ns/did/v1".to_owned()],
        id: resource_did.to_owned(),
        controller: Some(oan_core::DidController::Did(resource_did.to_owned())),
        verification_method: vec![VerificationMethod {
            id: format!("{resource_did}#key-1"),
            method_type: "Ed25519VerificationKey2020".to_owned(),
            controller: resource_did.to_owned(),
            crypto_suite: Some(CryptoSuite::Ed25519Sha256),
            public_key_format: None,
            public_key_multibase: Some("zExample".to_owned()),
            public_key_jwk: None,
        }],
        authentication: vec![format!("{resource_did}#key-1")],
        assertion_method: vec![format!("{resource_did}#key-1")],
        capability_invocation: vec![],
        service: vec![],
        proof: None,
        oan_metadata: Some(OanMetadata {
            subject_type: oan_core::SubjectType::Skill,
            resource_type: ResourceType::Skill,
            external_identifiers: vec![],
            identity_type: None,
            controller_did: None,
            publisher_did: None,
            issuer_did: None,
            ttl: None,
            resource_description: Some(ResourceDescription {
                name: Some("Contract Review Skill".to_owned()),
                description: Some("Review contracts".to_owned()),
                capability_tags: vec!["legal.contract.review".to_owned()],
                ..Default::default()
            }),
            agent_description: None,
            capability_tags: vec!["legal.contract.review".to_owned()],
            authorized_domains: vec!["legal".to_owned()],
            protocol_bindings: vec![],
            implementation_links: vec![],
            credential_requirements: vec![],
            package_info: None,
            service_policy: None,
            network_scope: None,
            lifecycle_state: Some("active".to_owned()),
            extra: Default::default(),
        }),
    };
    let mut package = ResourcePackage {
        package_version: "1.0.0".to_owned(),
        resource_did: resource_did.to_owned(),
        resource_type: ResourceType::Skill,
        did_document,
        did_document_raw: None,
        did_document_hash: String::new(),
        metadata_hash: String::new(),
        package_hash: String::new(),
        hash_algorithm: "sha256".to_owned(),
        metadata: ResourceMetadata {
            resource_did: resource_did.to_owned(),
            resource_type: ResourceType::Skill,
            subject_type: oan_core::SubjectType::Skill,
            publisher_did: None,
            subject_did: Some(resource_did.to_owned()),
            name: "Contract Review Skill".to_owned(),
            description: "Review contracts".to_owned(),
            capability_tags: vec!["legal.contract.review".to_owned()],
            authorized_domains: vec!["legal".to_owned()],
            protocol_bindings: vec![],
            services: vec![ServiceEndpoint {
                id: format!("{resource_did}#download"),
                service_type: "SkillPackageDownload".to_owned(),
                service_endpoint: "https://example.org/skills/contract-review.json".to_owned(),
                version: Some("1.0.0".to_owned()),
                protocol: Some("https".to_owned()),
                server_type: None,
                port: None,
            }],
            lifecycle_state: "active".to_owned(),
            package_version: "1.0.0".to_owned(),
            package_hash: String::new(),
            metadata_hash: String::new(),
            hash_algorithm: "sha256".to_owned(),
            updated_at: Utc::now(),
        },
        root_proof: RootProof {
            root_did: "did:oan:AGRT:efrootrootrootrootrootroot".to_owned(),
            bulletin_event_hash: None,
            signature: None,
            package_claims: None,
            proof: None,
            crypto_suite: Some(CryptoSuite::Ed25519Sha256),
            hash_algorithm: Some("sha256".to_owned()),
        },
        created_at: Utc::now(),
    };
    refresh_resource_package_hashes(&mut package);
    package
}

fn refresh_resource_package_hashes(package: &mut ResourcePackage) {
    package.did_document_hash =
        hash_json_with_suite(CryptoSuite::Ed25519Sha256, &package.did_document)
            .map(|hash| format!("sha256:{hash}"))
            .unwrap();
    package.metadata.metadata_hash.clear();
    package.metadata.package_hash.clear();
    package.metadata_hash =
        hash_resource_metadata_with_suite(CryptoSuite::Ed25519Sha256, &package.metadata)
            .map(|hash| format!("sha256:{hash}"))
            .unwrap();
    package.metadata.metadata_hash = package.metadata_hash.clone();
    package.package_hash = hash_json_with_suite(
        CryptoSuite::Ed25519Sha256,
        &json!({
            "packageVersion": package.package_version,
            "resourceDid": package.resource_did,
            "resourceType": package.resource_type,
            "didDocumentHash": package.did_document_hash,
            "metadataHash": package.metadata_hash,
            "hashAlgorithm": package.hash_algorithm,
        }),
    )
    .map(|hash| format!("sha256:{hash}"))
    .unwrap();
    package.metadata.package_hash = package.package_hash.clone();
    let claims = ResourcePackageClaims {
        resource_did: package.resource_did.clone(),
        resource_type: package.resource_type.clone(),
        version: package.package_version.clone(),
        did_document_hash: package.did_document_hash.clone(),
        metadata_hash: package.metadata_hash.clone(),
        package_hash: package.package_hash.clone(),
        hash_algorithm: package.hash_algorithm.clone(),
        lifecycle_state: package.metadata.lifecycle_state.clone(),
        authorized_domains: package.metadata.authorized_domains.clone(),
        bulletin_ref: None,
    };
    package.root_proof.package_claims = Some(serde_json::to_value(claims).unwrap());
}

fn app_state(dir: &std::path::Path) -> AppState {
    let root_did = "did:oan:AGRT:efrootrootrootrootrootroot";
    let root_key = generate_ed25519_keypair();
    let root_document = root_document_with_key(root_did, &root_key);
    JsonStore::new(".")
        .write(dir.join("trusted-root.json"), &root_document)
        .unwrap();
    AppState {
        data: JsonStore::new(dir),
        config: Config {
            server: ServerConfig {
                host: "127.0.0.1".to_owned(),
                port: 8003,
            },
            cors: CorsConfig::default(),
            security: SecurityConfig {
                admin: AdminSecurityConfig {
                    mode: "static-token".to_owned(),
                    static_tokens: vec!["test-admin-token".to_owned()],
                },
                trusted_upstream: TrustedUpstreamSecurityConfig {
                    max_clock_skew_seconds: default_clock_skew_seconds(),
                    nonce_ttl_seconds: default_nonce_ttl_seconds(),
                    root_did: root_did.to_owned(),
                    root_did_document_file: dir.join("trusted-root.json"),
                    nonce_store_file: dir.join("request-nonces.json"),
                },
            },
            debug: DebugConfig::default(),
            paths: PathConfig {
                data_dir: dir.to_path_buf(),
                database_url: None,
            },
        },
        sqlite: None,
        postgres: None,
    }
}

async fn app_state_with_postgres(dir: &std::path::Path) -> Option<AppState> {
    let admin_url = std::env::var("OAN_TEST_POSTGRES_URL").ok()?;
    let db_name = format!(
        "oan_cdn_test_{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .ok()?
            .as_nanos()
    );
    let postgres_admin = PostgresJsonStore::connect(&admin_url).await.ok()?;
    postgres_admin
        .execute_batch(&format!(
            r#"DROP DATABASE IF EXISTS "{db_name}" WITH (FORCE);"#
        ))
        .await
        .ok()?;
    postgres_admin
        .execute_batch(&format!(r#"CREATE DATABASE "{db_name}";"#))
        .await
        .ok()?;
    let base = admin_url
        .rsplit_once('/')
        .map(|(prefix, _)| prefix.to_owned())?;
    let database_url = format!("{base}/{db_name}");

    let mut state = app_state(dir);
    state.config.paths.database_url = Some(database_url.clone());
    let postgres = PostgresJsonStore::connect(&database_url).await.ok()?;
    initialize_cdn_postgres(&postgres).await.ok()?;
    state.postgres = Some(postgres);
    Some(state)
}

fn admin_headers() -> HeaderMap {
    let mut headers = HeaderMap::new();
    headers.insert(
        "authorization",
        HeaderValue::from_static("Bearer test-admin-token"),
    );
    headers
}

fn signed_resource_publish_request_with_path(
    state: &AppState,
    package: &ResourcePackage,
    path: &str,
) -> ResourceCdnPublishRequest {
    let root_did = state.config.security.trusted_upstream.root_did.clone();
    let secret_key = generate_ed25519_keypair();
    let trusted_root = root_document_with_key(&root_did, &secret_key);
    JsonStore::new(".")
        .write(
            &state
                .config
                .security
                .trusted_upstream
                .root_did_document_file,
            &trusted_root,
        )
        .unwrap();
    let signing_key = OanSigningKey::Ed25519 {
        suite: CryptoSuite::Ed25519Sha256,
        key: secret_key,
    };
    let upstream_auth = create_signed_request_envelope(SignedRequestEnvelopeInput {
        request_id: request_id("resource-cdn-publish"),
        protocol_version: OAN_RESOURCE_PROTOCOL_VERSION.to_owned(),
        purpose: PURPOSE_CDN_PUBLISH.to_owned(),
        method: "POST".to_owned(),
        path: path.to_owned(),
        aud: root_did.clone(),
        payload: package,
        creator: root_did.clone(),
        verification_method: format!("{root_did}#key-1"),
        signing_key: &signing_key,
        nonce: request_nonce("resource-cdn-publish"),
    })
    .unwrap();
    ResourceCdnPublishRequest {
        package: package.clone(),
        upstream_auth,
    }
}

fn signed_resource_publish_request(
    state: &AppState,
    package: &ResourcePackage,
) -> ResourceCdnPublishRequest {
    signed_resource_publish_request_with_path(state, package, PATH_CDN_RESOURCES)
}

fn signed_resource_batch_publish_request(
    state: &AppState,
    items: Vec<ResourceCdnPublishBatchItem>,
) -> ResourceCdnBatchPublishRequest {
    let root_did = state.config.security.trusted_upstream.root_did.clone();
    let secret_key = generate_ed25519_keypair();
    let trusted_root = root_document_with_key(&root_did, &secret_key);
    JsonStore::new(".")
        .write(
            &state
                .config
                .security
                .trusted_upstream
                .root_did_document_file,
            &trusted_root,
        )
        .unwrap();
    let signing_key = OanSigningKey::Ed25519 {
        suite: CryptoSuite::Ed25519Sha256,
        key: secret_key,
    };
    let upstream_auth = create_signed_request_envelope(SignedRequestEnvelopeInput {
        request_id: request_id("resource-cdn-batch-publish"),
        protocol_version: OAN_RESOURCE_PROTOCOL_VERSION.to_owned(),
        purpose: PURPOSE_CDN_PUBLISH.to_owned(),
        method: "POST".to_owned(),
        path: PATH_CDN_RESOURCES_BATCH.to_owned(),
        aud: root_did.clone(),
        payload: &items,
        creator: root_did.clone(),
        verification_method: format!("{root_did}#key-1"),
        signing_key: &signing_key,
        nonce: request_nonce("resource-cdn-batch-publish"),
    })
    .unwrap();
    ResourceCdnBatchPublishRequest {
        items,
        upstream_auth,
    }
}

fn sample_resource_package_with_did(resource_did: &str) -> ResourcePackage {
    let mut package = sample_resource_package();
    package.resource_did = resource_did.to_owned();
    package.did_document.id = resource_did.to_owned();
    package.metadata.resource_did = resource_did.to_owned();
    package.metadata.subject_did = Some(resource_did.to_owned());
    package.did_document.verification_method[0].id = format!("{resource_did}#key-1");
    package.did_document.verification_method[0].controller = resource_did.to_owned();
    package.did_document.authentication = vec![format!("{resource_did}#key-1")];
    package.did_document.assertion_method = vec![format!("{resource_did}#key-1")];
    refresh_resource_package_hashes(&mut package);
    package
}

fn resign_resource_publish_request(
    state: &AppState,
    package: &ResourcePackage,
    root_key: &ed25519_dalek::SigningKey,
) -> ResourceCdnPublishRequest {
    let root_did = state.config.security.trusted_upstream.root_did.clone();
    let signing_key = OanSigningKey::Ed25519 {
        suite: CryptoSuite::Ed25519Sha256,
        key: root_key.clone(),
    };
    let upstream_auth = create_signed_request_envelope(SignedRequestEnvelopeInput {
        request_id: request_id("resource-cdn-publish"),
        protocol_version: OAN_RESOURCE_PROTOCOL_VERSION.to_owned(),
        purpose: PURPOSE_CDN_PUBLISH.to_owned(),
        method: "POST".to_owned(),
        path: PATH_CDN_RESOURCES.to_owned(),
        aud: root_did.clone(),
        payload: package,
        creator: root_did.clone(),
        verification_method: format!("{root_did}#key-1"),
        signing_key: &signing_key,
        nonce: request_nonce("resource-cdn-publish"),
    })
    .unwrap();
    ResourceCdnPublishRequest {
        package: package.clone(),
        upstream_auth,
    }
}




























