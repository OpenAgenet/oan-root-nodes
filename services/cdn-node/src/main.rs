// Copyright (c) 2026 OpenAgenet contributors
//
// Initial author: JINLIANG XU
// Email: jlxufly@gmail.com

mod app;
mod error;
mod publication;
mod purge;
mod query;
mod security;
mod status;

use publication::*;
use purge::*;
use query::*;
use security::*;
use status::*;

use anyhow::Result;
use axum::{
    extract::DefaultBodyLimit,
    extract::{Path as AxumPath, Query, State},
    http::{HeaderMap, HeaderValue, Method, StatusCode},
    routing::{get, post},
    Json, Router,
};
use chrono::Utc;
use error::{ApiError, ApiResult};
use futures::TryStreamExt;
use oan_core::DidDocument;
use oan_package::ResourcePackage;
use oan_protocol::{
    ResourceCdnBatchPublishRequest, ResourceCdnIndexItem, ResourceCdnIndexResponse,
    ResourceCdnPublishBatchItem, ResourceCdnPublishRequest, OAN_RESOURCE_PROTOCOL_VERSION,
    PATH_CDN_RESOURCES, PATH_CDN_RESOURCES_BATCH, PURPOSE_CDN_PUBLISH,
};
use oan_service_security::{
    bearer_token_from_header, verify_admin_token, verify_signed_request_envelope, AdminAuthConfig,
    AdminAuthMode, AdminPrincipal, TrustedUpstreamPolicy,
};
use oan_storage::{
    did_to_file_name, DatabaseBackend, DatabaseConfig, JsonStore, PostgresJsonStore,
    SqliteJsonStore,
};
use serde::Deserialize;
use serde_json::{json, Value};
use sqlx::{Postgres, QueryBuilder, Row, Sqlite};
use std::{
    collections::BTreeMap,
    env,
    net::SocketAddr,
    path::{Path, PathBuf},
};
use tokio::time::{sleep, Duration as TokioDuration};
use tower_http::cors::{AllowHeaders, AllowOrigin, CorsLayer};

const CDN_PUBLISH_HISTORY_TABLE: &str = "cdn_publish_history";
const CDN_ROOT_META_TABLE: &str = "cdn_root_meta";
const CDN_RESOURCE_PACKAGE_TABLE: &str = "cdn_resource_packages";
const MAX_BATCH_PUBLISH_BODY_BYTES: usize = 32 * 1024 * 1024;
const MAX_BATCH_GET_DIDS: usize = 100;
const MAX_BATCH_GET_PACKAGE_BYTES: usize = 8 * 1024 * 1024;
const MAX_BATCH_GET_RESPONSE_BYTES: usize = 32 * 1024 * 1024;
const MAX_INDEX_PACKAGE_BYTES: usize = 8 * 1024 * 1024;
const MAX_INDEX_PAGE_BYTES: usize = 32 * 1024 * 1024;

#[derive(Clone, Debug, Deserialize)]
struct ResourceIndexQuery {
    #[serde(rename = "afterCursor", default)]
    after_cursor: Option<i64>,
    #[serde(default)]
    limit: Option<i64>,
}

#[derive(Clone, Debug, Default, Deserialize)]
struct PublishHistoryQuery {
    #[serde(rename = "afterKey", default)]
    after_key: Option<String>,
    #[serde(default)]
    limit: Option<u32>,
}

const CDN_DEFAULT_PAGE_SIZE: i64 = 100;
const CDN_MAX_PAGE_SIZE: i64 = 500;

#[derive(Clone, Debug, Deserialize)]
struct ResourceBatchGetRequest {
    #[serde(rename = "resourceDids")]
    resource_dids: Vec<String>,
}

#[derive(Clone, Debug, Deserialize)]
struct Config {
    server: ServerConfig,
    #[serde(default)]
    cors: CorsConfig,
    #[serde(default)]
    security: SecurityConfig,
    #[serde(default)]
    debug: DebugConfig,
    paths: PathConfig,
}

#[derive(Clone, Debug, Deserialize)]
struct ServerConfig {
    host: String,
    port: u16,
}

#[derive(Clone, Debug, Default, Deserialize)]
struct CorsConfig {
    #[serde(default)]
    allowed_origins: Vec<String>,
}

#[derive(Clone, Debug, Default, Deserialize)]
struct SecurityConfig {
    #[serde(default)]
    admin: AdminSecurityConfig,
    #[serde(default)]
    trusted_upstream: TrustedUpstreamSecurityConfig,
}

#[derive(Clone, Debug, Deserialize)]
struct DebugConfig {
    #[serde(default)]
    export_snapshots: bool,
    #[serde(default = "default_debug_export_interval_ms")]
    export_interval_ms: u64,
}

impl Default for DebugConfig {
    fn default() -> Self {
        Self {
            export_snapshots: false,
            export_interval_ms: default_debug_export_interval_ms(),
        }
    }
}

#[derive(Clone, Debug, Deserialize)]
struct AdminSecurityConfig {
    #[serde(default = "default_admin_mode")]
    mode: String,
    #[serde(default)]
    static_tokens: Vec<String>,
}

impl Default for AdminSecurityConfig {
    fn default() -> Self {
        Self {
            mode: default_admin_mode(),
            static_tokens: Vec::new(),
        }
    }
}

#[derive(Clone, Debug, Deserialize)]
struct TrustedUpstreamSecurityConfig {
    #[serde(default = "default_clock_skew_seconds")]
    max_clock_skew_seconds: i64,
    #[serde(default = "default_nonce_ttl_seconds")]
    nonce_ttl_seconds: i64,
    #[serde(default = "default_root_did")]
    root_did: String,
    #[serde(default = "default_root_did_document_file")]
    root_did_document_file: PathBuf,
    #[serde(default = "default_nonce_store_file")]
    nonce_store_file: PathBuf,
}

impl Default for TrustedUpstreamSecurityConfig {
    fn default() -> Self {
        Self {
            max_clock_skew_seconds: default_clock_skew_seconds(),
            nonce_ttl_seconds: default_nonce_ttl_seconds(),
            root_did: default_root_did(),
            root_did_document_file: default_root_did_document_file(),
            nonce_store_file: default_nonce_store_file(),
        }
    }
}

#[derive(Clone, Debug, Deserialize)]
struct PathConfig {
    data_dir: PathBuf,
    #[serde(default)]
    database_url: Option<String>,
}

fn default_admin_mode() -> String {
    "static-token".to_owned()
}

fn default_clock_skew_seconds() -> i64 {
    300
}

fn default_nonce_ttl_seconds() -> i64 {
    300
}

fn default_root_did() -> String {
    "did:oan:AGRT:7YpQm9Kx2VnRb6Ts3WfHa4Cd5Ej8LgNz".to_owned()
}

fn default_root_did_document_file() -> PathBuf {
    PathBuf::from("../../data/root/did-document.json")
}

fn default_nonce_store_file() -> PathBuf {
    PathBuf::from("../../data/cdn/request-nonces.json")
}

fn default_debug_export_interval_ms() -> u64 {
    2_000
}

#[derive(Clone)]
struct AppState {
    data: JsonStore,
    config: Config,
    sqlite: Option<SqliteJsonStore>,
    postgres: Option<PostgresJsonStore>,
}

#[tokio::main]
async fn main() -> Result<()> {
    let config_path = env::args()
        .nth(1)
        .unwrap_or_else(|| "services/cdn-node/config.example.toml".to_owned());
    let config = load_config(config_path)?;
    let (sqlite, postgres) = match config.paths.database_url.as_deref() {
        Some(url) if !url.is_empty() => {
            let database = DatabaseConfig::parse(url)?;
            match database.backend() {
                DatabaseBackend::Sqlite => {
                    let sqlite = SqliteJsonStore::connect(url).await?;
                    initialize_cdn_sqlite(&sqlite).await?;
                    (Some(sqlite), None)
                }
                DatabaseBackend::Postgres => {
                    let postgres = PostgresJsonStore::connect(url).await?;
                    initialize_cdn_postgres(&postgres).await?;
                    (None, Some(postgres))
                }
            }
        }
        _ => (None, None),
    };
    let state = AppState {
        data: JsonStore::new(&config.paths.data_dir),
        config: config.clone(),
        sqlite,
        postgres,
    };
    let app = app::build_router(&state)?;

    if (state.sqlite.is_some() || state.postgres.is_some()) && state.config.debug.export_snapshots {
        tokio::spawn(async move {
            cdn_debug_export_loop(state).await;
        });
    }

    let addr: SocketAddr = format!("{}:{}", config.server.host, config.server.port).parse()?;
    println!("cdn-service listening on http://{addr}");
    let listener = tokio::net::TcpListener::bind(addr).await?;
    axum::serve(listener, app).await?;
    Ok(())
}

fn load_config(path: String) -> Result<Config> {
    let path = PathBuf::from(path);
    let mut config: Config = toml::from_str(&std::fs::read_to_string(&path)?)?;
    let base = path.parent().unwrap_or_else(|| Path::new("."));
    config.paths.data_dir = resolve_relative(base, &config.paths.data_dir);
    if let Some(database_url) = config.paths.database_url.as_mut() {
        *database_url = resolve_database_url(base, database_url);
    }
    config.security.trusted_upstream.nonce_store_file =
        resolve_relative(base, &config.security.trusted_upstream.nonce_store_file);
    config.security.trusted_upstream.root_did_document_file = resolve_relative(
        base,
        &config.security.trusted_upstream.root_did_document_file,
    );
    Ok(config)
}

fn resolve_database_url(base: &Path, url: &str) -> String {
    let Some(raw_path) = url
        .strip_prefix("sqlite://")
        .or_else(|| url.strip_prefix("sqlite:"))
    else {
        return url.to_owned();
    };
    let resolved = resolve_relative(base, Path::new(raw_path));
    format!("sqlite:{}", resolved.display())
}

async fn initialize_cdn_sqlite(sqlite: &SqliteJsonStore) -> Result<()> {
    sqlite
        .execute_batch(&format!(
            r#"
            CREATE TABLE IF NOT EXISTS {CDN_PUBLISH_HISTORY_TABLE} (
                history_key TEXT PRIMARY KEY,
                item_json TEXT NOT NULL,
                published_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS {CDN_ROOT_META_TABLE} (
                meta_key TEXT PRIMARY KEY,
                meta_value TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS {CDN_RESOURCE_PACKAGE_TABLE} (
                resource_did TEXT PRIMARY KEY,
                publication_cursor INTEGER NOT NULL DEFAULT 0,
                resource_type TEXT NOT NULL,
                package_version TEXT NOT NULL,
                package_json TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );
            "#
        ))
        .await?;
    let columns = sqlx::query(&format!("PRAGMA table_info({CDN_RESOURCE_PACKAGE_TABLE})"))
        .fetch_all(sqlite.pool())
        .await?;
    let has_publication_cursor = columns.iter().any(|row| {
        row.try_get::<String, _>("name")
            .map(|name| name == "publication_cursor")
            .unwrap_or(false)
    });
    if !has_publication_cursor {
        sqlx::query(&format!(
            "ALTER TABLE {CDN_RESOURCE_PACKAGE_TABLE} ADD COLUMN publication_cursor INTEGER NOT NULL DEFAULT 0"
        ))
        .execute(sqlite.pool())
        .await?;
    }
    sqlite
        .execute_batch(&format!(
            "CREATE INDEX IF NOT EXISTS idx_cdn_resource_packages_cursor ON {CDN_RESOURCE_PACKAGE_TABLE}(publication_cursor, resource_did);"
        ))
        .await?;
    Ok(())
}

async fn initialize_cdn_postgres(postgres: &PostgresJsonStore) -> Result<()> {
    postgres
        .execute_batch(&format!(
            r#"
            CREATE TABLE IF NOT EXISTS {CDN_PUBLISH_HISTORY_TABLE} (
                history_key TEXT PRIMARY KEY,
                item_json JSONB NOT NULL,
                published_at TIMESTAMPTZ NOT NULL
            );
            CREATE TABLE IF NOT EXISTS {CDN_ROOT_META_TABLE} (
                meta_key TEXT PRIMARY KEY,
                meta_value TEXT NOT NULL,
                updated_at TIMESTAMPTZ NOT NULL
            );
            CREATE TABLE IF NOT EXISTS {CDN_RESOURCE_PACKAGE_TABLE} (
                resource_did TEXT PRIMARY KEY,
                publication_cursor BIGINT NOT NULL DEFAULT 0,
                resource_type TEXT NOT NULL,
                package_version TEXT NOT NULL,
                package_json JSONB NOT NULL,
                updated_at TIMESTAMPTZ NOT NULL
            );
            ALTER TABLE {CDN_RESOURCE_PACKAGE_TABLE}
                ADD COLUMN IF NOT EXISTS publication_cursor BIGINT NOT NULL DEFAULT 0;
            CREATE INDEX IF NOT EXISTS idx_cdn_publish_history_published
            ON {CDN_PUBLISH_HISTORY_TABLE}(published_at, history_key);
            CREATE INDEX IF NOT EXISTS idx_cdn_resource_packages_type_updated
            ON {CDN_RESOURCE_PACKAGE_TABLE}(resource_type, updated_at);
            CREATE INDEX IF NOT EXISTS idx_cdn_resource_packages_cursor
            ON {CDN_RESOURCE_PACKAGE_TABLE}(publication_cursor, resource_did);
            "#
        ))
        .await?;
    Ok(())
}

fn resolve_relative(base: &Path, path: &Path) -> PathBuf {
    if path.is_absolute() {
        path.to_path_buf()
    } else {
        base.join(path)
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

