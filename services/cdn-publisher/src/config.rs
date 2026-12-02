// Copyright (c) 2026 OpenAgenet contributors
//
// Initial author: JINLIANG XU
// Email: jlxufly@gmail.com

use anyhow::Result;
use serde::Deserialize;
use std::path::{Path, PathBuf};

#[derive(Clone, Debug, Deserialize)]
pub(crate) struct Config {
    pub(crate) server: ServerConfig,
    pub(crate) events: EventConfig,
    pub(crate) root: RootConfig,
    pub(crate) cdn: CdnConfig,
}

#[derive(Clone, Debug, Deserialize)]
pub(crate) struct ServerConfig {
    pub(crate) host: String,
    pub(crate) port: u16,
}

#[derive(Clone, Debug, Deserialize)]
pub(crate) struct EventConfig {
    pub(crate) endpoint: String,
    pub(crate) stream: String,
    pub(crate) subject: String,
    pub(crate) durable_consumer: String,
    #[serde(default = "default_batch_size")]
    pub(crate) batch_size: usize,
    #[serde(default = "default_fetch_timeout_ms")]
    pub(crate) fetch_timeout_ms: u64,
    #[serde(default = "default_max_in_flight")]
    pub(crate) max_in_flight: usize,
}

#[derive(Clone, Debug, Deserialize)]
pub(crate) struct RootConfig {
    pub(crate) endpoint: String,
    pub(crate) identity_file: PathBuf,
    #[serde(default)]
    pub(crate) admin_token: Option<String>,
    #[serde(default = "default_package_batch_path")]
    pub(crate) package_batch_path: String,
    #[serde(default = "default_mark_published_path")]
    pub(crate) mark_published_path: String,
}

#[derive(Clone, Debug, Deserialize)]
pub(crate) struct CdnConfig {
    pub(crate) endpoint: String,
    pub(crate) publish_batch_path: String,
    #[serde(default = "default_http_timeout_seconds")]
    pub(crate) http_timeout_seconds: u64,
}

fn default_batch_size() -> usize {
    200
}

fn default_fetch_timeout_ms() -> u64 {
    1_000
}

fn default_max_in_flight() -> usize {
    200
}

fn default_http_timeout_seconds() -> u64 {
    30
}

pub(crate) fn default_mark_published_path() -> String {
    "/root/internal/cdn-publication-jobs/mark-published".to_owned()
}

pub(crate) fn default_package_batch_path() -> String {
    "/root/internal/cdn-publication-jobs/packages".to_owned()
}

pub(crate) fn load_config(path: impl AsRef<Path>) -> Result<Config> {
    let path = path.as_ref();
    let value = std::fs::read_to_string(path)?;
    let mut config: Config = toml::from_str(&value)?;
    let base = path.parent().unwrap_or_else(|| Path::new("."));
    config.root.identity_file = resolve_relative(base, &config.root.identity_file);
    Ok(config)
}

fn resolve_relative(base: &Path, path: &Path) -> PathBuf {
    if path.is_absolute() {
        path.to_path_buf()
    } else {
        base.join(path)
    }
}

