// Copyright (c) 2026 OpenAgenet contributors
//
// Initial author: JINLIANG XU
// Email: jlxufly@gmail.com

use super::*;
use sqlx::Postgres;

mod bulletin;
mod publication;
mod resources;

pub(crate) use bulletin::*;
pub(crate) use publication::*;
pub(crate) use resources::*;

const MAX_CDN_PUBLICATION_PACKAGE_BYTES: usize = 8 * 1024 * 1024;
const MAX_CDN_PUBLICATION_RESPONSE_BYTES: usize = 32 * 1024 * 1024;
const DISCOVERY_NOTIFICATION_MAX_RETRIES: i64 = 5;

#[derive(Clone, Debug, Default)]
pub(super) struct CdnPublicationBatchCompletion {
    pub marked_count: usize,
    pub stored_notification_count: usize,
    pub advanced_discovery_count: usize,
    pub fetch_elapsed_ms: u128,
    pub fetch_sql_elapsed_ms: u128,
    pub watermark_match_elapsed_ms: u128,
    pub update_elapsed_ms: u128,
    pub watermark_elapsed_ms: u128,
    pub store_items_elapsed_ms: u128,
    pub upsert_targets_elapsed_ms: u128,
    pub delete_jobs_elapsed_ms: u128,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct PublicationProjectionRow {
    status: String,
    resource_did: String,
    package_version: String,
    publication_cursor: i64,
    package_hash: String,
    metadata_hash: String,
    did_document_hash: String,
    resource_type: String,
    capability_tags: Vec<String>,
    authorized_domains: Vec<String>,
}

#[derive(Clone, Debug, Serialize)]
struct PostgresDiscoveryNotificationItemRow<'a> {
    discovery_did: &'a str,
    publication_cursor: i64,
    resource_did: &'a str,
    package_version: &'a str,
    package_hash: &'a str,
    metadata_hash: &'a str,
    did_document_hash: &'a str,
    resource_type: &'a str,
    capability_tags_json: Vec<String>,
    authorized_domains_json: Vec<String>,
}

#[derive(Clone, Debug, Serialize)]
struct PostgresDiscoveryTargetCursorRow<'a> {
    discovery_did: &'a str,
    pending_cursor: i64,
}

#[derive(Debug)]
pub(super) struct ResourceVersionsPage {
    pub items: Vec<Value>,
    pub next_version: Option<String>,
    pub has_more: bool,
}

#[derive(Debug)]
pub(super) struct BulletinEventsPage {
    pub items: Vec<Value>,
    pub next: Option<u64>,
    pub has_more: bool,
}
