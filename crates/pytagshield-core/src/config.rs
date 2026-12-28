use std::collections::{BTreeMap, HashMap};
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::error::PipelineError;
pub use crate::policy::PolicyConfig;

/// Top-level configuration for a PyTagShield instance.
///
/// The configuration file is strict (`deny_unknown_fields`): typos fail
/// startup instead of being silently ignored.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    #[serde(default)]
    pub server: ServerConfig,
    #[serde(default)]
    pub ingest: IngestConfig,
    #[serde(default)]
    pub consent: ConsentConfig,
    #[serde(default)]
    pub minimization: MinimizationConfig,
    #[serde(default)]
    pub transforms: Vec<TransformRule>,
    #[serde(default)]
    pub attribution: AttributionConfig,
    #[serde(default)]
    pub destinations: Vec<DestinationConfig>,
    #[serde(default)]
    pub routes: Vec<RouteConfig>,
    #[serde(default)]
    pub delivery: DeliveryConfig,
    /// PyDSR erasure registry checked at collection. Off when omitted.
    #[serde(default)]
    pub erasure: Option<ErasureConfig>,
    /// Policy-as-code: version, environment, enforcement mode, load-time
    /// lint gate and payload inspection rules.
    #[serde(default)]
    pub policy: PolicyConfig,
    /// Short SHA-256 of the configuration text (before `${VAR}`
    /// substitution, so it never encodes secrets). Set by `from_yaml`.
    #[serde(skip)]
    pub fingerprint: String,
    /// Paths whose values came from `${VAR}` substitution, e.g.
    /// `destinations[0].ga4.api_secret`. Lint uses this to tell inline
    /// credentials from referenced ones.
    #[serde(skip)]
    pub env_paths: Vec<String>,
}

/// Where the PyDSR erasure registry lives and which event fields carry
/// which identifier kinds.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ErasureConfig {
    /// JSON export of the registry (`pydsr tombstones --erasure <db>`).
    pub registry: std::path::PathBuf,
    /// Identifier kind -> event field: `distinct_id` or `properties.<name>`,
    /// e.g. `{subject_id: distinct_id, email: properties.email}`.
    pub identifiers: BTreeMap<String, String>,
    /// Environment variable holding the HMAC key. Default `PYDSR_ERASURE_KEY`.
    #[serde(default)]
    pub key_env: Option<String>,
    /// How often, at most, the registry file is checked for changes.
    #[serde(default = "default_erasure_reload_secs")]
    pub reload_secs: u64,
}

fn default_erasure_reload_secs() -> u64 {
    30
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServerConfig {
    /// Socket address to bind, e.g. `127.0.0.1:8080`.
    #[serde(default = "default_listen")]
    pub listen: String,
    /// Maximum size of a request body in bytes.
    #[serde(default = "default_max_body_bytes")]
    pub max_body_bytes: usize,
    /// Maximum number of requests processed concurrently.
    #[serde(default = "default_max_concurrent_requests")]
    pub max_concurrent_requests: usize,
}

fn default_listen() -> String {
    "127.0.0.1:8080".to_owned()
}
fn default_max_body_bytes() -> usize {
    1_048_576
}
fn default_max_concurrent_requests() -> usize {
    64
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            listen: default_listen(),
            max_body_bytes: default_max_body_bytes(),
            max_concurrent_requests: default_max_concurrent_requests(),
        }
    }
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IngestConfig {
    /// Optional bearer token required on ingest and consent-write endpoints.
    /// When `None`, ingest is unauthenticated (fine for localhost only).
    #[serde(default)]
    pub token: Option<String>,
    #[serde(default = "default_true")]
    pub require_distinct_id: bool,
    #[serde(default = "default_max_batch_size")]
    pub max_batch_size: usize,
    /// Acceptable clock skew for explicit timestamps, in seconds, both past
    /// and future.
    #[serde(default = "default_timestamp_skew")]
    pub max_timestamp_skew_secs: i64,
    #[serde(default = "default_max_event_name_len")]
    pub max_event_name_len: usize,
    #[serde(default = "default_max_distinct_id_len")]
    pub max_distinct_id_len: usize,
    #[serde(default = "default_max_property_key_len")]
    pub max_property_key_len: usize,
    /// Hard rejection limit for the number of properties on one event.
    #[serde(default = "default_max_properties_per_event")]
    pub max_properties_per_event: usize,
}

fn default_true() -> bool {
    true
}
fn default_max_batch_size() -> usize {
    100
}
fn default_timestamp_skew() -> i64 {
    12 * 60 * 60
}
fn default_max_event_name_len() -> usize {
    128
}
fn default_max_distinct_id_len() -> usize {
    512
}
fn default_max_property_key_len() -> usize {
    128
}
fn default_max_properties_per_event() -> usize {
    500
}

impl Default for IngestConfig {
    fn default() -> Self {
        Self {
            token: None,
            require_distinct_id: true,
            max_batch_size: default_max_batch_size(),
            max_timestamp_skew_secs: default_timestamp_skew(),
            max_event_name_len: default_max_event_name_len(),
            max_distinct_id_len: default_max_distinct_id_len(),
            max_property_key_len: default_max_property_key_len(),
            max_properties_per_event: default_max_properties_per_event(),
        }
    }
}

/// Policy applied when neither the event nor the consent store carries a
/// value for a purpose.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum DefaultPolicy {
    #[default]
    Deny,
    Allow,
}

/// What consent carried on an event may do in legacy mode.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum EventConsent {
    /// With no stored consent, event values apply (grant or deny). The
    /// historical behaviour; lint reports it.
    #[default]
    Grant,
    /// Event values can only withdraw. A grant must come from stored
    /// consent (`POST /api/v1/consent`) or the default policy, so a client
    /// or an early inline snippet cannot grant itself a purpose.
    NarrowOnly,
}

/// How consent is held and evaluated.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum ConsentMode {
    /// Per-purpose booleans from the event and `POST /api/v1/consent`.
    #[default]
    Legacy,
    /// `consent.v1` records from the CMP (`POST /api/v1/consent/records`),
    /// evaluated per purpose and per destination vendor. No record means no
    /// delivery to destinations that need a consent-based purpose.
    Canonical,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConsentConfig {
    /// `legacy` (default) or `canonical`.
    #[serde(default)]
    pub mode: ConsentMode,
    /// Canonical mode: a destination's `vendor` must be granted explicitly;
    /// a vendor the record does not mention blocks delivery.
    #[serde(default = "default_true")]
    pub require_vendor_consent: bool,
    /// Canonical mode: records collected under another policy version need
    /// revalidation (not delivered) until the CMP sends a current one.
    #[serde(default)]
    pub current_policy_version: Option<String>,
    /// Canonical mode: records stored longer ago than this are treated as
    /// stale (not delivered) until refreshed.
    #[serde(default)]
    pub max_record_age_secs: Option<i64>,
    /// Purposes understood by this instance.
    #[serde(default = "default_purposes")]
    pub purposes: Vec<String>,
    /// Fail-closed (`deny`) unless explicitly granted.
    #[serde(default)]
    pub default_policy: DefaultPolicy,
    /// Legacy mode: whether event-carried consent may grant (`grant`) or
    /// only withdraw (`narrow_only`).
    #[serde(default)]
    pub event_consent: EventConsent,
    #[serde(default = "default_consent_ttl")]
    pub store_ttl_secs: u64,
    #[serde(default = "default_consent_store_max")]
    pub store_max_entries: usize,
}

fn default_purposes() -> Vec<String> {
    ["analytics", "advertising", "personalization", "functional"]
        .iter()
        .map(|s| s.to_string())
        .collect()
}
fn default_consent_ttl() -> u64 {
    7 * 24 * 60 * 60
}
fn default_consent_store_max() -> usize {
    10_000
}

impl Default for ConsentConfig {
    fn default() -> Self {
        Self {
            purposes: default_purposes(),
            mode: ConsentMode::Legacy,
            require_vendor_consent: true,
            current_policy_version: None,
            max_record_age_secs: None,
            default_policy: DefaultPolicy::Deny,
            event_consent: EventConsent::Grant,
            store_ttl_secs: default_consent_ttl(),
            store_max_entries: default_consent_store_max(),
        }
    }
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MinimizationConfig {
    /// Hash distinct identifiers before they leave the process.
    #[serde(default = "default_true")]
    pub pseudonymize_ids: bool,
    /// Secret salt for pseudonymization. Required when pseudonymization is on.
    #[serde(default)]
    pub pseudonymize_salt: String,
    /// Properties removed unconditionally (case-insensitive).
    #[serde(default = "default_drop_properties")]
    pub drop_properties: Vec<String>,
    /// When non-empty, only these properties survive (case-insensitive).
    #[serde(default)]
    pub allowlist_properties: Vec<String>,
    /// Maximum properties kept; excess keys are dropped deterministically
    /// (alphabetical order).
    #[serde(default = "default_max_properties")]
    pub max_properties: usize,
    /// Strings longer than this are truncated.
    #[serde(default = "default_max_value_string_len")]
    pub max_value_string_len: usize,
    /// Values nested deeper than this are dropped.
    #[serde(default = "default_max_nesting_depth")]
    pub max_nesting_depth: usize,
    /// Keep the client IP on the event context for outbound delivery.
    #[serde(default)]
    pub forward_ip: bool,
}

fn default_drop_properties() -> Vec<String> {
    [
        "email",
        "email_address",
        "phone",
        "phone_number",
        "mobile",
        "full_name",
        "first_name",
        "last_name",
        "address",
        "street",
        "postal_code",
        "zip_code",
        "ssn",
        "ip",
        "user_ip",
        "client_ip",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect()
}
fn default_max_properties() -> usize {
    100
}
fn default_max_value_string_len() -> usize {
    4096
}
fn default_max_nesting_depth() -> usize {
    6
}

impl Default for MinimizationConfig {
    fn default() -> Self {
        Self {
            pseudonymize_ids: true,
            pseudonymize_salt: String::new(),
            drop_properties: default_drop_properties(),
            allowlist_properties: Vec::new(),
            max_properties: default_max_properties(),
            max_value_string_len: default_max_value_string_len(),
            max_nesting_depth: default_max_nesting_depth(),
            forward_ip: false,
        }
    }
}

/// Attribution / click-ID preservation settings.
///
/// Click identifiers (gclid, fbclid, msclkid, ttclid, etc.) and their
/// companion browser cookies (`_fbp`, `_fbc`, `_gcl_au`) are captured from
/// incoming event properties and duplicated into a canonical, lowercase key
/// set so a destination can reliably read them even when the client names
/// them differently. Preservation is a reductive/deterministic step: it never
/// invents data, only relocates values the client already sent.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AttributionConfig {
    /// Enable click-ID preservation. Off by default so existing deployments
    /// are unaffected.
    #[serde(default)]
    pub preserve_click_ids: bool,
    /// Canonical click-ID keys to look for (case-insensitive), in addition to
    /// the built-in defaults. Values are copied verbatim to the canonical
    /// lowercase form in `properties`.
    #[serde(default)]
    pub click_id_keys: Vec<String>,
    /// When true, click IDs are only preserved if a matching purpose was
    /// granted (they are attribution/advertising signals). When false,
    /// preservation always runs, matching the reductive-action semantics of
    /// `rename`/`drop`.
    #[serde(default)]
    pub require_consent: bool,
}

/// The click-ID keys recognised out of the box, lowercased.
pub const DEFAULT_CLICK_ID_KEYS: &[&str] = &[
    "gclid",
    "gbraid",
    "wbraid",
    "dclid",
    "fbclid",
    "msclkid",
    "ttclid",
    "twclid",
    "li_fat_id",
    "sccid",
    "epik",
    "irclickid",
    "rdt_cid",
];

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeliveryConfig {
    #[serde(default = "default_delivery_log_capacity")]
    pub log_capacity: usize,
    #[serde(default = "default_http_timeout")]
    pub http_timeout_secs: u64,
    #[serde(default = "default_max_attempts")]
    pub max_attempts: u32,
    #[serde(default = "default_initial_backoff")]
    pub initial_backoff_ms: u64,
    #[serde(default = "default_max_backoff")]
    pub max_backoff_ms: u64,
    /// Per-destination queue capacity unless the destination overrides it.
    #[serde(default = "default_queue_capacity")]
    pub default_queue_capacity: usize,
}

fn default_delivery_log_capacity() -> usize {
    1_000
}
fn default_http_timeout() -> u64 {
    5
}
fn default_max_attempts() -> u32 {
    3
}
fn default_initial_backoff() -> u64 {
    100
}
fn default_max_backoff() -> u64 {
    5_000
}
fn default_queue_capacity() -> usize {
    1_024
}

impl Default for DeliveryConfig {
    fn default() -> Self {
        Self {
            log_capacity: default_delivery_log_capacity(),
            http_timeout_secs: default_http_timeout(),
            max_attempts: default_max_attempts(),
            initial_backoff_ms: default_initial_backoff(),
            max_backoff_ms: default_max_backoff(),
            default_queue_capacity: default_queue_capacity(),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DestinationType {
    Posthog,
    Ga4,
    Meta,
    Sgtm,
    Webhook,
    /// PyCustomerHub's Segment-compatible `/v1/track` HTTP source. Configured
    /// as `type = "pycustomerhub"` (the package name).
    #[serde(rename = "pycustomerhub")]
    PyCustomerHub,
    Log,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PosthogSettings {
    pub api_key: String,
    /// Capture host, e.g. `https://us.i.posthog.com` or `us.i.posthog.com`.
    #[serde(default = "default_posthog_host")]
    pub host: String,
}

fn default_posthog_host() -> String {
    "https://us.i.posthog.com".to_owned()
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct WebhookSettings {
    pub url: String,
    #[serde(default)]
    pub headers: HashMap<String, String>,
}

/// Which PyCustomerHub identity field carries the event's `distinct_id`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PchIdentityField {
    /// `anonymousId`. Right for pseudonymized ids (the default minimization).
    #[default]
    AnonymousId,
    /// `userId`. Only when `distinct_id` is a stable, un-pseudonymized
    /// customer id that PyCustomerHub should stitch to known profiles.
    UserId,
}

/// PyCustomerHub HTTP tracking source settings.
///
/// Sends a Segment-shaped `track` call to `{url}/v1/track`, authenticated
/// with the PyCustomerHub write key (HTTP Basic, key as the username).
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PyCustomerHubSettings {
    /// PyCustomerHub API base URL, e.g. `https://cdp.example.com`.
    pub url: String,
    /// Write key mapped to a tenant by `PYCUSTOMERHUB_HTTP_WRITE_KEYS`. A credential:
    /// prefer environment substitution.
    pub write_key: String,
    #[serde(default)]
    pub identity_field: PchIdentityField,
    #[serde(default)]
    pub headers: HashMap<String, String>,
}

/// Server-side GTM (sGTM) compatible endpoint settings.
///
/// Posts a GA4-style payload (`client_id` + `events[]`) to a server GTM
/// container's `/g/collect` endpoint or any endpoint that understands the
/// same shape. This lets PyTagShield act as the upstream producer for an
/// existing sGTM container instead of sending to a platform directly.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SgtmSettings {
    /// Collector URL, e.g. `https://sgtm.example.com/g/collect`.
    pub url: String,
    /// Optional measurement id / tag id forwarded as a query parameter.
    #[serde(default)]
    pub measurement_id: Option<String>,
    /// Extra static query parameters appended to the URL.
    #[serde(default)]
    pub query: HashMap<String, String>,
    #[serde(default)]
    pub headers: HashMap<String, String>,
}

/// GA4 Measurement Protocol settings.
///
/// Events are sent to `{host}/mp/collect?measurement_id=..&api_secret=..`.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Ga4Settings {
    /// GA4 measurement ID, e.g. `G-XXXXXXXXXX`.
    pub measurement_id: String,
    /// Measurement Protocol API secret (generated in the GA4 admin UI).
    ///
    /// This is a credential: keep it out of source control and prefer
    /// `PYTAGSHIELD__...`-style environment substitution.
    pub api_secret: String,
    /// Collector host. Defaults to the GA4 endpoint.
    #[serde(default = "default_ga4_host")]
    pub host: String,
    /// Whether to include `debug_mode: 1` on every event (useful while
    /// validating a setup; noise in production).
    #[serde(default)]
    pub debug_mode: bool,
}

fn default_ga4_host() -> String {
    "https://www.google-analytics.com".to_owned()
}

/// Meta Conversions API settings.
///
/// Events are sent to `{host}/{pixel_id}/events?access_token=..`.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct MetaSettings {
    /// Meta dataset / pixel id.
    pub pixel_id: String,
    /// Conversions API access token.
    ///
    /// This is a credential: treat it like a secret.
    pub access_token: String,
    /// Graph API host. Defaults to the production Graph endpoint.
    #[serde(default = "default_meta_host")]
    pub host: String,
    /// Graph API version path segment, e.g. `v21.0`.
    #[serde(default = "default_meta_api_version")]
    pub api_version: String,
    /// Optional test event code for the Events Manager "Test Events" tool.
    #[serde(default)]
    pub test_event_code: Option<String>,
    /// What Meta recognizes a purchase by when something else reports it too.
    #[serde(default)]
    pub purchase_event_id: PurchaseEventId,
}

/// The `event_id` of a purchase at Meta, which counts events with the same
/// name and id once.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PurchaseEventId {
    /// The order number, if the event has one. A server, PyCustomerHub and the
    /// browser pixel all know it.
    #[default]
    Order,
    /// The event's own id, for a pixel that already sends that as `eventID`.
    Event,
}

fn default_meta_host() -> String {
    "https://graph.facebook.com".to_owned()
}
fn default_meta_api_version() -> String {
    "v21.0".to_owned()
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DestinationConfig {
    pub name: String,
    #[serde(rename = "type")]
    pub kind: DestinationType,
    /// Consent purpose required before events may be delivered here.
    #[serde(default)]
    pub purpose: Option<String>,
    /// Vendor whose consent the destination also needs in canonical mode
    /// (`google`, `meta`, `posthog`, ...). Ignored in legacy mode.
    #[serde(default)]
    pub vendor: Option<String>,
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Restrict IP forwarding for this destination. `false` guarantees the
    /// client IP is never sent here. Widening beyond the global
    /// `minimization.forward_ip` setting is not possible: the pipeline clears
    /// the IP before routing when the global switch is off.
    #[serde(default)]
    pub forward_ip: Option<bool>,
    /// Override the default queue capacity for this destination.
    #[serde(default)]
    pub queue_capacity: Option<usize>,
    #[serde(default)]
    pub posthog: Option<PosthogSettings>,
    #[serde(default)]
    pub ga4: Option<Ga4Settings>,
    #[serde(default)]
    pub meta: Option<MetaSettings>,
    #[serde(default)]
    pub sgtm: Option<SgtmSettings>,
    #[serde(default)]
    pub webhook: Option<WebhookSettings>,
    #[serde(default)]
    pub pycustomerhub: Option<PyCustomerHubSettings>,
}

impl DestinationConfig {
    /// Queue capacity for this destination after applying defaults.
    pub fn effective_queue_capacity(&self, delivery: &DeliveryConfig) -> usize {
        self.queue_capacity
            .unwrap_or(delivery.default_queue_capacity)
    }

    /// Whether the client IP may be forwarded to this destination, given the
    /// pipeline has already cleared it when the global switch is off.
    pub fn forwards_ip(&self) -> bool {
        self.forward_ip.unwrap_or(true)
    }

    /// Return the name of the first settings block present on this
    /// destination that is absent from `allowed`. Used to reject, e.g., a
    /// `posthog` block on a `webhook` destination.
    pub fn unexpected_block(&self, allowed: &[&str]) -> Option<&'static str> {
        let present = [
            ("posthog", self.posthog.is_some()),
            ("ga4", self.ga4.is_some()),
            ("meta", self.meta.is_some()),
            ("sgtm", self.sgtm.is_some()),
            ("webhook", self.webhook.is_some()),
            ("pycustomerhub", self.pycustomerhub.is_some()),
        ];
        present
            .into_iter()
            .find(|(name, is_set)| *is_set && !allowed.contains(name))
            .map(|(name, _)| name)
    }
}

/// Glob-lite pattern used for event name matching.
/// Supports `*` (any run of characters), `?` (one character) and exact text.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct MatchRule {
    /// Event name patterns. Default: `["*"]` (match everything).
    #[serde(default = "default_match_events")]
    pub events: Vec<String>,
    /// Property conditions: every entry must match; a property matches when
    /// its value equals one of the listed values. A missing property matches
    /// only when `null` is listed.
    #[serde(default)]
    pub properties: BTreeMap<String, Vec<serde_json::Value>>,
}

fn default_match_events() -> Vec<String> {
    vec!["*".to_owned()]
}

impl Default for MatchRule {
    fn default() -> Self {
        Self {
            events: default_match_events(),
            properties: BTreeMap::new(),
        }
    }
}

impl MatchRule {
    pub fn is_match_all(&self) -> bool {
        self.properties.is_empty() && self.events.iter().any(|e| e == "*")
    }
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RouteConfig {
    pub name: String,
    pub destinations: Vec<String>,
    #[serde(default, rename = "match")]
    pub rule: MatchRule,
    #[serde(default = "default_true")]
    pub enabled: bool,
}

/// A deterministic transformation step.
///
/// `rename`, `drop` and `map` are reductive/deterministic and always run.
/// `set` is enrichment and only runs when the event has at least one
/// granted purpose.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum Action {
    Rename {
        from: String,
        to: String,
    },
    Drop {
        keys: Vec<String>,
    },
    Set {
        key: String,
        value: serde_json::Value,
    },
    Map {
        key: String,
        from: BTreeMap<String, serde_json::Value>,
    },
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TransformRule {
    /// When omitted the rule applies to every event.
    #[serde(default)]
    pub when: Option<MatchRule>,
    pub actions: Vec<Action>,
}

impl Config {
    /// Load and validate a configuration file (YAML).
    pub fn load(path: impl AsRef<Path>) -> Result<Self, PipelineError> {
        let path = path.as_ref();
        let raw = std::fs::read_to_string(path)
            .map_err(|e| PipelineError::Config(format!("cannot read {}: {e}", path.display())))?;
        Self::from_yaml(&raw)
    }

    /// Load and validate a configuration file without the policy lint
    /// gate (for `--check`, which reports findings instead of failing).
    pub fn load_ungated(path: impl AsRef<Path>) -> Result<Self, PipelineError> {
        let path = path.as_ref();
        let raw = std::fs::read_to_string(path)
            .map_err(|e| PipelineError::Config(format!("cannot read {}: {e}", path.display())))?;
        Self::from_yaml_ungated(&raw)
    }

    /// Parse and validate configuration from YAML text, then apply the
    /// policy lint gate (`policy.fail_on`; `high` by default in prod).
    pub fn from_yaml(raw: &str) -> Result<Self, PipelineError> {
        let config = Self::from_yaml_ungated(raw)?;
        if let Some(threshold) = config.policy.gate_threshold() {
            crate::lint::gate(&crate::lint::lint(&config), threshold)?;
        }
        Ok(config)
    }

    /// Parse, substitute `${VAR}` references and validate, without the
    /// lint gate.
    pub fn from_yaml_ungated(raw: &str) -> Result<Self, PipelineError> {
        let invalid =
            |e: serde_yaml::Error| PipelineError::Config(format!("invalid configuration: {e}"));
        let mut env_paths = Vec::new();
        let mut config: Config = if raw.contains("${") {
            let mut value: serde_yaml::Value = serde_yaml::from_str(raw).map_err(invalid)?;
            substitute_env(&mut value, String::new(), &mut env_paths)?;
            serde_yaml::from_value(value).map_err(invalid)?
        } else {
            serde_yaml::from_str(raw).map_err(invalid)?
        };
        config.fingerprint = crate::policy::fingerprint(&[raw]);
        config.env_paths = env_paths;
        config.validate()?;
        Ok(config)
    }

    /// Static policy findings for this configuration.
    pub fn lint(&self) -> Vec<crate::policy::Finding> {
        crate::lint::lint(self)
    }

    /// Validate cross-field invariants. Called on load so a broken
    /// configuration never starts a server.
    pub fn validate(&self) -> Result<(), PipelineError> {
        let err = |msg: String| Err(PipelineError::Config(msg));

        if self.server.max_body_bytes < 1024 {
            return err("server.max_body_bytes must be at least 1024".into());
        }
        if self.server.max_concurrent_requests == 0 {
            return err("server.max_concurrent_requests must be > 0".into());
        }
        if self.ingest.max_batch_size == 0 || self.ingest.max_batch_size > 10_000 {
            return err("ingest.max_batch_size must be in 1..=10000".into());
        }
        if self.ingest.max_properties_per_event == 0 {
            return err("ingest.max_properties_per_event must be > 0".into());
        }

        let inspection = &self.policy.inspection;
        for rule in &inspection.block_on {
            if !crate::policy::INSPECTION_RULES.contains(&rule.as_str()) {
                return err(format!(
                    "policy.inspection.block_on: unknown rule '{rule}' (known: {})",
                    crate::policy::INSPECTION_RULES.join(", ")
                ));
            }
        }
        if inspection.max_findings == 0 {
            return err("policy.inspection.max_findings must be > 0".into());
        }
        if inspection
            .exempt_paths
            .iter()
            .any(|p| p.trim().is_empty() || p.trim() == "*")
        {
            return err(
                "policy.inspection.exempt_paths: empty or '*' would exempt everything; turn rules off explicitly instead"
                    .into(),
            );
        }
        if self
            .policy
            .version
            .as_deref()
            .is_some_and(|v| v.trim().is_empty())
        {
            return err("policy.version must not be empty when set".into());
        }

        if let Some(erasure) = &self.erasure {
            if erasure.identifiers.is_empty() {
                return err("erasure.identifiers must name at least one field".into());
            }
            for (kind, field) in &erasure.identifiers {
                let ok = field == "distinct_id"
                    || field
                        .strip_prefix("properties.")
                        .is_some_and(|name| !name.is_empty());
                if kind.trim().is_empty() || !ok {
                    return err(format!(
                        "erasure.identifiers.{kind}: use distinct_id or properties.<name>"
                    ));
                }
            }
        }

        if self.consent.purposes.is_empty() {
            return err("consent.purposes must not be empty".into());
        }
        let mut seen_purposes = std::collections::HashSet::new();
        for p in &self.consent.purposes {
            if p.trim().is_empty() {
                return err("consent.purposes contains an empty name".into());
            }
            if !seen_purposes.insert(p) {
                return err(format!("consent.purposes contains duplicate '{p}'"));
            }
        }
        if self.consent.store_max_entries == 0 {
            return err("consent.store_max_entries must be > 0".into());
        }
        if self.consent.mode == ConsentMode::Canonical {
            for p in &self.consent.purposes {
                if crate::canonical::legal_basis(p).is_none() {
                    let known: Vec<&str> =
                        crate::canonical::TAXONOMY.iter().map(|(n, _)| *n).collect();
                    return err(format!(
                        "consent.purposes: '{p}' is not a canonical purpose (known: {})",
                        known.join(", ")
                    ));
                }
            }
            if self.consent.max_record_age_secs.is_some_and(|s| s <= 0) {
                return err("consent.max_record_age_secs must be > 0".into());
            }
        }

        if self.minimization.pseudonymize_ids && self.minimization.pseudonymize_salt.is_empty() {
            return err(
                "minimization.pseudonymize_salt is required when pseudonymize_ids is true".into(),
            );
        }
        if self.minimization.max_properties == 0 {
            return err("minimization.max_properties must be > 0".into());
        }
        if self.minimization.max_nesting_depth == 0 {
            return err("minimization.max_nesting_depth must be > 0".into());
        }

        if self.delivery.max_attempts == 0 {
            return err("delivery.max_attempts must be > 0".into());
        }
        if self.delivery.initial_backoff_ms > self.delivery.max_backoff_ms {
            return err("delivery.initial_backoff_ms must be <= delivery.max_backoff_ms".into());
        }
        if self.delivery.default_queue_capacity == 0 {
            return err("delivery.default_queue_capacity must be > 0".into());
        }
        if self.delivery.log_capacity == 0 {
            return err("delivery.log_capacity must be > 0".into());
        }

        let mut seen_dest = std::collections::HashSet::new();
        for d in &self.destinations {
            if d.name.trim().is_empty() {
                return err("destinations contain an empty name".into());
            }
            if !seen_dest.insert(&d.name) {
                return err(format!("duplicate destination name '{}'", d.name));
            }
            if let Some(v) = &d.vendor {
                let ok = v.chars().next().is_some_and(|c| c.is_ascii_lowercase())
                    && v.chars()
                        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_');
                if !ok {
                    return err(format!(
                        "destination '{}': vendor must be lower_snake_case",
                        d.name
                    ));
                }
            }
            if let Some(p) = &d.purpose {
                if !self.consent.purposes.contains(p) {
                    return err(format!(
                        "destination '{}': purpose '{p}' is not declared in consent.purposes",
                        d.name
                    ));
                }
            }
            if let Some(cap) = d.queue_capacity {
                if cap == 0 {
                    return err(format!(
                        "destination '{}': queue_capacity must be > 0",
                        d.name
                    ));
                }
            }
            match d.kind {
                DestinationType::Posthog => {
                    let Some(ph) = &d.posthog else {
                        return err(format!(
                            "destination '{}': type 'posthog' requires a 'posthog' block",
                            d.name
                        ));
                    };
                    if ph.api_key.trim().is_empty() {
                        return err(format!(
                            "destination '{}': posthog.api_key must not be empty",
                            d.name
                        ));
                    }
                    if ph.host.trim().is_empty() {
                        return err(format!(
                            "destination '{}': posthog.host must not be empty",
                            d.name
                        ));
                    }
                    if let Some(extra) = d.unexpected_block(&["posthog"]) {
                        return err(format!(
                            "destination '{}': '{extra}' block is not allowed for type 'posthog'",
                            d.name
                        ));
                    }
                }
                DestinationType::Ga4 => {
                    let Some(ga4) = &d.ga4 else {
                        return err(format!(
                            "destination '{}': type 'ga4' requires a 'ga4' block",
                            d.name
                        ));
                    };
                    if ga4.measurement_id.trim().is_empty() {
                        return err(format!(
                            "destination '{}': ga4.measurement_id must not be empty",
                            d.name
                        ));
                    }
                    if ga4.api_secret.trim().is_empty() {
                        return err(format!(
                            "destination '{}': ga4.api_secret must not be empty",
                            d.name
                        ));
                    }
                    if ga4.host.trim().is_empty() {
                        return err(format!(
                            "destination '{}': ga4.host must not be empty",
                            d.name
                        ));
                    }
                    if let Some(extra) = d.unexpected_block(&["ga4"]) {
                        return err(format!(
                            "destination '{}': '{extra}' block is not allowed for type 'ga4'",
                            d.name
                        ));
                    }
                }
                DestinationType::Meta => {
                    let Some(meta) = &d.meta else {
                        return err(format!(
                            "destination '{}': type 'meta' requires a 'meta' block",
                            d.name
                        ));
                    };
                    if meta.pixel_id.trim().is_empty() {
                        return err(format!(
                            "destination '{}': meta.pixel_id must not be empty",
                            d.name
                        ));
                    }
                    if meta.access_token.trim().is_empty() {
                        return err(format!(
                            "destination '{}': meta.access_token must not be empty",
                            d.name
                        ));
                    }
                    if meta.host.trim().is_empty() {
                        return err(format!(
                            "destination '{}': meta.host must not be empty",
                            d.name
                        ));
                    }
                    if meta.api_version.trim().is_empty() {
                        return err(format!(
                            "destination '{}': meta.api_version must not be empty",
                            d.name
                        ));
                    }
                    if let Some(extra) = d.unexpected_block(&["meta"]) {
                        return err(format!(
                            "destination '{}': '{extra}' block is not allowed for type 'meta'",
                            d.name
                        ));
                    }
                }
                DestinationType::Sgtm => {
                    let Some(sgtm) = &d.sgtm else {
                        return err(format!(
                            "destination '{}': type 'sgtm' requires an 'sgtm' block",
                            d.name
                        ));
                    };
                    if !(sgtm.url.starts_with("http://") || sgtm.url.starts_with("https://")) {
                        return err(format!(
                            "destination '{}': sgtm.url must start with http:// or https://",
                            d.name
                        ));
                    }
                    if let Some(extra) = d.unexpected_block(&["sgtm"]) {
                        return err(format!(
                            "destination '{}': '{extra}' block is not allowed for type 'sgtm'",
                            d.name
                        ));
                    }
                }
                DestinationType::Webhook => {
                    let Some(wh) = &d.webhook else {
                        return err(format!(
                            "destination '{}': type 'webhook' requires a 'webhook' block",
                            d.name
                        ));
                    };
                    if !(wh.url.starts_with("http://") || wh.url.starts_with("https://")) {
                        return err(format!(
                            "destination '{}': webhook.url must start with http:// or https://",
                            d.name
                        ));
                    }
                    if let Some(extra) = d.unexpected_block(&["webhook"]) {
                        return err(format!(
                            "destination '{}': '{extra}' block is not allowed for type 'webhook'",
                            d.name
                        ));
                    }
                }
                DestinationType::PyCustomerHub => {
                    let Some(pch) = &d.pycustomerhub else {
                        return err(format!(
                            "destination '{}': type 'pycustomerhub' requires a 'pycustomerhub' block",
                            d.name
                        ));
                    };
                    if !(pch.url.starts_with("http://") || pch.url.starts_with("https://")) {
                        return err(format!(
                            "destination '{}': pycustomerhub.url must start with http:// or https://",
                            d.name
                        ));
                    }
                    if pch.write_key.trim().is_empty() {
                        return err(format!(
                            "destination '{}': pycustomerhub.write_key must not be empty",
                            d.name
                        ));
                    }
                    if let Some(extra) = d.unexpected_block(&["pycustomerhub"]) {
                        return err(format!(
                            "destination '{}': '{extra}' block is not allowed for type 'pycustomerhub'",
                            d.name
                        ));
                    }
                }
                DestinationType::Log => {
                    if let Some(extra) = d.unexpected_block(&[]) {
                        return err(format!(
                            "destination '{}': type 'log' takes no settings blocks (found '{extra}')",
                            d.name
                        ));
                    }
                }
            }
        }

        for r in &self.routes {
            if r.name.trim().is_empty() {
                return err("routes contain an empty name".into());
            }
            if r.destinations.is_empty() {
                return err(format!(
                    "route '{}': destinations must not be empty",
                    r.name
                ));
            }
            for dest in &r.destinations {
                if !seen_dest.contains(dest) {
                    return err(format!("route '{}': unknown destination '{dest}'", r.name));
                }
            }
            if r.rule.events.is_empty() {
                return err(format!(
                    "route '{}': match.events must not be empty",
                    r.name
                ));
            }
        }

        for (i, t) in self.transforms.iter().enumerate() {
            if t.actions.is_empty() {
                return err(format!("transforms[{i}]: actions must not be empty"));
            }
            for (j, a) in t.actions.iter().enumerate() {
                match a {
                    Action::Rename { from, to } => {
                        if from.trim().is_empty() || to.trim().is_empty() {
                            return err(format!("transforms[{i}].actions[{j}]: empty rename"));
                        }
                    }
                    Action::Drop { keys } => {
                        if keys.is_empty() {
                            return err(format!("transforms[{i}].actions[{j}]: empty drop"));
                        }
                    }
                    Action::Set { key, .. } => {
                        if key.trim().is_empty() {
                            return err(format!("transforms[{i}].actions[{j}]: empty set key"));
                        }
                    }
                    Action::Map { key, from } => {
                        if key.trim().is_empty() || from.is_empty() {
                            return err(format!(
                                "transforms[{i}].actions[{j}]: map needs a key and a non-empty from"
                            ));
                        }
                    }
                }
            }
        }

        Ok(())
    }
}

/// Replace `${NAME}` / `${NAME:-default}` in every string scalar with the
/// environment value, recording the dotted path of each substituted value.
/// `$${` is a literal `${`. A referenced variable that is unset and has no
/// default fails the load: a missing secret must not start a server with an
/// empty credential.
fn substitute_env(
    value: &mut serde_yaml::Value,
    path: String,
    seen: &mut Vec<String>,
) -> Result<(), PipelineError> {
    match value {
        serde_yaml::Value::String(s) if s.contains("${") => {
            *s = expand_env(s, &path)?;
            seen.push(path);
        }
        serde_yaml::Value::Sequence(items) => {
            for (i, item) in items.iter_mut().enumerate() {
                substitute_env(item, format!("{path}[{i}]"), seen)?;
            }
        }
        serde_yaml::Value::Mapping(map) => {
            for (k, v) in map.iter_mut() {
                let key = match k {
                    serde_yaml::Value::String(s) => s.clone(),
                    other => serde_yaml::to_string(other)
                        .unwrap_or_default()
                        .trim()
                        .to_owned(),
                };
                let child = if path.is_empty() {
                    key
                } else {
                    format!("{path}.{key}")
                };
                substitute_env(v, child, seen)?;
            }
        }
        _ => {}
    }
    Ok(())
}

fn expand_env(s: &str, path: &str) -> Result<String, PipelineError> {
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(pos) = rest.find("${") {
        if pos > 0 && rest.as_bytes()[pos - 1] == b'$' {
            out.push_str(&rest[..pos - 1]);
            out.push_str("${");
            rest = &rest[pos + 2..];
            continue;
        }
        out.push_str(&rest[..pos]);
        let after = &rest[pos + 2..];
        let Some(end) = after.find('}') else {
            return Err(PipelineError::Config(format!(
                "{path}: unterminated ${{ in configuration value"
            )));
        };
        let expr = &after[..end];
        let (name, default) = match expr.split_once(":-") {
            Some((n, d)) => (n, Some(d)),
            None => (expr, None),
        };
        let valid = name
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
            && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_');
        if !valid {
            return Err(PipelineError::Config(format!(
                "{path}: invalid environment reference ${{{expr}}}"
            )));
        }
        match (std::env::var(name), default) {
            (Ok(v), _) if !v.is_empty() => out.push_str(&v),
            (_, Some(d)) => out.push_str(d),
            _ => {
                return Err(PipelineError::Config(format!(
                    "{path}: environment variable {name} is not set"
                )))
            }
        }
        rest = &after[end + 1..];
    }
    out.push_str(rest);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn minimal() -> String {
        r#"
minimization:
  pseudonymize_salt: "test-salt"
destinations:
  - name: log
    type: log
routes:
  - name: all
    destinations: [log]
"#
        .to_owned()
    }

    #[test]
    fn parses_minimal_config_with_defaults() {
        let cfg = Config::from_yaml(&minimal()).expect("valid");
        assert_eq!(cfg.server.listen, "127.0.0.1:8080");
        assert_eq!(cfg.destinations.len(), 1);
        assert_eq!(cfg.consent.default_policy, DefaultPolicy::Deny);
        assert!(cfg.minimization.pseudonymize_ids);
        assert_eq!(cfg.minimization.pseudonymize_salt, "test-salt");
    }

    #[test]
    fn rejects_unknown_fields() {
        let yaml = "destinatins: []".to_owned();
        assert!(Config::from_yaml(&yaml).is_err());
    }

    #[test]
    fn rejects_pseudonymization_without_salt() {
        let yaml = "minimization:\n  pseudonymize_ids: true\ndestinations:\n  - name: log\n    type: log\n";
        let err = Config::from_yaml(yaml).expect_err("must fail");
        assert!(err.to_string().contains("pseudonymize_salt"));
    }

    #[test]
    fn rejects_unknown_route_destination() {
        let yaml = r#"
minimization:
  pseudonymize_salt: "s"
destinations:
  - name: log
    type: log
routes:
  - name: all
    destinations: [nope]
"#;
        let err = Config::from_yaml(yaml).expect_err("must fail");
        assert!(err.to_string().contains("unknown destination 'nope'"));
    }

    #[test]
    fn rejects_wrong_type_blocks() {
        let yaml = r#"
minimization:
  pseudonymize_salt: "s"
destinations:
  - name: ph
    type: posthog
    webhook:
      url: "https://example.com"
"#;
        let err = Config::from_yaml(yaml).expect_err("must fail");
        assert!(err.to_string().contains("requires a 'posthog' block"));
    }

    #[test]
    fn rejects_unknown_purpose_on_destination() {
        let yaml = r#"
minimization:
  pseudonymize_salt: "s"
consent:
  purposes: [analytics]
destinations:
  - name: ph
    type: posthog
    purpose: advertising
    posthog:
      api_key: k
"#;
        let err = Config::from_yaml(yaml).expect_err("must fail");
        assert!(err.to_string().contains("not declared in consent.purposes"));
    }

    #[test]
    fn rejects_duplicate_destination_names() {
        let yaml = r#"
minimization:
  pseudonymize_salt: "s"
destinations:
  - name: log
    type: log
  - name: log
    type: log
"#;
        let err = Config::from_yaml(yaml).expect_err("must fail");
        assert!(err.to_string().contains("duplicate destination"));
    }

    #[test]
    fn loads_example_documented_config() {
        // Keep docs/config/example.yaml honest.
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../config/example.yaml");
        if Path::new(path).exists() {
            Config::load(path).expect("example config must load");
        }
    }

    #[test]
    fn accepts_ga4_destination() {
        let yaml = r#"
minimization:
  pseudonymize_salt: "s"
destinations:
  - name: ga
    type: ga4
    purpose: analytics
    ga4:
      measurement_id: "G-TEST"
      api_secret: "secret"
routes:
  - name: all
    destinations: [ga]
"#;
        let cfg = Config::from_yaml(yaml).expect("valid");
        assert_eq!(cfg.destinations[0].kind, DestinationType::Ga4);
        assert_eq!(
            cfg.destinations[0].ga4.as_ref().unwrap().measurement_id,
            "G-TEST"
        );
    }

    #[test]
    fn rejects_ga4_without_ga4_block() {
        let yaml = r#"
minimization:
  pseudonymize_salt: "s"
destinations:
  - name: ga
    type: ga4
"#;
        let err = Config::from_yaml(yaml).expect_err("must fail");
        assert!(err.to_string().contains("requires a 'ga4' block"));
    }

    #[test]
    fn rejects_ga4_empty_credentials() {
        let yaml = r#"
minimization:
  pseudonymize_salt: "s"
destinations:
  - name: ga
    type: ga4
    ga4:
      measurement_id: "G-TEST"
      api_secret: ""
"#;
        let err = Config::from_yaml(yaml).expect_err("must fail");
        assert!(err.to_string().contains("api_secret must not be empty"));
    }

    #[test]
    fn accepts_meta_destination() {
        let yaml = r#"
minimization:
  pseudonymize_salt: "s"
destinations:
  - name: fb
    type: meta
    purpose: advertising
    meta:
      pixel_id: "123"
      access_token: "tok"
routes:
  - name: all
    destinations: [fb]
"#;
        let cfg = Config::from_yaml(yaml).expect("valid");
        assert_eq!(cfg.destinations[0].kind, DestinationType::Meta);
        assert_eq!(cfg.destinations[0].meta.as_ref().unwrap().pixel_id, "123");
    }

    #[test]
    fn accepts_sgtm_destination() {
        let yaml = r#"
minimization:
  pseudonymize_salt: "s"
destinations:
  - name: srv
    type: sgtm
    sgtm:
      url: "https://sgtm.example.com/g/collect"
routes:
  - name: all
    destinations: [srv]
"#;
        let cfg = Config::from_yaml(yaml).expect("valid");
        assert_eq!(cfg.destinations[0].kind, DestinationType::Sgtm);
    }

    #[test]
    fn rejects_sgtm_bad_url() {
        let yaml = r#"
minimization:
  pseudonymize_salt: "s"
destinations:
  - name: srv
    type: sgtm
    sgtm:
      url: "sgtm.example.com/g/collect"
"#;
        let err = Config::from_yaml(yaml).expect_err("must fail");
        assert!(err.to_string().contains("sgtm.url must start with http"));
    }

    #[test]
    fn rejects_mismatched_settings_block() {
        let yaml = r#"
minimization:
  pseudonymize_salt: "s"
destinations:
  - name: ga
    type: ga4
    ga4:
      measurement_id: "G-TEST"
      api_secret: "s"
    webhook:
      url: "https://example.com"
"#;
        let err = Config::from_yaml(yaml).expect_err("must fail");
        assert!(err
            .to_string()
            .contains("'webhook' block is not allowed for type 'ga4'"));
    }

    #[test]
    fn attribution_defaults_off_and_parses() {
        let yaml = r#"
minimization:
  pseudonymize_salt: "s"
destinations:
  - name: log
    type: log
routes:
  - name: all
    destinations: [log]
attribution:
  preserve_click_ids: true
  require_consent: true
  click_id_keys: [gclid, my_id]
"#;
        let cfg = Config::from_yaml(yaml).expect("valid");
        assert!(cfg.attribution.preserve_click_ids);
        assert!(cfg.attribution.require_consent);
        assert_eq!(cfg.attribution.click_id_keys, vec!["gclid", "my_id"]);
    }

    #[test]
    fn substitutes_env_references_and_records_paths() {
        std::env::set_var("PTS_UNIT_SALT", "salt-from-env-0123456789");
        std::env::set_var("PTS_UNIT_SECRET", "ga4-secret");
        let yaml = r#"
minimization:
  pseudonymize_salt: "${PTS_UNIT_SALT}"
destinations:
  - name: g
    type: ga4
    purpose: analytics
    ga4:
      measurement_id: "G-1"
      api_secret: "${PTS_UNIT_SECRET}"
      host: "${PTS_UNIT_UNSET_HOST:-https://www.google-analytics.com}"
"#;
        let cfg = Config::from_yaml(yaml).expect("substituted config loads");
        assert_eq!(
            cfg.minimization.pseudonymize_salt,
            "salt-from-env-0123456789"
        );
        assert_eq!(
            cfg.destinations[0].ga4.as_ref().unwrap().api_secret,
            "ga4-secret"
        );
        assert_eq!(
            cfg.destinations[0].ga4.as_ref().unwrap().host,
            "https://www.google-analytics.com"
        );
        assert!(cfg
            .env_paths
            .contains(&"destinations[0].ga4.api_secret".to_string()));
        assert!(cfg
            .env_paths
            .contains(&"minimization.pseudonymize_salt".to_string()));
        // The fingerprint is over the unsubstituted text.
        assert_eq!(cfg.fingerprint, crate::policy::fingerprint(&[yaml]));
    }

    #[test]
    fn missing_env_reference_fails_load() {
        let err = Config::from_yaml(
            "minimization:\n  pseudonymize_salt: \"${PTS_UNIT_DEFINITELY_UNSET}\"\n",
        )
        .expect_err("unset variable must fail");
        assert!(err.to_string().contains("PTS_UNIT_DEFINITELY_UNSET"));
        assert!(err.to_string().contains("minimization.pseudonymize_salt"));
    }

    #[test]
    fn dollar_dollar_escapes_a_literal_reference() {
        assert_eq!(expand_env("a$${B}c", "p").unwrap(), "a${B}c");
        assert!(expand_env("${bad-name}", "p").is_err());
        assert!(expand_env("${OPEN", "p").is_err());
    }

    #[test]
    fn policy_block_parses_and_validates() {
        let cfg = Config::from_yaml(
            r#"
minimization:
  pseudonymize_salt: "s-0123456789abcdef"
policy:
  version: "2026-12-13"
  environment: staging
  mode: audit
  inspection:
    rules:
      phone: enforce
      sensitive_key: "off"
    block_on: [pii.card_number]
    exempt_paths: ["properties.support_*"]
"#,
        )
        .unwrap();
        assert_eq!(cfg.policy.mode, crate::policy::PolicyMode::Observe);
        assert_eq!(
            cfg.policy.environment,
            Some(crate::policy::Environment::Staging)
        );
        assert_eq!(
            cfg.policy.inspection.rules.sensitive_key,
            crate::policy::RuleMode::Off
        );
        for bad in [
            "policy:\n  inspection:\n    exempt_paths: [\"*\"]\n",
            "policy:\n  inspection:\n    max_findings: 0\n",
            "policy:\n  version: \"  \"\n",
            "policy:\n  inspection:\n    rules:\n      fax: enforce\n",
        ] {
            let yaml = format!("minimization:\n  pseudonymize_salt: \"s\"\n{bad}");
            assert!(Config::from_yaml(&yaml).is_err(), "{bad}");
        }
    }
}
