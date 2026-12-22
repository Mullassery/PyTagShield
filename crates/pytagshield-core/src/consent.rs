use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, RwLock};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::canonical::{self, ConsentRecord, Context, Outcome, Target};
use crate::config::{ConsentConfig, ConsentMode, DefaultPolicy, DestinationConfig, EventConsent};

/// Where a purpose value came from when resolving consent for an event.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConsentSource {
    Event,
    Stored,
    Default,
}

/// The effective consent decision for one event, covering every purpose
/// declared in configuration.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ConsentSnapshot {
    pub purposes: BTreeMap<String, bool>,
    pub source: ConsentSource,
    /// Canonical mode: the record the event was evaluated against.
    #[serde(skip)]
    pub canonical: Option<CanonicalView>,
}

/// The canonical record held for a subject when an event was processed,
/// plus any per-purpose limits the event itself carried (which can only
/// narrow the record, never widen it).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CanonicalView {
    pub record: Option<Arc<ConsentRecord>>,
    pub stored_at: Option<DateTime<Utc>>,
    pub event_limits: BTreeMap<String, bool>,
}

/// Whether one destination may receive an event, and why not.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Gate {
    pub permitted: bool,
    pub reason: String,
}

fn canonical_policy(cfg: &ConsentConfig) -> canonical::Policy {
    canonical::Policy {
        require_vendor_consent: cfg.require_vendor_consent,
        minimize_for: Vec::new(),
        current_policy_version: cfg.current_policy_version.clone(),
        max_record_age_secs: cfg.max_record_age_secs,
    }
}

/// Canonical decision for one purpose (and vendor), narrowed by the event.
fn canonical_gate(
    view: &CanonicalView,
    purpose: &str,
    vendor: Option<&str>,
    cfg: &ConsentConfig,
    now: DateTime<Utc>,
) -> Gate {
    let target = Target {
        vendor,
        purposes: &[],
    };
    let ctx = Context {
        now,
        fetched_at: view.stored_at,
        latest_known_revision: None,
    };
    let decision = canonical::evaluate(
        view.record.as_deref(),
        purpose,
        vendor.map(|_| &target),
        &canonical_policy(cfg),
        ctx,
    );
    if !decision.outcome.permits() {
        let kind = match decision.outcome {
            Outcome::Deny => "consent_denied",
            Outcome::RequireRevalidation => "consent_revalidation",
            _ => "consent_unknown",
        };
        return Gate {
            permitted: false,
            reason: format!("{kind}:{purpose}:{}", decision.reason),
        };
    }
    if view.event_limits.get(purpose) == Some(&false) {
        return Gate {
            permitted: false,
            reason: format!("consent_denied:{purpose}:event_denied"),
        };
    }
    Gate {
        permitted: true,
        reason: decision.reason.to_string(),
    }
}

impl ConsentSnapshot {
    /// Whether dispatch to a destination with the given purpose requirement
    /// is permitted. Destinations without a purpose are always permitted
    /// (they are assumed functional).
    pub fn allows(&self, purpose: Option<&str>) -> bool {
        match purpose {
            None => true,
            Some(p) => self.purposes.get(p).copied().unwrap_or(false),
        }
    }

    /// True when at least one purpose is granted. Used to gate enrichment
    /// transformations.
    pub fn any_granted(&self) -> bool {
        self.purposes.values().any(|v| *v)
    }

    /// Whether `dest` may receive this event. Destinations without a purpose
    /// are always permitted (they are assumed functional).
    pub fn gate(&self, dest: &DestinationConfig, cfg: &ConsentConfig, now: DateTime<Utc>) -> Gate {
        let Some(purpose) = dest.purpose.as_deref() else {
            return Gate {
                permitted: true,
                reason: "no_purpose".into(),
            };
        };
        match &self.canonical {
            Some(view) => canonical_gate(view, purpose, dest.vendor.as_deref(), cfg, now),
            None if self.allows(Some(purpose)) => Gate {
                permitted: true,
                reason: "granted".into(),
            },
            None => Gate {
                permitted: false,
                reason: format!("consent_denied:{purpose}"),
            },
        }
    }

    /// Only the purposes that are granted (used for outbound disclosure).
    pub fn granted(&self) -> BTreeMap<String, bool> {
        self.purposes
            .iter()
            .filter(|(_, v)| **v)
            .map(|(k, v)| (k.clone(), *v))
            .collect()
    }
}

/// Resolve consent for an event (legacy mode).
///
/// Stored consent (from `POST /api/v1/consent`) is the reference. A value the
/// event carries can narrow it (a `false` withdraws the purpose for this
/// event) but can never grant a purpose that stored consent denies: the
/// browser is not trusted to widen consent. When nothing is stored, the
/// event's values apply, then the configured default.
pub fn resolve(
    event_consent: Option<&BTreeMap<String, bool>>,
    stored: Option<&BTreeMap<String, bool>>,
    cfg: &ConsentConfig,
) -> ConsentSnapshot {
    let default = match cfg.default_policy {
        DefaultPolicy::Deny => false,
        DefaultPolicy::Allow => true,
    };

    let mut purposes = BTreeMap::new();
    let mut source = ConsentSource::Default;
    for purpose in &cfg.purposes {
        let from_event = event_consent.and_then(|c| c.get(purpose)).copied();
        let from_store = stored.and_then(|c| c.get(purpose)).copied();
        let value = match (from_store, from_event) {
            (Some(stored), Some(event)) => {
                if stored && !event {
                    source = ConsentSource::Event;
                } else if source != ConsentSource::Event {
                    source = ConsentSource::Stored;
                }
                stored && event
            }
            (Some(stored), None) => {
                if source != ConsentSource::Event {
                    source = ConsentSource::Stored;
                }
                stored
            }
            // `narrow_only`: an event may withdraw but never grant.
            (None, Some(false)) => {
                source = ConsentSource::Event;
                false
            }
            (None, Some(true)) if cfg.event_consent == EventConsent::NarrowOnly => default,
            (None, Some(event)) => {
                source = ConsentSource::Event;
                event
            }
            (None, None) => default,
        };
        purposes.insert(purpose.clone(), value);
    }
    ConsentSnapshot {
        purposes,
        source,
        canonical: None,
    }
}

/// Resolve consent for an event in canonical mode. `purposes` reports, per
/// configured purpose, whether the record grants it (before vendor checks);
/// per-destination decisions come from [`ConsentSnapshot::gate`].
pub fn resolve_canonical(
    event_consent: Option<&BTreeMap<String, bool>>,
    held: Option<(Arc<ConsentRecord>, DateTime<Utc>)>,
    cfg: &ConsentConfig,
    now: DateTime<Utc>,
) -> ConsentSnapshot {
    let (record, stored_at) = match held {
        Some((record, at)) => (Some(record), Some(at)),
        None => (None, None),
    };
    let view = CanonicalView {
        record,
        stored_at,
        event_limits: event_consent.cloned().unwrap_or_default(),
    };
    let purposes = cfg
        .purposes
        .iter()
        .map(|p| {
            (
                p.clone(),
                canonical_gate(&view, p, None, cfg, now).permitted,
            )
        })
        .collect();
    ConsentSnapshot {
        purposes,
        source: if view.record.is_some() {
            ConsentSource::Stored
        } else {
            ConsentSource::Default
        },
        canonical: Some(view),
    }
}

struct StoredConsent {
    purposes: BTreeMap<String, bool>,
    updated_at: DateTime<Utc>,
}

struct StoredRecord {
    record: Arc<ConsentRecord>,
    stored_at: DateTime<Utc>,
}

/// Result of storing a canonical record.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RecordWrite {
    Applied,
    /// The same revision with the same content: nothing changed.
    Duplicate,
    /// Older than (or conflicting with) the held revision; rejected.
    Stale,
}

/// Bounded in-memory consent store.
///
/// Entries are keyed by a keyed hash of the distinct id (the key is random
/// per process), so the store holds no raw identifiers. Capacity is bounded
/// and the oldest entries are evicted first. Legacy purpose maps expire after
/// `store_ttl_secs`; canonical records are kept until replaced or evicted,
/// and an evicted record means "no record" (not delivered).
pub struct ConsentStore {
    inner: RwLock<HashMap<String, StoredConsent>>,
    records: RwLock<HashMap<String, StoredRecord>>,
    key: [u8; 32],
}

impl Default for ConsentStore {
    fn default() -> Self {
        let mut key = [0u8; 32];
        key[..16].copy_from_slice(uuid::Uuid::new_v4().as_bytes());
        key[16..].copy_from_slice(uuid::Uuid::new_v4().as_bytes());
        Self {
            inner: RwLock::new(HashMap::new()),
            records: RwLock::new(HashMap::new()),
            key,
        }
    }
}

impl ConsentStore {
    pub fn new() -> Self {
        Self::default()
    }

    /// Process-local, non-reversible key for a distinct id.
    pub fn subject_key(&self, distinct_id: &str) -> String {
        let mut hasher = Sha256::new();
        hasher.update(self.key);
        hasher.update(b"\x1f");
        hasher.update(distinct_id.as_bytes());
        hex::encode(hasher.finalize())
    }

    /// Store a canonical record for `record.subject_id`, keeping revisions in
    /// order: an older revision, or the same revision with other content, is
    /// rejected as stale.
    pub fn put_record(
        &self,
        record: ConsentRecord,
        now: DateTime<Utc>,
        max_entries: usize,
    ) -> (RecordWrite, i64) {
        let key = self.subject_key(&record.subject_id);
        let mut map = match self.records.write() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        if let Some(held) = map.get(&key) {
            let current = held.record.consent_revision;
            if record.consent_revision < current {
                return (RecordWrite::Stale, current);
            }
            if record.consent_revision == current {
                let same = *held.record == record;
                return (
                    if same {
                        RecordWrite::Duplicate
                    } else {
                        RecordWrite::Stale
                    },
                    current,
                );
            }
        } else {
            while map.len() >= max_entries {
                let oldest = map
                    .iter()
                    .min_by_key(|(_, v)| v.stored_at)
                    .map(|(k, _)| k.clone());
                match oldest {
                    Some(k) => {
                        map.remove(&k);
                    }
                    None => break,
                }
            }
        }
        let revision = record.consent_revision;
        map.insert(
            key,
            StoredRecord {
                record: Arc::new(record),
                stored_at: now,
            },
        );
        (RecordWrite::Applied, revision)
    }

    /// The canonical record held for a distinct id, with when it was stored.
    pub fn record(&self, distinct_id: &str) -> Option<(Arc<ConsentRecord>, DateTime<Utc>)> {
        self.record_by_key(&self.subject_key(distinct_id))
    }

    pub fn record_by_key(&self, key: &str) -> Option<(Arc<ConsentRecord>, DateTime<Utc>)> {
        let map = match self.records.read() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        map.get(key).map(|s| (s.record.clone(), s.stored_at))
    }

    pub fn record_count(&self) -> usize {
        match self.records.read() {
            Ok(g) => g.len(),
            Err(poisoned) => poisoned.into_inner().len(),
        }
    }

    /// Re-check a queued delivery against the consent held *now*. Returns the
    /// reason to suppress it, or `None` to deliver. Withdrawals that arrive
    /// after an event was queued (or between retries) therefore stop it.
    pub fn recheck(
        &self,
        subject_key: &str,
        dest: &DestinationConfig,
        snapshot: &ConsentSnapshot,
        cfg: &ConsentConfig,
        now: DateTime<Utc>,
    ) -> Option<String> {
        let purpose = dest.purpose.as_deref()?;
        match (cfg.mode, &snapshot.canonical) {
            (ConsentMode::Canonical, Some(view)) => {
                let current = CanonicalView {
                    record: None,
                    stored_at: None,
                    event_limits: view.event_limits.clone(),
                };
                let current = match self.record_by_key(subject_key) {
                    Some((record, at)) => CanonicalView {
                        record: Some(record),
                        stored_at: Some(at),
                        ..current
                    },
                    None => current,
                };
                let gate = canonical_gate(&current, purpose, dest.vendor.as_deref(), cfg, now);
                (!gate.permitted).then_some(gate.reason)
            }
            _ => {
                let map = match self.inner.read() {
                    Ok(g) => g,
                    Err(poisoned) => poisoned.into_inner(),
                };
                let entry = map.get(subject_key)?;
                if now.signed_duration_since(entry.updated_at).num_seconds()
                    >= cfg.store_ttl_secs as i64
                {
                    return None;
                }
                (entry.purposes.get(purpose) == Some(&false))
                    .then(|| format!("consent_withdrawn:{purpose}"))
            }
        }
    }

    /// Insert or replace consent. Returns the number of entries evicted to
    /// stay within `max_entries`.
    pub fn set(
        &self,
        distinct_id: &str,
        purposes: BTreeMap<String, bool>,
        now: DateTime<Utc>,
        ttl_secs: u64,
        max_entries: usize,
    ) -> usize {
        let key = self.subject_key(distinct_id);
        let mut map = match self.inner.write() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        let mut evicted = 0;
        map.retain(|_, v| now.signed_duration_since(v.updated_at).num_seconds() < ttl_secs as i64);
        if map.len() >= max_entries && !map.contains_key(&key) {
            // Evict oldest first until there is room for the new entry.
            while map.len() >= max_entries {
                let oldest = map
                    .iter()
                    .min_by_key(|(_, v)| v.updated_at)
                    .map(|(k, _)| k.clone());
                match oldest {
                    Some(k) => {
                        map.remove(&k);
                        evicted += 1;
                    }
                    None => break,
                }
            }
        }
        map.insert(
            key,
            StoredConsent {
                purposes,
                updated_at: now,
            },
        );
        evicted
    }

    /// Look up consent, ignoring expired entries.
    pub fn get(
        &self,
        distinct_id: &str,
        now: DateTime<Utc>,
        ttl_secs: u64,
    ) -> Option<BTreeMap<String, bool>> {
        let map = match self.inner.read() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        let entry = map.get(&self.subject_key(distinct_id))?;
        if now.signed_duration_since(entry.updated_at).num_seconds() >= ttl_secs as i64 {
            return None;
        }
        Some(entry.purposes.clone())
    }

    pub fn len(&self) -> usize {
        match self.inner.read() {
            Ok(g) => g.len(),
            Err(poisoned) => poisoned.into_inner().len(),
        }
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Duration;

    fn cfg() -> ConsentConfig {
        ConsentConfig::default()
    }

    fn map(pairs: &[(&str, bool)]) -> BTreeMap<String, bool> {
        pairs.iter().map(|(k, v)| (k.to_string(), *v)).collect()
    }

    #[test]
    fn defaults_to_deny() {
        let snap = resolve(None, None, &cfg());
        assert_eq!(snap.source, ConsentSource::Default);
        assert!(!snap.allows(Some("analytics")));
        assert!(!snap.any_granted());
        // Destinations without a purpose requirement are always allowed.
        assert!(snap.allows(None));
    }

    #[test]
    fn event_cannot_widen_stored_denial() {
        // The browser says "granted"; the stored (server-side) decision says
        // "denied". The stored denial wins.
        let stored = map(&[("analytics", false), ("advertising", false)]);
        let event = map(&[("analytics", true), ("advertising", true)]);
        let snap = resolve(Some(&event), Some(&stored), &cfg());
        assert_eq!(snap.source, ConsentSource::Stored);
        assert!(!snap.allows(Some("analytics")));
        assert!(!snap.allows(Some("advertising")));
    }

    #[test]
    fn event_consent_narrows_stored() {
        let stored = map(&[("analytics", true), ("advertising", true)]);
        let event = map(&[("analytics", false)]);
        let snap = resolve(Some(&event), Some(&stored), &cfg());
        assert_eq!(snap.source, ConsentSource::Event);
        assert!(!snap.allows(Some("analytics")));
        assert!(snap.allows(Some("advertising")));
    }

    #[test]
    fn stored_used_when_event_silent() {
        let stored = map(&[("analytics", true)]);
        let snap = resolve(None, Some(&stored), &cfg());
        assert_eq!(snap.source, ConsentSource::Stored);
        assert!(snap.allows(Some("analytics")));
        assert!(!snap.allows(Some("advertising")));
    }

    #[test]
    fn allow_policy_applies_to_missing_purposes() {
        let mut c = cfg();
        c.default_policy = DefaultPolicy::Allow;
        let snap = resolve(None, None, &c);
        assert!(snap.allows(Some("advertising")));
        assert!(snap.any_granted());
    }

    #[test]
    fn granted_only_contains_true_values() {
        let event = map(&[("analytics", true), ("advertising", false)]);
        let snap = resolve(Some(&event), None, &cfg());
        let granted = snap.granted();
        assert!(granted.contains_key("analytics"));
        assert!(!granted.contains_key("advertising"));
    }

    #[test]
    fn store_roundtrip_and_ttl() {
        let store = ConsentStore::new();
        let now = Utc::now();
        store.set("u1", map(&[("analytics", true)]), now, 3600, 100);
        assert_eq!(
            store.get("u1", now + Duration::seconds(60), 3600),
            Some(map(&[("analytics", true)]))
        );
        assert_eq!(store.get("u1", now + Duration::seconds(3601), 3600), None);
        assert_eq!(store.get("u2", now, 3600), None);
    }

    #[test]
    fn store_evicts_oldest_beyond_capacity() {
        let store = ConsentStore::new();
        let now = Utc::now();
        for i in 0..10 {
            let t = now + Duration::seconds(i);
            store.set(&format!("u{i}"), map(&[("analytics", true)]), t, 3600, 5);
        }
        assert_eq!(store.len(), 5);
        // The five newest entries survive.
        assert!(store.get("u9", now + Duration::seconds(60), 3600).is_some());
        assert!(store.get("u0", now + Duration::seconds(60), 3600).is_none());
    }

    fn record(
        subject: &str,
        revision: i64,
        status: &str,
        purposes: &str,
        vendors: &str,
    ) -> ConsentRecord {
        let withdrawn = if status == "withdrawn" {
            r#","withdrawn_at":"2026-01-02T00:00:00Z""#
        } else {
            ""
        };
        let raw = format!(
            r#"{{"schema":"consent.v1","consent_id":"c1","subject_id":"{subject}","source":"cmp",
            "policy_version":"2026.1","consent_revision":{revision},"jurisdiction":"IN",
            "status":"{status}","purposes":{purposes},"vendors":{vendors},
            "collected_at":"2026-01-01T00:00:00Z","effective_at":"2026-01-01T00:00:00Z"{withdrawn}}}"#
        );
        canonical::parse_record(&serde_json::from_str(&raw).unwrap()).unwrap()
    }

    fn canonical_cfg() -> ConsentConfig {
        ConsentConfig {
            mode: ConsentMode::Canonical,
            ..ConsentConfig::default()
        }
    }

    fn dest(purpose: &str, vendor: Option<&str>) -> DestinationConfig {
        serde_json::from_value(serde_json::json!({
            "name": "d", "type": "log", "purpose": purpose, "vendor": vendor
        }))
        .unwrap()
    }

    #[test]
    fn subject_keys_are_keyed_hashes() {
        let a = ConsentStore::new();
        let b = ConsentStore::new();
        assert_eq!(a.subject_key("u1"), a.subject_key("u1"));
        assert_ne!(a.subject_key("u1"), a.subject_key("u2"));
        // A different process key gives a different key: not a plain hash.
        assert_ne!(a.subject_key("u1"), b.subject_key("u1"));
        assert!(!a.subject_key("u1").contains("u1"));
    }

    #[test]
    fn records_keep_revision_order() {
        let store = ConsentStore::new();
        let now = Utc::now();
        let r2 = record("u1", 2, "active", r#"{"analytics":"granted"}"#, "{}");
        assert_eq!(
            store.put_record(r2.clone(), now, 10),
            (RecordWrite::Applied, 2)
        );
        assert_eq!(store.put_record(r2, now, 10), (RecordWrite::Duplicate, 2));
        let r1 = record("u1", 1, "active", r#"{"analytics":"denied"}"#, "{}");
        assert_eq!(store.put_record(r1, now, 10), (RecordWrite::Stale, 2));
        let conflicting = record("u1", 2, "active", r#"{"analytics":"denied"}"#, "{}");
        assert_eq!(
            store.put_record(conflicting, now, 10),
            (RecordWrite::Stale, 2)
        );
        let r3 = record("u1", 3, "withdrawn", r#"{"analytics":"granted"}"#, "{}");
        assert_eq!(store.put_record(r3, now, 10), (RecordWrite::Applied, 3));
        assert_eq!(store.record("u1").unwrap().0.consent_revision, 3);
    }

    #[test]
    fn record_store_is_bounded() {
        let store = ConsentStore::new();
        let now = Utc::now();
        for i in 0..6 {
            let r = record(
                &format!("u{i}"),
                1,
                "active",
                r#"{"analytics":"granted"}"#,
                "{}",
            );
            store.put_record(r, now + Duration::seconds(i), 3);
        }
        assert_eq!(store.record_count(), 3);
        assert!(store.record("u0").is_none());
        assert!(store.record("u5").is_some());
    }

    #[test]
    fn canonical_gate_checks_purpose_and_vendor() {
        let c = canonical_cfg();
        let now = Utc::now();
        let r = Arc::new(record(
            "u1",
            1,
            "active",
            r#"{"analytics":"granted","advertising":"granted"}"#,
            r#"{"google":"granted","meta":"denied"}"#,
        ));
        let snap = resolve_canonical(None, Some((r, now)), &c, now);
        assert!(
            snap.gate(&dest("analytics", Some("google")), &c, now)
                .permitted
        );
        let meta = snap.gate(&dest("advertising", Some("meta")), &c, now);
        assert!(!meta.permitted);
        assert_eq!(meta.reason, "consent_denied:advertising:vendor_denied");
        let unknown_vendor = snap.gate(&dest("analytics", Some("tiktok")), &c, now);
        assert_eq!(
            unknown_vendor.reason,
            "consent_unknown:analytics:vendor_not_collected"
        );
    }

    #[test]
    fn canonical_without_record_is_unknown_even_if_event_grants() {
        let c = canonical_cfg();
        let now = Utc::now();
        let event = map(&[("analytics", true)]);
        let snap = resolve_canonical(Some(&event), None, &c, now);
        let gate = snap.gate(&dest("analytics", None), &c, now);
        assert!(!gate.permitted);
        assert_eq!(gate.reason, "consent_unknown:analytics:no_record");
    }

    #[test]
    fn canonical_event_can_only_narrow() {
        let c = canonical_cfg();
        let now = Utc::now();
        let r = Arc::new(record(
            "u1",
            1,
            "active",
            r#"{"analytics":"granted"}"#,
            "{}",
        ));
        let event = map(&[("analytics", false)]);
        let snap = resolve_canonical(Some(&event), Some((r, now)), &c, now);
        let gate = snap.gate(&dest("analytics", None), &c, now);
        assert_eq!(gate.reason, "consent_denied:analytics:event_denied");
    }

    #[test]
    fn recheck_sees_withdrawal_after_queueing() {
        let c = canonical_cfg();
        let store = ConsentStore::new();
        let now = Utc::now();
        store.put_record(
            record("u1", 1, "active", r#"{"analytics":"granted"}"#, "{}"),
            now,
            10,
        );
        let snap = resolve_canonical(None, store.record("u1"), &c, now);
        let key = store.subject_key("u1");
        let d = dest("analytics", None);
        assert_eq!(store.recheck(&key, &d, &snap, &c, now), None);
        store.put_record(
            record("u1", 2, "withdrawn", r#"{"analytics":"granted"}"#, "{}"),
            now,
            10,
        );
        assert_eq!(
            store.recheck(&key, &d, &snap, &c, now).as_deref(),
            Some("consent_denied:analytics:withdrawn")
        );
    }

    #[test]
    fn legacy_recheck_sees_stored_withdrawal() {
        let c = cfg();
        let store = ConsentStore::new();
        let now = Utc::now();
        let event = map(&[("analytics", true)]);
        let snap = resolve(Some(&event), None, &c);
        let key = store.subject_key("u1");
        let d = dest("analytics", None);
        assert_eq!(store.recheck(&key, &d, &snap, &c, now), None);
        store.set("u1", map(&[("analytics", false)]), now, 3600, 10);
        assert_eq!(
            store.recheck(&key, &d, &snap, &c, now).as_deref(),
            Some("consent_withdrawn:analytics")
        );
    }

    #[test]
    fn narrow_only_event_consent_withdraws_but_never_grants() {
        let cfg = ConsentConfig {
            event_consent: crate::config::EventConsent::NarrowOnly,
            ..ConsentConfig::default()
        };
        let event: BTreeMap<String, bool> = [
            ("analytics".to_string(), true),
            ("advertising".to_string(), false),
        ]
        .into_iter()
        .collect();
        let snap = resolve(Some(&event), None, &cfg);
        assert!(!snap.purposes["analytics"], "event cannot grant");
        assert!(!snap.purposes["advertising"]);

        // Stored consent still grants; the event narrows it.
        let stored: BTreeMap<String, bool> = [
            ("analytics".to_string(), true),
            ("advertising".to_string(), true),
        ]
        .into_iter()
        .collect();
        let snap = resolve(Some(&event), Some(&stored), &cfg);
        assert!(snap.purposes["analytics"]);
        assert!(!snap.purposes["advertising"]);

        // Default allow still applies for purposes the event only grants.
        let allow = ConsentConfig {
            default_policy: DefaultPolicy::Allow,
            ..cfg
        };
        let snap = resolve(Some(&event), None, &allow);
        assert!(snap.purposes["analytics"]);
        assert!(!snap.purposes["advertising"]);
    }
}
