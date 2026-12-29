//! Erasure check at collection: events from people erased through PyDSR
//! are dropped before consent, transforms or routing.
//!
//! PyDSR keeps tombstones as `HMAC-SHA256(key, "<kind>:<normalised value>")`
//! (lowercase hex), so the registry holds no identifiers. PyTagShield reads
//! the JSON export (`pydsr tombstones --erasure <db> > erased.json`) and
//! re-reads it when the file changes. Each event's fingerprints are computed
//! once, from the raw identifiers, and travel with its delivery tasks, so a
//! person erased while their event waits in a queue or between retries is
//! suppressed at delivery too, without the raw identifier being kept.

use std::collections::{BTreeMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::RwLock;
use std::time::{Duration, Instant, SystemTime};

use hmac::{Hmac, Mac};
use serde_json::Value;
use sha2::Sha256;

use crate::config::ErasureConfig;
use crate::error::PipelineError;
use crate::event::Event;

const DEFAULT_KEY_ENV: &str = "PYDSR_ERASURE_KEY";

/// Same normalisation as `pydsr.erasure.normalise`.
pub fn normalise(kind: &str, value: &str) -> String {
    let v = value.trim();
    match kind {
        "email" => v.to_lowercase(),
        "phone" => {
            let digits: String = v.chars().filter(|c| c.is_ascii_digit()).collect();
            if v.starts_with('+') {
                format!("+{digits}")
            } else {
                digits
            }
        }
        _ => v.to_string(),
    }
}

/// `HMAC-SHA256(key, "<kind>:<normalised value>")`, lowercase hex.
pub fn fingerprint(key: &[u8], kind: &str, value: &str) -> String {
    let mut mac = Hmac::<Sha256>::new_from_slice(key).expect("HMAC accepts any key length");
    mac.update(format!("{kind}:{}", normalise(kind, value)).as_bytes());
    hex::encode(mac.finalize().into_bytes())
}

/// Read a PyDSR JSON export: `["<hex>", ...]` or `[{"fingerprint": ...}, ...]`.
pub fn load_registry(path: &Path) -> Result<HashSet<String>, String> {
    let text = std::fs::read_to_string(path)
        .map_err(|e| format!("erasure registry {}: {e}", path.display()))?;
    let value: Value = serde_json::from_str(&text)
        .map_err(|e| format!("erasure registry {}: {e}", path.display()))?;
    let items = value
        .as_array()
        .ok_or("erasure registry must be a JSON list")?;
    items
        .iter()
        .map(|item| match item {
            Value::String(s) => Ok(s.to_lowercase()),
            Value::Object(o) => o
                .get("fingerprint")
                .and_then(Value::as_str)
                .map(str::to_lowercase)
                .ok_or_else(|| "erasure registry entry without fingerprint".to_string()),
            _ => Err("erasure registry entries must be strings or objects".to_string()),
        })
        .collect()
}

struct Loaded {
    fingerprints: HashSet<String>,
    modified: Option<Version>,
    checked: Instant,
}

/// Loaded tombstones plus which event fields carry which identifier kinds.
pub struct ErasureGate {
    key: Vec<u8>,
    identifiers: BTreeMap<String, String>,
    registry: Option<PathBuf>,
    reload_every: Duration,
    state: RwLock<Loaded>,
}

impl std::fmt::Debug for ErasureGate {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ErasureGate")
            .field("tombstones", &self.tombstones())
            .field("identifiers", &self.identifiers)
            .finish_non_exhaustive()
    }
}

/// Modification time and size: on a coarse clock, two exports can share a time.
type Version = (SystemTime, u64);

fn modified(path: &Path) -> Option<Version> {
    let meta = std::fs::metadata(path).ok()?;
    Some((meta.modified().ok()?, meta.len()))
}

impl ErasureGate {
    /// Build from configuration. The key comes from the environment
    /// variable the configuration names, never from the file. A missing
    /// key or unreadable registry fails startup.
    pub fn from_config(config: &ErasureConfig) -> Result<Self, PipelineError> {
        let env = config.key_env.as_deref().unwrap_or(DEFAULT_KEY_ENV);
        let key = std::env::var(env).map_err(|_| {
            PipelineError::Config(format!("erasure.registry is set but ${env} is not"))
        })?;
        let fingerprints = load_registry(&config.registry).map_err(PipelineError::Config)?;
        let mut gate = Self::new(key.into_bytes(), config.identifiers.clone(), fingerprints)?;
        gate.state.get_mut().expect("fresh lock").modified = modified(&config.registry);
        gate.registry = Some(config.registry.clone());
        gate.reload_every = Duration::from_secs(config.reload_secs);
        Ok(gate)
    }

    /// A fixed set of tombstones (no registry file, no reloads).
    pub fn new(
        key: Vec<u8>,
        identifiers: BTreeMap<String, String>,
        fingerprints: HashSet<String>,
    ) -> Result<Self, PipelineError> {
        if key.len() < 16 {
            return Err(PipelineError::Config(
                "the erasure key must be at least 16 bytes".into(),
            ));
        }
        if identifiers.is_empty() {
            return Err(PipelineError::Config(
                "erasure.identifiers must name at least one field".into(),
            ));
        }
        Ok(Self {
            key,
            identifiers,
            registry: None,
            reload_every: Duration::from_secs(30),
            state: RwLock::new(Loaded {
                fingerprints,
                modified: None,
                checked: Instant::now(),
            }),
        })
    }

    pub fn tombstones(&self) -> usize {
        self.state.read().map(|s| s.fingerprints.len()).unwrap_or(0)
    }

    /// Fingerprints of the identifiers this event carries. Computed before
    /// minimization, from the raw values, which are not kept.
    pub fn prints(&self, event: &Event) -> Vec<String> {
        self.identifiers
            .iter()
            .filter_map(|(kind, field)| {
                let value = if field == "distinct_id" {
                    Some(event.distinct_id.clone())
                } else {
                    let name = field.strip_prefix("properties.")?;
                    match event.properties.get(name)? {
                        Value::String(s) => Some(s.clone()),
                        Value::Number(n) => Some(n.to_string()),
                        _ => None,
                    }
                }?;
                if value.trim().is_empty() {
                    return None;
                }
                Some(fingerprint(&self.key, kind, &value))
            })
            .collect()
    }

    /// Whether any of these fingerprints is tombstoned. Re-reads the
    /// registry first when it changed and the reload interval has passed.
    pub fn any_erased(&self, prints: &[String]) -> bool {
        if prints.is_empty() {
            return false;
        }
        self.refresh(self.reload_every);
        let state = match self.state.read() {
            Ok(s) => s,
            Err(poisoned) => poisoned.into_inner(),
        };
        prints.iter().any(|p| state.fingerprints.contains(p))
    }

    /// How many of these fingerprints are not on the loaded list, after
    /// reading the file again if it changed. Zero means that events of the
    /// person are dropped from now on.
    pub fn missing(&self, prints: &[String]) -> usize {
        self.refresh(Duration::ZERO);
        let state = match self.state.read() {
            Ok(s) => s,
            Err(poisoned) => poisoned.into_inner(),
        };
        prints
            .iter()
            .filter(|p| !state.fingerprints.contains(&p.to_lowercase()))
            .count()
    }

    /// The kinds of identifier looked for in events, e.g. `email`.
    pub fn kinds(&self) -> impl Iterator<Item = &str> {
        self.identifiers.keys().map(String::as_str)
    }

    fn refresh(&self, max_age: Duration) {
        let Some(path) = &self.registry else { return };
        {
            let state = match self.state.read() {
                Ok(s) => s,
                Err(poisoned) => poisoned.into_inner(),
            };
            if state.checked.elapsed() < max_age {
                return;
            }
        }
        let mut state = match self.state.write() {
            Ok(s) => s,
            Err(poisoned) => poisoned.into_inner(),
        };
        if state.checked.elapsed() < max_age {
            return;
        }
        state.checked = Instant::now();
        let now = modified(path);
        if now.is_some() && now == state.modified {
            return;
        }
        match load_registry(path) {
            Ok(fingerprints) => {
                tracing::info!(tombstones = fingerprints.len(), "erasure registry reloaded");
                state.fingerprints = fingerprints;
                state.modified = now;
            }
            // Keep the last good set: an unreadable file must not lift
            // tombstones that were already loaded.
            Err(error) => tracing::warn!(%error, "erasure registry reload failed"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: &[u8] = b"0123456789abcdef-test-key";
    /// pydsr.fingerprint(KEY, "email", "ada@example.com"), the same vector
    /// PyReverseETL checks.
    const PYDSR_ADA: &str = "602fd9a720348b3924ef6299aa061afd1abdac5ac6076828fbca8b39f37e9da6";

    fn event(distinct: &str, email: Option<&str>) -> Event {
        let mut raw = serde_json::json!({"event": "page_view", "distinct_id": distinct});
        if let Some(e) = email {
            raw["properties"] = serde_json::json!({"email": e});
        }
        Event::parse(&raw, &Default::default(), chrono::Utc::now()).expect("valid event")
    }

    fn gate(prints: &[String]) -> ErasureGate {
        ErasureGate::new(
            KEY.to_vec(),
            BTreeMap::from([
                ("subject_id".to_string(), "distinct_id".to_string()),
                ("email".to_string(), "properties.email".to_string()),
            ]),
            prints.iter().cloned().collect(),
        )
        .unwrap()
    }

    #[test]
    fn matches_pydsr_fingerprints() {
        assert_eq!(fingerprint(KEY, "email", " Ada@Example.com "), PYDSR_ADA);
        assert_eq!(normalise("phone", " +44 (20) 7946-0000"), "+442079460000");
    }

    #[test]
    fn erased_by_distinct_id_or_email() {
        let g = gate(&[PYDSR_ADA.to_string(), fingerprint(KEY, "subject_id", "u-9")]);
        assert!(g.any_erased(&g.prints(&event("u-1", Some("ADA@example.com")))));
        assert!(g.any_erased(&g.prints(&event("u-9", None))));
        assert!(!g.any_erased(&g.prints(&event("u-2", Some("bob@example.com")))));
    }

    #[test]
    fn registry_reloads_when_the_file_changes() {
        let dir = std::env::temp_dir().join(format!("pts-erasure-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("erased.json");
        std::fs::write(&path, "[]").unwrap();
        let mut g = gate(&[]);
        g.registry = Some(path.clone());
        g.reload_every = Duration::ZERO;
        let prints = g.prints(&event("u-1", Some("ada@example.com")));
        assert!(!g.any_erased(&prints));
        // Make sure the modification time moves even on coarse clocks.
        std::thread::sleep(Duration::from_millis(20));
        std::fs::write(&path, format!("[{{\"fingerprint\": \"{PYDSR_ADA}\"}}]")).unwrap();
        let later = SystemTime::now() + Duration::from_secs(2);
        let file = std::fs::File::options().write(true).open(&path).unwrap();
        file.set_modified(later).unwrap();
        assert!(g.any_erased(&prints));
        // A broken file keeps the last good set.
        std::fs::write(&path, "not json").unwrap();
        file.set_modified(later + Duration::from_secs(2)).unwrap();
        assert!(g.any_erased(&prints));
        std::fs::write(&path, "[]").unwrap();
    }

    #[test]
    fn confirming_reads_a_changed_list_at_once() {
        let dir = std::env::temp_dir().join(format!("pts-confirm-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("erased.json");
        std::fs::write(&path, "[]").unwrap();
        let mut g = gate(&[]);
        g.registry = Some(path.clone());
        g.reload_every = Duration::from_secs(3600);
        let asked = [PYDSR_ADA.to_string(), "00".to_string()];
        assert_eq!(g.missing(&asked), 2);
        std::fs::write(&path, format!("[\"{PYDSR_ADA}\"]")).unwrap();
        assert_eq!(g.missing(&asked), 1);
        // What was confirmed is what the gate uses, without waiting an hour.
        assert!(g.any_erased(&asked[..1]));
        std::fs::write(&path, "not json").unwrap();
        assert_eq!(g.missing(&asked[..1]), 0, "the last good list stays");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn rejects_short_keys_and_empty_identifiers() {
        assert!(ErasureGate::new(
            b"short".to_vec(),
            BTreeMap::from([("email".into(), "properties.email".into())]),
            HashSet::new()
        )
        .is_err());
        assert!(ErasureGate::new(KEY.to_vec(), BTreeMap::new(), HashSet::new()).is_err());
    }
}
