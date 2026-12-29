//! Application state, routing and bootstrap for the PyTagShield server.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use axum::extract::DefaultBodyLimit;
use axum::middleware;
use axum::routing::{get, post};
use axum::Router;
use chrono::Utc;
use tokio::sync::mpsc;
use tower::limit::ConcurrencyLimitLayer;

use pytagshield_core::{Config, ConsentStore, DeliveryLog, DeliveryTask, Metrics, Pipeline};

use crate::handlers;

/// Shared, immutable-after-startup server state.
pub struct AppState {
    pub config: Arc<Config>,
    pub pipeline: Arc<Pipeline>,
    pub metrics: Arc<Metrics>,
    pub delivery_log: Arc<DeliveryLog>,
    /// Bounded per-destination ingress queues (enabled destinations only).
    pub queues: HashMap<String, mpsc::Sender<DeliveryTask>>,
    pub started_at: chrono::DateTime<Utc>,
}

impl AppState {
    pub fn uptime_secs(&self) -> i64 {
        Utc::now()
            .signed_duration_since(self.started_at)
            .num_seconds()
    }
}

/// Build state and spawn one delivery worker per enabled destination.
///
/// Must run inside a Tokio runtime (the delivery workers are spawned onto
/// the current runtime).
#[cfg(test)]
pub fn build_state(config: Config) -> Arc<AppState> {
    try_build_state(config).expect("pytagshield state")
}

/// Like [`build_state`], but reports a missing erasure key or an
/// unreadable erasure registry instead of panicking.
pub fn try_build_state(config: Config) -> Result<Arc<AppState>, pytagshield_core::PipelineError> {
    let config = Arc::new(config);
    let metrics = Arc::new(Metrics::default());
    let consent_store = Arc::new(ConsentStore::new());
    let delivery_log = Arc::new(DeliveryLog::new(config.delivery.log_capacity));
    let pipeline = Arc::new(Pipeline::try_new(
        config.clone(),
        consent_store.clone(),
        metrics.clone(),
    )?);
    let recheck = pytagshield_core::delivery::ConsentRecheck {
        store: consent_store,
        config: config.consent.clone(),
        erasure: pipeline.erasure().cloned(),
    };

    let http = reqwest::Client::builder()
        .timeout(Duration::from_secs(config.delivery.http_timeout_secs))
        .connect_timeout(Duration::from_secs(3))
        .build()
        .expect("reqwest client");

    let mut queues = HashMap::new();
    for dest in &config.destinations {
        if !dest.enabled {
            continue;
        }
        let capacity = dest.effective_queue_capacity(&config.delivery);
        let (tx, rx) = mpsc::channel(capacity);
        queues.insert(dest.name.clone(), tx);
        tokio::spawn(pytagshield_core::delivery::run_delivery_worker_checked(
            dest.clone(),
            config.delivery.clone(),
            http.clone(),
            metrics.clone(),
            delivery_log.clone(),
            rx,
            Some(recheck.clone()),
        ));
    }

    tracing::info!(
        destinations = queues.len(),
        routes = config.routes.len(),
        listen = %config.server.listen,
        "pytagshield state built"
    );

    Ok(Arc::new(AppState {
        config,
        pipeline,
        metrics,
        delivery_log,
        queues,
        started_at: Utc::now(),
    }))
}

/// Build the HTTP router for a state value.
pub fn build_router(state: Arc<AppState>) -> Router {
    let body_limit = state.config.server.max_body_bytes;
    let concurrency = state.config.server.max_concurrent_requests;

    let authenticated = Router::new()
        .route("/api/v1/event", post(handlers::ingest_event))
        .route("/api/v1/batch", post(handlers::ingest_batch))
        .route("/api/v1/consent", post(handlers::set_consent))
        .route(
            "/api/v1/consent/records",
            post(handlers::put_consent_record),
        )
        .route("/api/v1/erasure/check", post(handlers::check_erasure))
        .route_layer(middleware::from_fn_with_state(
            state.clone(),
            handlers::require_token,
        ));

    Router::new()
        .route("/healthz", get(handlers::healthz))
        .route("/metrics", get(handlers::metrics))
        .route("/api/v1/consent/{distinct_id}", get(handlers::get_consent))
        .route("/api/v1/deliveries", get(handlers::deliveries))
        .merge(authenticated)
        .layer(DefaultBodyLimit::max(body_limit))
        .layer(ConcurrencyLimitLayer::new(concurrency))
        .with_state(state)
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use http_body_util::BodyExt;
    use tower::ServiceExt;

    fn config(extra: &str) -> Config {
        Config::from_yaml(&format!(
            "minimization:\n  pseudonymize_salt: \"test-salt\"\n{extra}"
        ))
        .expect("valid test config")
    }

    #[tokio::test]
    async fn healthz_is_public_and_reports_server_state() {
        let app = build_router(build_state(config("")));
        let response = app
            .oneshot(
                Request::builder()
                    .uri("/healthz")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = response.into_body().collect().await.unwrap().to_bytes();
        let value: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(value["status"], "ok");
        assert_eq!(value["destinations_enabled"], 0);
    }

    #[tokio::test]
    async fn erasure_check_says_whether_the_list_is_loaded() {
        const KEY: &str = "0123456789abcdef-test-key";
        std::env::set_var("PTS_TEST_CHECK_KEY", KEY);
        let path = std::env::temp_dir().join(format!("pts-check-{}.json", std::process::id()));
        std::fs::write(&path, "[]").unwrap();
        let app = build_router(build_state(config(&format!(
            "erasure:\n  registry: {}\n  key_env: PTS_TEST_CHECK_KEY\n  reload_secs: 3600\n  identifiers: {{subject_id: distinct_id}}\n",
            path.display()
        ))));
        let print = pytagshield_core::erasure::fingerprint(KEY.as_bytes(), "subject_id", "u1");
        let ask = serde_json::json!({ "fingerprints": [print] }).to_string();
        let event = r#"{"event":"page_view","distinct_id":"u1"}"#;

        let (status, body) = post(&app, "/api/v1/erasure/check", ask.clone()).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            body,
            serde_json::json!({"loaded": false, "missing": 1, "identifiers": ["subject_id"]})
        );
        let (_, body) = post(&app, "/api/v1/event", event.into()).await;
        assert_ne!(body["status"], "suppressed");

        std::fs::write(&path, format!("[{{\"fingerprint\": \"{print}\"}}]")).unwrap();
        let (_, body) = post(&app, "/api/v1/erasure/check", ask).await;
        assert_eq!(body["loaded"], true);
        let (_, body) = post(&app, "/api/v1/event", event.into()).await;
        assert_eq!(body["status"], "suppressed");

        for bad in [r#"{"fingerprints":[]}"#, r#"{"fingerprints":"x"}"#, "{}"] {
            let (status, _) = post(&app, "/api/v1/erasure/check", bad.into()).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{bad}");
        }
        std::fs::remove_file(&path).unwrap();
    }

    #[tokio::test]
    async fn erasure_check_needs_the_token_and_a_configured_list() {
        let ask = r#"{"fingerprints":["00"]}"#;
        let app = build_router(build_state(config("")));
        let (status, _) = post(&app, "/api/v1/erasure/check", ask.into()).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        let app = build_router(build_state(config("ingest:\n  token: \"secret\"\n")));
        let (status, _) = post(&app, "/api/v1/erasure/check", ask.into()).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn ingest_requires_the_configured_bearer_token() {
        let app = build_router(build_state(config("ingest:\n  token: \"secret\"\n")));
        let response = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/event")
                    .header("content-type", "application/json")
                    .body(Body::from(r#"{"event":"page_view","distinct_id":"u1"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn authenticated_ingest_is_accepted() {
        let app = build_router(build_state(config("ingest:\n  token: \"secret\"\n")));
        let response = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/event")
                    .header("content-type", "application/json")
                    .header("authorization", "Bearer secret")
                    .body(Body::from(r#"{"event":"page_view","distinct_id":"u1"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::ACCEPTED);
    }

    const CANONICAL: &str = "consent:
  mode: canonical
  purposes: [analytics, advertising]
destinations:
  - name: ga
    type: log
    purpose: analytics
    vendor: google
  - name: meta
    type: log
    purpose: advertising
    vendor: meta
routes:
  - name: all
    match:
      events: [\"purchase\"]
    destinations: [ga, meta]
";

    fn record(revision: i64, status: &str) -> String {
        let withdrawn = if status == "withdrawn" {
            r#","withdrawn_at":"2026-01-02T00:00:00Z""#
        } else {
            ""
        };
        format!(
            r#"{{"schema":"consent.v1","consent_id":"c1","subject_id":"u1","source":"cmp",
            "policy_version":"2026.1","consent_revision":{revision},"jurisdiction":"IN",
            "status":"{status}","purposes":{{"analytics":"granted","advertising":"granted"}},
            "vendors":{{"google":"granted","meta":"denied"}},
            "collected_at":"2026-01-01T00:00:00Z","effective_at":"2026-01-01T00:00:00Z"{withdrawn}}}"#
        )
    }

    async fn post(app: &Router, uri: &str, body: String) -> (StatusCode, serde_json::Value) {
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(uri)
                    .header("content-type", "application/json")
                    .body(Body::from(body))
                    .unwrap(),
            )
            .await
            .unwrap();
        let status = response.status();
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        (status, serde_json::from_slice(&bytes).unwrap())
    }

    #[tokio::test]
    async fn canonical_records_gate_routing_by_purpose_vendor_and_revision() {
        let app = build_router(build_state(config(CANONICAL)));
        let event = r#"{"event":"purchase","distinct_id":"u1","consent":{"analytics":true,"advertising":true}}"#;

        // No record: the browser's "granted" is not enough.
        let (status, body) = post(&app, "/api/v1/event", event.into()).await;
        assert_eq!(status, StatusCode::ACCEPTED);
        assert_eq!(body["destinations"], serde_json::json!([]));
        assert_eq!(
            body["skipped"][0]["reason"],
            "consent_unknown:analytics:no_record"
        );

        let (status, body) = post(&app, "/api/v1/consent/records", record(2, "active")).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["result"], "applied");

        // Analytics to Google is allowed; advertising to Meta is vendor-denied.
        let (_, body) = post(&app, "/api/v1/event", event.into()).await;
        assert_eq!(body["destinations"], serde_json::json!(["ga"]));
        assert_eq!(
            body["skipped"][0]["reason"],
            "consent_denied:advertising:vendor_denied"
        );

        // An older revision is refused.
        let (status, body) = post(&app, "/api/v1/consent/records", record(1, "active")).await;
        assert_eq!(status, StatusCode::CONFLICT);
        assert_eq!(body["held_revision"], 2);

        // Withdrawal stops everything.
        let (status, _) = post(&app, "/api/v1/consent/records", record(3, "withdrawn")).await;
        assert_eq!(status, StatusCode::OK);
        let (_, body) = post(&app, "/api/v1/event", event.into()).await;
        assert_eq!(body["destinations"], serde_json::json!([]));
        assert_eq!(
            body["skipped"][0]["reason"],
            "consent_denied:analytics:withdrawn"
        );
    }

    #[tokio::test]
    async fn records_endpoint_needs_canonical_mode_and_valid_records() {
        let app = build_router(build_state(config("")));
        let (status, _) = post(&app, "/api/v1/consent/records", record(1, "active")).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);

        let app = build_router(build_state(config(CANONICAL)));
        let (status, body) = post(
            &app,
            "/api/v1/consent/records",
            r#"{"schema":"consent.v2"}"#.into(),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert!(body["message"].as_str().unwrap().contains("consent.v1"));
    }
}
