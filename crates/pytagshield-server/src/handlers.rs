use std::sync::Arc;

use axum::extract::{Path, Query, Request, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde::Deserialize;
use serde_json::{json, Value};

use pytagshield_core::{EventContext, PipelineError, ValidationError};

use crate::app::AppState;

/// Handler-level errors mapped to explicit HTTP responses.
pub enum AppError {
    Validation(ValidationError),
    Unauthorized,
    NotFound(String),
    BadRequest(String),
    Conflict(Value),
    Internal(String),
}

impl IntoResponse for AppError {
    fn into_response(self) -> Response {
        match self {
            AppError::Validation(err) => (
                StatusCode::BAD_REQUEST,
                Json(json!({
                    "error": "validation_failed",
                    "errors": err.errors,
                })),
            )
                .into_response(),
            AppError::Unauthorized => (
                StatusCode::UNAUTHORIZED,
                Json(
                    json!({"error": "unauthorized", "message": "missing or invalid bearer token"}),
                ),
            )
                .into_response(),
            AppError::NotFound(msg) => (
                StatusCode::NOT_FOUND,
                Json(json!({"error": "not_found", "message": msg})),
            )
                .into_response(),
            AppError::BadRequest(msg) => (
                StatusCode::BAD_REQUEST,
                Json(json!({"error": "bad_request", "message": msg})),
            )
                .into_response(),
            AppError::Conflict(body) => (StatusCode::CONFLICT, Json(body)).into_response(),
            AppError::Internal(msg) => (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({"error": "internal", "message": msg})),
            )
                .into_response(),
        }
    }
}

fn internalize<E: std::fmt::Display>(e: E) -> AppError {
    AppError::Internal(e.to_string())
}

/// Optional bearer-token authentication for ingest and consent writes.
pub async fn require_token(
    State(state): State<Arc<AppState>>,
    request: Request,
    next: Next,
) -> Result<Response, AppError> {
    let Some(expected) = state.config.ingest.token.as_deref() else {
        return Ok(next.run(request).await);
    };

    let headers = request.headers();
    let presented = bearer_token(headers).or_else(|| api_key_header(headers));

    match presented {
        Some(token) if constant_time_eq(token.as_bytes(), expected.as_bytes()) => {
            Ok(next.run(request).await)
        }
        _ => {
            pytagshield_core::Metrics::inc(&state.metrics.requests_denied);
            Err(AppError::Unauthorized)
        }
    }
}

fn bearer_token(headers: &HeaderMap) -> Option<String> {
    let value = headers.get(header::AUTHORIZATION)?.to_str().ok()?;
    let token = value.strip_prefix("Bearer ")?;
    Some(token.trim().to_owned())
}

fn api_key_header(headers: &HeaderMap) -> Option<String> {
    let value = headers.get("x-api-key")?.to_str().ok()?;
    Some(value.trim().to_owned())
}

/// Length-independent comparison to avoid leaking token prefixes via timing.
fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        // Still walk the shorter buffer to keep timing flat-ish.
        let mut diff = a.len() ^ b.len();
        for i in 0..a.len().min(b.len()) {
            diff |= (a[i] ^ b[i]) as usize;
        }
        return diff == 0;
    }
    let mut diff = 0u8;
    for i in 0..a.len() {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

/// Transport context derived from proxy headers. The IP is only ever kept
/// when minimization.forward_ip is enabled (cleared later in the pipeline).
fn context_from_headers(headers: &HeaderMap) -> EventContext {
    let ip = headers
        .get("x-forwarded-for")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split(',').next())
        .map(str::trim)
        .filter(|v| !v.is_empty())
        .map(str::to_owned)
        .or_else(|| {
            headers
                .get("x-real-ip")
                .and_then(|v| v.to_str().ok())
                .map(str::trim)
                .filter(|v| !v.is_empty())
                .map(str::to_owned)
        });
    let user_agent = headers
        .get(header::USER_AGENT)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);

    let correlation_id = headers
        .get("x-correlation-id")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|v| !v.is_empty() && v.len() <= 128 && !v.chars().any(char::is_control))
        .map(str::to_owned);

    EventContext {
        ip,
        user_agent,
        correlation_id,
    }
}

fn parse_json(
    result: Result<Json<Value>, axum::extract::rejection::JsonRejection>,
) -> Result<Value, AppError> {
    match result {
        Ok(Json(value)) => Ok(value),
        Err(rejection) => Err(AppError::BadRequest(format!(
            "request body is not valid JSON: {rejection}"
        ))),
    }
}

/// `POST /api/v1/event` — ingest a single event.
pub async fn ingest_event(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    body: Result<Json<Value>, axum::extract::rejection::JsonRejection>,
) -> Result<Response, AppError> {
    let raw = parse_json(body)?;
    let context = context_from_headers(&headers);

    match pytagshield_core::pipeline::process_and_enqueue(
        &state.pipeline,
        &state.queues,
        &raw,
        context,
    ) {
        Ok(outcome) => {
            let status = if outcome.status == "backpressure" {
                StatusCode::TOO_MANY_REQUESTS
            } else {
                StatusCode::ACCEPTED
            };
            Ok((status, Json(outcome)).into_response())
        }
        Err(PipelineError::Validation(err)) => Err(AppError::Validation(err)),
        Err(e @ PipelineError::Config(_)) => Err(internalize(e)),
    }
}

#[derive(Deserialize)]
struct BatchEnvelope {
    events: Option<Vec<Value>>,
}

/// `POST /api/v1/batch` — ingest a batch of events.
///
/// The envelope always yields 200 with per-item results unless the envelope
/// itself is invalid (400) or authentication fails (401). Per-item failures
/// are explicit in `results[].error` and summarized in `summary`.
pub async fn ingest_batch(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    body: Result<Json<Value>, axum::extract::rejection::JsonRejection>,
) -> Result<Response, AppError> {
    let raw = parse_json(body)?;
    let events: Vec<Value> = match &raw {
        Value::Array(items) => items.clone(),
        Value::Object(_) => {
            let envelope: BatchEnvelope = serde_json::from_value(raw.clone()).map_err(|e| {
                AppError::BadRequest(format!(
                    "batch body must be an array or an object with an 'events' array: {e}"
                ))
            })?;
            let Some(items) = envelope.events else {
                return Err(AppError::BadRequest(
                    "batch body must be an array or an object with an 'events' array".into(),
                ));
            };
            items
        }
        _ => {
            return Err(AppError::BadRequest(
                "batch body must be an array or an object with an 'events' array".into(),
            ))
        }
    };

    let max = state.config.ingest.max_batch_size;
    if events.len() > max {
        return Err(AppError::BadRequest(format!(
            "batch contains {} events; maximum is {max}",
            events.len()
        )));
    }

    let context = context_from_headers(&headers);
    let mut results = Vec::with_capacity(events.len());
    let mut summary = json!({
        "accepted": 0usize,
        "validation_failed": 0usize,
        "backpressure": 0usize,
        "partially_accepted": 0usize,
        "unrouted": 0usize,
    });

    for (index, event) in events.into_iter().enumerate() {
        let item = match pytagshield_core::pipeline::process_and_enqueue(
            &state.pipeline,
            &state.queues,
            &event,
            context.clone(),
        ) {
            Ok(outcome) => {
                match outcome.status {
                    "accepted" => {
                        summary["accepted"] = json!(summary["accepted"].as_u64().unwrap_or(0) + 1)
                    }
                    "backpressure" => {
                        summary["backpressure"] =
                            json!(summary["backpressure"].as_u64().unwrap_or(0) + 1)
                    }
                    "unrouted" => {
                        summary["unrouted"] = json!(summary["unrouted"].as_u64().unwrap_or(0) + 1)
                    }
                    _ => {
                        summary["partially_accepted"] =
                            json!(summary["partially_accepted"].as_u64().unwrap_or(0) + 1)
                    }
                }
                json!({
                    "index": index,
                    "status": outcome.status,
                    "event_id": outcome.event_id,
                    "enqueued": outcome.enqueued,
                    "rejected": outcome.rejected,
                    "skipped": outcome.skipped,
                })
            }
            Err(PipelineError::Validation(err)) => {
                summary["validation_failed"] =
                    json!(summary["validation_failed"].as_u64().unwrap_or(0) + 1);
                json!({"index": index, "error": "validation_failed", "errors": err.errors})
            }
            Err(e) => json!({"index": index, "error": "internal", "message": e.to_string()}),
        };
        results.push(item);
    }

    Ok(Json(json!({"summary": summary, "results": results})).into_response())
}

#[derive(Deserialize)]
struct SetConsentBody {
    distinct_id: String,
    purposes: std::collections::BTreeMap<String, bool>,
}

/// `POST /api/v1/consent` — store consent for a distinct id.
pub async fn set_consent(
    State(state): State<Arc<AppState>>,
    body: Result<Json<Value>, axum::extract::rejection::JsonRejection>,
) -> Result<Response, AppError> {
    let raw = parse_json(body)?;
    let body: SetConsentBody = serde_json::from_value(raw)
        .map_err(|e| AppError::BadRequest(format!("invalid consent payload: {e}")))?;

    let distinct_id = body.distinct_id.trim();
    if distinct_id.is_empty()
        || distinct_id.chars().count() > state.config.ingest.max_distinct_id_len
    {
        return Err(AppError::BadRequest(format!(
            "'distinct_id' must be 1..={} characters",
            state.config.ingest.max_distinct_id_len
        )));
    }

    let known = &state.config.consent.purposes;
    let mut ignored: Vec<String> = Vec::new();
    let mut purposes = std::collections::BTreeMap::new();
    for (key, value) in body.purposes {
        if known.contains(&key) {
            purposes.insert(key, value);
        } else {
            ignored.push(key);
        }
    }

    let now = chrono::Utc::now();
    let evicted = state.pipeline.consent_store().set(
        distinct_id,
        purposes.clone(),
        now,
        state.config.consent.store_ttl_secs,
        state.config.consent.store_max_entries,
    );

    Ok(Json(json!({
        "stored": true,
        "distinct_id": distinct_id,
        "purposes": purposes,
        "ignored_purposes": ignored,
        "ttl_secs": state.config.consent.store_ttl_secs,
        "evicted": evicted,
    }))
    .into_response())
}

/// `POST /api/v1/consent/records` — store a full `consent.v1` record from
/// the CMP (canonical mode). Revisions are kept in order: an older revision,
/// or the same revision with different content, is refused with 409.
pub async fn put_consent_record(
    State(state): State<Arc<AppState>>,
    body: Result<Json<Value>, axum::extract::rejection::JsonRejection>,
) -> Result<Response, AppError> {
    if state.config.consent.mode != pytagshield_core::config::ConsentMode::Canonical {
        return Err(AppError::BadRequest(
            "consent records need consent.mode: canonical".into(),
        ));
    }
    let raw = parse_json(body)?;
    let record = pytagshield_core::canonical::parse_record(&raw)
        .map_err(|e| AppError::BadRequest(format!("invalid consent.v1 record: {e}")))?;
    if record.subject_id.chars().count() > state.config.ingest.max_distinct_id_len {
        return Err(AppError::BadRequest(format!(
            "'subject_id' must be 1..={} characters",
            state.config.ingest.max_distinct_id_len
        )));
    }
    let revision = record.consent_revision;
    let status = record.status.clone();
    let (write, held) = state.pipeline.consent_store().put_record(
        record,
        chrono::Utc::now(),
        state.config.consent.store_max_entries,
    );
    match write {
        pytagshield_core::consent::RecordWrite::Stale => {
            pytagshield_core::Metrics::inc(&state.metrics.consent_records_stale);
            tracing::info!(revision, held, "stale consent record rejected");
            Err(AppError::Conflict(json!({
                "error": "stale_revision",
                "message": "a newer or conflicting revision is already held",
                "consent_revision": revision,
                "held_revision": held,
            })))
        }
        write => {
            tracing::info!(revision, status = %status, result = ?write, "consent record stored");
            Ok(Json(json!({
                "result": write,
                "consent_revision": held,
                "status": status,
            }))
            .into_response())
        }
    }
}

#[derive(Deserialize)]
struct ErasureCheckBody {
    fingerprints: Vec<String>,
}

/// Far more than one person has identifiers.
const MAX_CHECKED_FINGERPRINTS: usize = 1000;

/// `POST /api/v1/erasure/check` — whether this server drops the events of a
/// person PyDSR erased. Reads the list again first if its file changed, so
/// `loaded: true` holds for every event after this answer. Fingerprints are
/// keyed, so only a holder of the erasure key can ask about a person.
pub async fn check_erasure(
    State(state): State<Arc<AppState>>,
    body: Result<Json<Value>, axum::extract::rejection::JsonRejection>,
) -> Result<Response, AppError> {
    let raw = parse_json(body)?;
    let Some(gate) = state.pipeline.erasure() else {
        return Err(AppError::NotFound("no erasure list is configured".into()));
    };
    let body: ErasureCheckBody = serde_json::from_value(raw)
        .map_err(|e| AppError::BadRequest(format!("invalid erasure check: {e}")))?;
    if body.fingerprints.is_empty() || body.fingerprints.len() > MAX_CHECKED_FINGERPRINTS {
        return Err(AppError::BadRequest(format!(
            "'fingerprints' must have 1..={MAX_CHECKED_FINGERPRINTS} entries"
        )));
    }
    let missing = gate.missing(&body.fingerprints);
    Ok(Json(json!({
        "loaded": missing == 0,
        "missing": missing,
        "identifiers": gate.kinds().collect::<Vec<_>>(),
    }))
    .into_response())
}

/// `GET /api/v1/consent/{distinct_id}` — read stored consent.
pub async fn get_consent(
    State(state): State<Arc<AppState>>,
    Path(distinct_id): Path<String>,
) -> Result<Response, AppError> {
    let now = chrono::Utc::now();
    match state
        .pipeline
        .consent_store()
        .get(&distinct_id, now, state.config.consent.store_ttl_secs)
    {
        Some(purposes) => Ok(Json(json!({
            "distinct_id": distinct_id,
            "purposes": purposes,
            "source": "stored",
        }))
        .into_response()),
        None => Err(AppError::NotFound(format!(
            "no stored consent for '{distinct_id}'"
        ))),
    }
}

#[derive(Deserialize)]
pub struct DeliveriesQuery {
    limit: Option<usize>,
}

/// `GET /api/v1/deliveries` — recent delivery outcomes (newest first).
pub async fn deliveries(
    State(state): State<Arc<AppState>>,
    Query(query): Query<DeliveriesQuery>,
) -> Result<Response, AppError> {
    let limit = query.limit.unwrap_or(50).clamp(1, 500);
    let items = state.delivery_log.recent(limit);
    Ok(Json(json!({
        "items": items,
        "retained": state.delivery_log.len(),
        "capacity": state.config.delivery.log_capacity,
        "limit": limit,
    }))
    .into_response())
}

/// `GET /healthz` — liveness and build information.
pub async fn healthz(State(state): State<Arc<AppState>>) -> Json<Value> {
    Json(json!({
        "status": "ok",
        "version": env!("CARGO_PKG_VERSION"),
        "uptime_secs": state.uptime_secs(),
        "destinations_enabled": state.queues.len(),
        "consent_entries": state.pipeline.consent_store().len(),
        "consent_records": state.pipeline.consent_store().record_count(),
    }))
}

/// `GET /metrics` — Prometheus text exposition.
pub async fn metrics(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    (
        [(
            header::CONTENT_TYPE,
            "text/plain; version=0.0.4; charset=utf-8",
        )],
        state.metrics.render_prometheus(),
    )
}
