//! Prometheus metrics in the text exposition format (version 0.0.4).
//!
//! Only what the control plane needs: labelled counters and histograms kept
//! in memory, plus helpers to write gauges computed at scrape time. Label
//! values never carry identifiers from requests (HTTP routes are recorded by
//! their template, `/v1/tenants/{tenant_id}`), so the series stay bounded.
//!
//! Every metrics endpoint is protected by `STARMAIL_METRICS_TOKEN` (a bearer
//! token, compared in constant time) and answers 404 when none is set.

use std::{
    collections::BTreeMap,
    fmt::Write as _,
    sync::{Arc, Mutex},
    time::Instant,
};

use axum::{
    extract::{MatchedPath, Request, State},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    middleware::Next,
    response::{IntoResponse, Response},
};
use subtle::ConstantTimeEq;

pub const CONTENT_TYPE: &str = "text/plain; version=0.0.4; charset=utf-8";

/// Latency buckets (seconds) for HTTP requests.
pub const HTTP_BUCKETS: &[f64] = &[
    0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0,
];
/// Duration buckets (seconds) for worker jobs, which may copy a cell.
pub const JOB_BUCKETS: &[f64] = &[
    0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0, 30.0, 60.0, 120.0, 300.0, 900.0,
];

/// Escape a label value: backslash, double quote and line feed.
pub fn escape_label(value: &str) -> String {
    let mut escaped = String::with_capacity(value.len());
    for character in value.chars() {
        match character {
            '\\' => escaped.push_str("\\\\"),
            '"' => escaped.push_str("\\\""),
            '\n' => escaped.push_str("\\n"),
            other => escaped.push(other),
        }
    }
    escaped
}

/// A sample value as Prometheus reads it.
pub fn format_value(value: f64) -> String {
    if value.is_nan() {
        "NaN".to_owned()
    } else if value == f64::INFINITY {
        "+Inf".to_owned()
    } else if value == f64::NEG_INFINITY {
        "-Inf".to_owned()
    } else if value.fract() == 0.0 && value.abs() < 1e15 {
        format!("{}", value as i64)
    } else {
        format!("{value}")
    }
}

fn label_set(names: &[&str], values: &[String], extra: Option<(&str, &str)>) -> String {
    let mut pairs: Vec<String> = names
        .iter()
        .zip(values)
        .map(|(name, value)| format!("{name}=\"{}\"", escape_label(value)))
        .collect();
    if let Some((name, value)) = extra {
        pairs.push(format!("{name}=\"{}\"", escape_label(value)));
    }
    if pairs.is_empty() {
        String::new()
    } else {
        format!("{{{}}}", pairs.join(","))
    }
}

/// Writes one metric family of gauges (or counters) computed elsewhere.
pub struct Family<'a> {
    out: &'a mut String,
    name: &'a str,
}

impl<'a> Family<'a> {
    pub fn new(out: &'a mut String, name: &'a str, kind: &str, help: &str) -> Self {
        let _ = writeln!(out, "# HELP {name} {help}");
        let _ = writeln!(out, "# TYPE {name} {kind}");
        Self { out, name }
    }

    pub fn gauge(out: &'a mut String, name: &'a str, help: &str) -> Self {
        Self::new(out, name, "gauge", help)
    }

    pub fn sample(&mut self, labels: &[(&str, &str)], value: f64) {
        let names: Vec<&str> = labels.iter().map(|(name, _)| *name).collect();
        let values: Vec<String> = labels
            .iter()
            .map(|(_, value)| (*value).to_owned())
            .collect();
        let _ = writeln!(
            self.out,
            "{}{} {}",
            self.name,
            label_set(&names, &values, None),
            format_value(value)
        );
    }
}

/// A counter with labels.
pub struct CounterVec {
    name: &'static str,
    help: &'static str,
    labels: &'static [&'static str],
    values: Mutex<BTreeMap<Vec<String>, u64>>,
}

impl CounterVec {
    pub fn new(name: &'static str, help: &'static str, labels: &'static [&'static str]) -> Self {
        Self {
            name,
            help,
            labels,
            values: Mutex::default(),
        }
    }

    pub fn inc(&self, values: &[&str]) {
        self.add(values, 1);
    }

    pub fn add(&self, values: &[&str], amount: u64) {
        debug_assert_eq!(values.len(), self.labels.len());
        let key: Vec<String> = values.iter().map(|value| (*value).to_owned()).collect();
        let mut map = self.values.lock().unwrap_or_else(|e| e.into_inner());
        *map.entry(key).or_default() += amount;
    }

    pub fn get(&self, values: &[&str]) -> u64 {
        let key: Vec<String> = values.iter().map(|value| (*value).to_owned()).collect();
        let map = self.values.lock().unwrap_or_else(|e| e.into_inner());
        map.get(&key).copied().unwrap_or_default()
    }

    pub fn render(&self, out: &mut String) {
        let _ = writeln!(out, "# HELP {} {}", self.name, self.help);
        let _ = writeln!(out, "# TYPE {} counter", self.name);
        let map = self.values.lock().unwrap_or_else(|e| e.into_inner());
        for (values, count) in map.iter() {
            let _ = writeln!(
                out,
                "{}{} {count}",
                self.name,
                label_set(self.labels, values, None)
            );
        }
    }
}

#[derive(Debug, Clone, Default)]
struct Histogram {
    /// Count per bucket (not cumulative); the last slot is +Inf.
    buckets: Vec<u64>,
    sum: f64,
    count: u64,
}

/// A histogram with labels and fixed buckets.
pub struct HistogramVec {
    name: &'static str,
    help: &'static str,
    labels: &'static [&'static str],
    bounds: &'static [f64],
    values: Mutex<BTreeMap<Vec<String>, Histogram>>,
}

impl HistogramVec {
    pub fn new(
        name: &'static str,
        help: &'static str,
        labels: &'static [&'static str],
        bounds: &'static [f64],
    ) -> Self {
        Self {
            name,
            help,
            labels,
            bounds,
            values: Mutex::default(),
        }
    }

    pub fn observe(&self, values: &[&str], value: f64) {
        debug_assert_eq!(values.len(), self.labels.len());
        let key: Vec<String> = values.iter().map(|value| (*value).to_owned()).collect();
        let slot = self
            .bounds
            .iter()
            .position(|bound| value <= *bound)
            .unwrap_or(self.bounds.len());
        let mut map = self.values.lock().unwrap_or_else(|e| e.into_inner());
        let histogram = map.entry(key).or_insert_with(|| Histogram {
            buckets: vec![0; self.bounds.len() + 1],
            ..Histogram::default()
        });
        histogram.buckets[slot] += 1;
        histogram.sum += value;
        histogram.count += 1;
    }

    pub fn render(&self, out: &mut String) {
        let _ = writeln!(out, "# HELP {} {}", self.name, self.help);
        let _ = writeln!(out, "# TYPE {} histogram", self.name);
        let map = self.values.lock().unwrap_or_else(|e| e.into_inner());
        for (values, histogram) in map.iter() {
            let mut cumulative = 0;
            for (index, count) in histogram.buckets.iter().enumerate() {
                cumulative += count;
                let bound = self
                    .bounds
                    .get(index)
                    .map_or_else(|| "+Inf".to_owned(), |bound| format_value(*bound));
                let _ = writeln!(
                    out,
                    "{}_bucket{} {cumulative}",
                    self.name,
                    label_set(self.labels, values, Some(("le", &bound)))
                );
            }
            let labels = label_set(self.labels, values, None);
            let _ = writeln!(
                out,
                "{}_sum{labels} {}",
                self.name,
                format_value(histogram.sum)
            );
            let _ = writeln!(out, "{}_count{labels} {}", self.name, histogram.count);
        }
    }
}

/// Whether the request carries the metrics bearer token.
pub fn authorized(headers: &HeaderMap, token: &str) -> bool {
    headers
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Bearer "))
        .is_some_and(|given| bool::from(given.trim().as_bytes().ct_eq(token.as_bytes())))
}

/// 404 without a configured token, 401 without the right one.
pub fn check(headers: &HeaderMap, token: Option<&str>) -> Result<(), Response> {
    match token {
        None => Err(StatusCode::NOT_FOUND.into_response()),
        Some(token) if authorized(headers, token) => Ok(()),
        Some(_) => Err((
            StatusCode::UNAUTHORIZED,
            [(header::WWW_AUTHENTICATE, "Bearer")],
        )
            .into_response()),
    }
}

/// A metrics body.
pub fn respond(body: String) -> Response {
    (
        [(header::CONTENT_TYPE, HeaderValue::from_static(CONTENT_TYPE))],
        body,
    )
        .into_response()
}

/// Request metrics of the API.
pub struct HttpMetrics {
    pub requests: CounterVec,
    pub duration: HistogramVec,
    pub rate_limited: CounterVec,
    pub rate_limit_store_errors: CounterVec,
}

impl Default for HttpMetrics {
    fn default() -> Self {
        Self {
            requests: CounterVec::new(
                "starmail_http_requests_total",
                "HTTP requests answered, by route template and status code.",
                &["method", "route", "status"],
            ),
            duration: HistogramVec::new(
                "starmail_http_request_duration_seconds",
                "Time to answer HTTP requests, by route template.",
                &["method", "route"],
                HTTP_BUCKETS,
            ),
            rate_limited: CounterVec::new(
                "starmail_http_rate_limited_total",
                "Requests refused with 429, by the limit that refused them.",
                &["scope"],
            ),
            rate_limit_store_errors: CounterVec::new(
                "starmail_rate_limit_store_errors_total",
                "Shared rate-limit store failures; the replica fell back to its own limits.",
                &["operation"],
            ),
        }
    }
}

impl HttpMetrics {
    pub fn render(&self, out: &mut String) {
        self.requests.render(out);
        self.duration.render(out);
        self.rate_limited.render(out);
        self.rate_limit_store_errors.render(out);
    }
}

/// Middleware recording every request by its route template.
pub async fn track_http(
    State(metrics): State<Arc<HttpMetrics>>,
    request: Request,
    next: Next,
) -> Response {
    let started = Instant::now();
    let method = request.method().as_str().to_owned();
    let route = request
        .extensions()
        .get::<MatchedPath>()
        .map_or_else(|| "unmatched".to_owned(), |path| path.as_str().to_owned());
    let response = next.run(request).await;
    let status = response.status().as_u16().to_string();
    metrics.requests.inc(&[&method, &route, &status]);
    metrics
        .duration
        .observe(&[&method, &route], started.elapsed().as_secs_f64());
    response
}

/// Job execution metrics of the worker.
pub struct WorkerMetrics {
    pub jobs: CounterVec,
    pub duration: HistogramVec,
    pub cell_scrapes: CounterVec,
    pub migrated_messages: CounterVec,
    pub notices: CounterVec,
}

impl Default for WorkerMetrics {
    fn default() -> Self {
        Self {
            jobs: CounterVec::new(
                "starmail_worker_jobs_total",
                "Job executions by kind and outcome (succeeded, deferred, error, lease_lost).",
                &["kind", "outcome"],
            ),
            duration: HistogramVec::new(
                "starmail_worker_job_duration_seconds",
                "Time spent executing a job, by kind.",
                &["kind"],
                JOB_BUCKETS,
            ),
            cell_scrapes: CounterVec::new(
                "starmail_worker_cell_scrapes_total",
                "Cell metrics fetched for Prometheus, by outcome.",
                &["outcome"],
            ),
            migrated_messages: CounterVec::new(
                "starmail_worker_migrated_messages_total",
                "Messages handled by mail migrations, by outcome (imported, skipped).",
                &["outcome"],
            ),
            notices: CounterVec::new(
                "starmail_notification_emails_total",
                "Notice e-mails submitted to the relay, by kind and outcome (sent, retry, failed).",
                &["kind", "outcome"],
            ),
        }
    }
}

impl WorkerMetrics {
    pub fn render(&self, out: &mut String) {
        self.jobs.render(out);
        self.duration.render(out);
        self.cell_scrapes.render(out);
        self.migrated_messages.render(out);
        self.notices.render(out);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn label_values_are_escaped() {
        assert_eq!(escape_label(r#"a"b\c"#), r#"a\"b\\c"#);
        assert_eq!(escape_label("line\nbreak"), "line\\nbreak");
        let mut out = String::new();
        Family::gauge(&mut out, "x", "help").sample(&[("tenant", "a\"b")], 1.5);
        assert!(out.contains("x{tenant=\"a\\\"b\"} 1.5\n"), "{out}");
    }

    #[test]
    fn values_are_formatted_for_prometheus() {
        assert_eq!(format_value(3.0), "3");
        assert_eq!(format_value(0.25), "0.25");
        assert_eq!(format_value(f64::INFINITY), "+Inf");
        assert_eq!(format_value(f64::NAN), "NaN");
    }

    #[test]
    fn counters_render_their_labels() {
        let counter = CounterVec::new("c_total", "A counter.", &["kind", "outcome"]);
        counter.inc(&["backup", "ok"]);
        counter.add(&["backup", "ok"], 2);
        counter.inc(&["restore", "error"]);
        assert_eq!(counter.get(&["backup", "ok"]), 3);
        let mut out = String::new();
        counter.render(&mut out);
        assert_eq!(
            out,
            "# HELP c_total A counter.\n# TYPE c_total counter\n\
             c_total{kind=\"backup\",outcome=\"ok\"} 3\n\
             c_total{kind=\"restore\",outcome=\"error\"} 1\n"
        );
    }

    #[test]
    fn histograms_are_cumulative_with_inf_sum_and_count() {
        let histogram = HistogramVec::new("h_seconds", "A histogram.", &["kind"], &[0.1, 1.0]);
        histogram.observe(&["a"], 0.05);
        histogram.observe(&["a"], 0.5);
        histogram.observe(&["a"], 7.0);
        let mut out = String::new();
        histogram.render(&mut out);
        assert!(
            out.contains("h_seconds_bucket{kind=\"a\",le=\"0.1\"} 1\n"),
            "{out}"
        );
        assert!(
            out.contains("h_seconds_bucket{kind=\"a\",le=\"1\"} 2\n"),
            "{out}"
        );
        assert!(
            out.contains("h_seconds_bucket{kind=\"a\",le=\"+Inf\"} 3\n"),
            "{out}"
        );
        assert!(out.contains("h_seconds_sum{kind=\"a\"} 7.55\n"), "{out}");
        assert!(out.contains("h_seconds_count{kind=\"a\"} 3\n"), "{out}");
    }

    #[test]
    fn the_token_is_required_and_compared_exactly() {
        let mut headers = HeaderMap::new();
        assert_eq!(
            check(&headers, None).unwrap_err().status(),
            StatusCode::NOT_FOUND
        );
        assert_eq!(
            check(&headers, Some("secret")).unwrap_err().status(),
            StatusCode::UNAUTHORIZED
        );
        headers.insert(header::AUTHORIZATION, "Bearer secreT".parse().unwrap());
        assert!(check(&headers, Some("secret")).is_err());
        headers.insert(header::AUTHORIZATION, "Bearer secret".parse().unwrap());
        assert!(check(&headers, Some("secret")).is_ok());
    }
}
