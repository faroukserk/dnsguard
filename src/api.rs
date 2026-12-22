use crate::handler::State;
use axum::{extract::{Path, State as AxState}, http::StatusCode, Json};

#[derive(serde::Serialize)]
struct Stats {
    queries_total: u64,
    blocked_total: u64,
    allowed_total: u64,
    filter_reloads: u64,
    filter_reload_failures: u64,
    list_downloads: u64,
    list_download_failures: u64,
}

#[derive(serde::Serialize)]
struct LogEntryJson {
    name: String,
    qtype: u16,
    action: &'static str,
}

pub fn router(state: std::sync::Arc<State>) -> axum::Router {
    axum::Router::new()
        .route("/stats", axum::routing::get(stats))
        .route("/log", axum::routing::get(log))
        .route("/allow/:domain/:secs", axum::routing::post(allow))
        .with_state(state)
}

async fn stats(AxState(state): AxState<std::sync::Arc<State>>) -> Json<Stats> {
    Json(Stats {
        queries_total: state.queries_total.load(std::sync::atomic::Ordering::Relaxed),
        blocked_total: state.blocked_total.load(std::sync::atomic::Ordering::Relaxed),
        allowed_total: state.allowed_total.load(std::sync::atomic::Ordering::Relaxed),
        filter_reloads: state.filter_reloads.load(std::sync::atomic::Ordering::Relaxed),
        filter_reload_failures: state.filter_reload_failures.load(std::sync::atomic::Ordering::Relaxed),
        list_downloads: state.list_downloads.load(std::sync::atomic::Ordering::Relaxed),
        list_download_failures: state.list_download_failures.load(std::sync::atomic::Ordering::Relaxed),
    })
}

async fn log(AxState(state): AxState<std::sync::Arc<State>>) -> Json<Vec<LogEntryJson>> {
    let log = state.recent_log.lock().unwrap_or_else(|e| e.into_inner());
    Json(log.iter().map(|e| LogEntryJson {
        name: e.name.clone(),
        qtype: e.qtype,
        action: e.action,
    }).collect())
}

async fn allow(Path((domain, secs)): Path<(String, u64)>, AxState(state): AxState<std::sync::Arc<State>>) -> StatusCode {
    state.add_temp_allow(&domain, secs);
    StatusCode::OK
}
