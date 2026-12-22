use crate::cache::{CacheKey, DnsCache};
use crate::filter::Filter;
use crate::upstream::forward;
use hickory_proto::op::Message;
use std::net::SocketAddr;
use std::sync::Arc;

use tokio::sync::Semaphore;

use arc_swap::ArcSwap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::collections::VecDeque;
pub struct State {
    pub upstreams: Vec<SocketAddr>,
    pub timeout_ms: u64,
    pub filter: ArcSwap<Filter>,
    pub cache: Option<Arc<DnsCache>>,
    pub udp_sem: Arc<Semaphore>,
    pub tcp_sem: Arc<Semaphore>,
    pub tcp_idle_timeout_secs: u64,
    pub filter_reloads: AtomicU64,
    pub filter_reload_failures: AtomicU64,
    pub list_downloads: AtomicU64,
    pub list_download_failures: AtomicU64,
    pub queries_total: AtomicU64,
    pub blocked_total: AtomicU64,
    pub allowed_total: AtomicU64,
    pub recent_log: std::sync::Mutex<VecDeque<LogEntry>>,
    pub temp_allow: std::sync::Mutex<std::collections::HashMap<String, u64>>,
}

pub struct LogEntry {
    pub time: std::time::SystemTime,
    pub name: String,
    pub qtype: u16,
    pub action: &'static str,
}

impl State {
    pub fn add_temp_allow(&self, name: &str, secs: u64) {
        let mut map = self.temp_allow.lock().unwrap_or_else(|e| e.into_inner());
        map.insert(name.trim_end_matches('.').to_lowercase(), secs);
    }
    pub fn is_temp_allowed(&self, name: &str) -> bool {
        let mut map = self.temp_allow.lock().unwrap_or_else(|e| e.into_inner());
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
        if let Some(end) = map.get(&name.trim_end_matches('.').to_lowercase()) {
            if now < *end { return true; }
            map.remove(&name.trim_end_matches('.').to_lowercase());
        }
        false
    }
    pub fn log_query(&self, name: &str, qtype: u16, action: &'static str) {
        self.queries_total.fetch_add(1, Ordering::Relaxed);
        match action {
            "blocked" => { self.blocked_total.fetch_add(1, Ordering::Relaxed); }
            "allowed" => { self.allowed_total.fetch_add(1, Ordering::Relaxed); }
            _ => {}
        }
        if let Ok(mut log) = self.recent_log.lock() {
            if log.len() >= 200 { log.pop_front(); }
            log.push_back(LogEntry { time: std::time::SystemTime::now(), name: name.to_string(), qtype, action });
        }
    }
}

impl State {
    pub fn reload(&self, allow: &std::path::Path, block: &std::path::Path) -> Result<(), crate::filter::FilterError> {
        match crate::filter::Filter::from_files(allow, block) {
            Ok(new_filter) => {
                self.filter.store(Arc::new(new_filter));
                self.filter_reloads.fetch_add(1, Ordering::Relaxed);
                Ok(())
            }
            Err(e) => {
                self.filter_reload_failures.fetch_add(1, Ordering::Relaxed);
                Err(e)
            }
        }
    }
    pub fn reload_from_bytes(&self, allow: &[u8], block: &[u8]) -> Result<(), crate::filter::FilterError> {
        match crate::filter::Filter::from_bytes(allow, block) {
            Ok(new_filter) => {
                self.filter.store(Arc::new(new_filter));
                self.list_downloads.fetch_add(1, Ordering::Relaxed);
                Ok(())
            }
            Err(e) => {
                self.list_download_failures.fetch_add(1, Ordering::Relaxed);
                Err(e)
            }
        }
    }
}

pub async fn handle_query(bytes: &[u8], state: &State) -> Option<Vec<u8>> {
    if bytes.len() < 12 { return None; }
    if bytes.len() > 4096 { return None; }
    // parse
    let msg = match Message::from_vec(bytes) {
        Ok(m) => m,
        Err(_) => {
            let mut out = bytes.to_vec();
            let flags = u16::from_be_bytes([out[2], out[3]]);
            let rd = flags & 0x0100;
            let new_flags = 0x8000 | rd | 0x0001;
            out[2] = (new_flags >> 8) as u8;
            out[3] = (new_flags & 0xff) as u8;
            out[6..8].copy_from_slice(&[0,0]);
            out[8..10].copy_from_slice(&[0,0]);
            out[10..12].copy_from_slice(&[0,0]);
            return Some(out);
        }
    };
    let question = msg.queries.first()?;
    let name = question.name().to_string().trim_end_matches('.').to_lowercase();
    let qtype = u16::from(question.query_type());

    // filter
    let temp_allowed = state.is_temp_allowed(&name);
    if temp_allowed {
        state.log_query(&name, qtype, "allowed");
    } else if let Some(resp) = state.filter.load().blocked_response(bytes) {
        state.log_query(&name, qtype, "blocked");
        return Some(resp);
    }

    // cache
    let key = CacheKey { name: name.clone(), record_type: qtype };
    if let Some(cache) = &state.cache && let Some(cached) = cache.get(&key).await {
        let mut m = cached;
        m.metadata.id = msg.metadata.id;
        if let Ok(v) = m.to_vec() { return Some(v); }
    }

    // forward
    let resp_bytes = forward(&state.upstreams, state.timeout_ms, bytes).await.ok()?;
    if let Ok(rmsg) = Message::from_vec(&resp_bytes) {
        tracing::debug!(len = resp_bytes.len(), answers = rmsg.answers.len(), chain = ?crate::filter::names_in_chain(&rmsg), "upstream reply");
        for n in crate::filter::names_in_chain(&rmsg) {
            let lower = n.to_string().trim_end_matches('.').to_lowercase();
            if !temp_allowed && state.filter.load().is_blocked(&lower) {
                // don't cache; return blocked response for original query
                if let Some(resp) = state.filter.load().forced_blocked_response(bytes) { return Some(resp); }
            }
        }
        if let Some(cache) = &state.cache {
            cache.insert(key, rmsg).await;
        }
    }
    Some(resp_bytes)
}

pub fn udp_limit(request: &Message) -> usize {
    let size = request.edns.as_ref().map(|e| e.max_payload() as usize).unwrap_or(512);
    size.clamp(512, 4096)
}

#[allow(clippy::result_unit_err)]
pub fn fit_for_udp(response: Message, limit: usize) -> Result<Vec<u8>, ()> {
    if let Ok(v) = response.to_vec() && v.len() <= limit { return Ok(v); }
    let mut r = response;
    r.answers.clear();
    r.authorities.clear();
    r.additionals.clear();
    r.metadata.truncation = true;
    r.to_vec().map_err(|_| ())
}
