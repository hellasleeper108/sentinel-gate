/// dashboard.rs — lightweight HTTP + WebSocket dashboard server.
///
/// # Endpoints
///
/// | Route        | Description                                      |
/// |--------------|--------------------------------------------------|
/// | `GET /`      | Serve the single-page dashboard HTML             |
/// | `GET /ws`    | WebSocket: pushes `WsUpdate` JSON every second   |
/// | `GET /api/status`   | One-shot JSON snapshot of daemon stats    |
/// | `GET /api/alerts`   | Last 200 alerts                           |
/// | `GET /api/talkers`  | Top 20 IPs by packet count                |
/// | `GET /api/blocked`  | Active temporary bans                     |
///
/// # Shared state
///
/// `DashboardState` is cheap to clone (Arc-wrapped internals). The
/// `processor_loop` in `collector.rs` calls `push_traffic` and
/// `push_alert` after every packet/alert. The dashboard reads from this
/// state on every WebSocket tick without blocking the packet pipeline.

use std::{
    collections::VecDeque,
    net::SocketAddr,
    sync::{Arc, Mutex},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use axum::{
    extract::{
        ws::{Message, WebSocket, WebSocketUpgrade},
        State,
    },
    response::{Html, IntoResponse},
    routing::get,
    Json, Router,
};
use serde::Serialize;
use tokio::time::interval;
use tracing::{info, warn};

use crate::{control::SharedStats, response_engine::ResponseEngine};

// ─────────────────────────────────────────────────────────────────────────
// Shared dashboard data types
// ─────────────────────────────────────────────────────────────────────────

#[derive(Clone, Serialize)]
pub struct DashAlert {
    pub ts:       String,
    pub src_ip:   String,
    pub dst_ip:   String,
    pub severity: String,
    pub kind:     String,  // "signature" | "anomaly"
    pub reason:   String,
}

#[derive(Clone, Default, Serialize)]
pub struct TalkerStats {
    pub packets: u64,
    pub bytes:   u64,
    pub alerts:  u64,
}

#[derive(Clone, Serialize)]
pub struct TrafficEvent {
    pub ts_ms:    u64,
    pub src:      String,
    pub dst:      String,
    pub proto:    &'static str,
    pub dst_port: u16,
    pub verdict:  &'static str, // "pass" | "suspicious" | "drop"
}

// ─────────────────────────────────────────────────────────────────────────
// DashboardState
// ─────────────────────────────────────────────────────────────────────────

pub struct DashboardState {
    /// Ring buffer: most-recent alerts at the front.
    alerts:  Mutex<VecDeque<DashAlert>>,
    /// Per-IP statistics.
    talkers: dashmap::DashMap<String, TalkerStats>,
    /// Ring buffer: most-recent traffic events at the front.
    traffic: Mutex<VecDeque<TrafficEvent>>,
}

impl DashboardState {
    pub fn new() -> Self {
        Self {
            alerts:  Mutex::new(VecDeque::with_capacity(201)),
            talkers: dashmap::DashMap::new(),
            traffic: Mutex::new(VecDeque::with_capacity(501)),
        }
    }

    pub fn push_alert(&self, alert: DashAlert) {
        // Bump alert count for the source IP.
        self.talkers
            .entry(alert.src_ip.clone())
            .or_default()
            .alerts += 1;

        let mut q = self.alerts.lock().unwrap();
        if q.len() >= 200 {
            q.pop_back();
        }
        q.push_front(alert);
    }

    pub fn push_traffic(&self, event: TrafficEvent) {
        // Accumulate per-IP stats.
        let mut e = self.talkers.entry(event.src.clone()).or_default();
        e.packets += 1;

        let mut q = self.traffic.lock().unwrap();
        if q.len() >= 500 {
            q.pop_back();
        }
        q.push_front(event);
    }

    fn recent_alerts(&self, n: usize) -> Vec<DashAlert> {
        self.alerts.lock().unwrap().iter().take(n).cloned().collect()
    }

    fn recent_traffic(&self, n: usize) -> Vec<TrafficEvent> {
        self.traffic.lock().unwrap().iter().take(n).cloned().collect()
    }

    fn top_talkers(&self, n: usize) -> Vec<TalkerEntry> {
        let mut v: Vec<TalkerEntry> = self
            .talkers
            .iter()
            .map(|r| TalkerEntry {
                ip:      r.key().clone(),
                packets: r.value().packets,
                bytes:   r.value().bytes,
                alerts:  r.value().alerts,
            })
            .collect();
        v.sort_by(|a, b| b.packets.cmp(&a.packets));
        v.truncate(n);
        v
    }
}

// ─────────────────────────────────────────────────────────────────────────
// JSON response types
// ─────────────────────────────────────────────────────────────────────────

#[derive(Serialize)]
struct TalkerEntry {
    ip:      String,
    packets: u64,
    bytes:   u64,
    alerts:  u64,
}

#[derive(Serialize)]
struct BanEntry {
    ip:          String,
    expires_secs: u64,
}

#[derive(Serialize)]
struct StatsSummary {
    interface:     String,
    mode:          String,
    uptime_secs:   u64,
    packets_total: u64,
    sig_alerts:    u64,
    anomalies:     u64,
    responses:     u64,
}

#[derive(Serialize)]
struct WsUpdate {
    stats:         StatsSummary,
    recent_alerts: Vec<DashAlert>,
    top_talkers:   Vec<TalkerEntry>,
    blocked_ips:   Vec<BanEntry>,
    traffic:       Vec<TrafficEvent>,
}

// ─────────────────────────────────────────────────────────────────────────
// Axum application state
// ─────────────────────────────────────────────────────────────────────────

#[derive(Clone)]
struct AppState {
    dash:            Arc<DashboardState>,
    shared_stats:    Arc<SharedStats>,
    response_engine: Arc<ResponseEngine>,
}

// ─────────────────────────────────────────────────────────────────────────
// Dashboard server
// ─────────────────────────────────────────────────────────────────────────

pub struct DashboardServer {
    bind:            SocketAddr,
    shared_stats:    Arc<SharedStats>,
    response_engine: Arc<ResponseEngine>,
}

impl DashboardServer {
    /// Create the server. Returns the server and a handle to the shared
    /// dashboard state that the processor loop writes into.
    pub fn new(
        bind:            SocketAddr,
        shared_stats:    Arc<SharedStats>,
        response_engine: Arc<ResponseEngine>,
    ) -> (Self, Arc<DashboardState>) {
        let state = Arc::new(DashboardState::new());
        (
            Self { bind, shared_stats, response_engine },
            state,
        )
    }

    pub async fn run(self, dash: Arc<DashboardState>) -> anyhow::Result<()> {
        let app_state = AppState {
            dash,
            shared_stats:    self.shared_stats,
            response_engine: self.response_engine,
        };

        let app = Router::new()
            .route("/",             get(serve_dashboard))
            .route("/ws",           get(ws_handler))
            .route("/api/status",   get(api_status))
            .route("/api/alerts",   get(api_alerts))
            .route("/api/talkers",  get(api_talkers))
            .route("/api/blocked",  get(api_blocked))
            .with_state(app_state);

        info!(addr = %self.bind, "dashboard listening");

        let listener = tokio::net::TcpListener::bind(self.bind).await?;
        axum::serve(listener, app).await?;
        Ok(())
    }
}

// ─────────────────────────────────────────────────────────────────────────
// Route handlers
// ─────────────────────────────────────────────────────────────────────────

static DASHBOARD_HTML: &str = include_str!("../static/dashboard.html");

async fn serve_dashboard() -> impl IntoResponse {
    Html(DASHBOARD_HTML)
}

async fn ws_handler(
    ws:             WebSocketUpgrade,
    State(state):   State<AppState>,
) -> impl IntoResponse {
    ws.on_upgrade(|socket| ws_loop(socket, state))
}

async fn api_status(State(state): State<AppState>) -> impl IntoResponse {
    Json(build_stats(&state))
}

async fn api_alerts(State(state): State<AppState>) -> impl IntoResponse {
    Json(state.dash.recent_alerts(200))
}

async fn api_talkers(State(state): State<AppState>) -> impl IntoResponse {
    Json(state.dash.top_talkers(20))
}

async fn api_blocked(State(state): State<AppState>) -> impl IntoResponse {
    Json(build_blocked(&state))
}

// ─────────────────────────────────────────────────────────────────────────
// WebSocket push loop — sends WsUpdate every second to each client
// ─────────────────────────────────────────────────────────────────────────

async fn ws_loop(mut socket: WebSocket, state: AppState) {
    let mut ticker = interval(Duration::from_secs(1));
    // track which traffic events the client has already received
    let mut last_sent: usize = 0;

    loop {
        ticker.tick().await;

        let traffic_snap = state.dash.recent_traffic(50);
        let new_traffic: Vec<TrafficEvent> = traffic_snap
            .into_iter()
            .take(last_sent.saturating_add(50).min(50))
            .collect();
        // reset to always send the freshest 50 on each tick
        last_sent = new_traffic.len();

        let update = WsUpdate {
            stats:         build_stats(&state),
            recent_alerts: state.dash.recent_alerts(20),
            top_talkers:   state.dash.top_talkers(20),
            blocked_ips:   build_blocked(&state),
            traffic:       new_traffic,
        };

        let json = match serde_json::to_string(&update) {
            Ok(j)  => j,
            Err(e) => { warn!(error = %e, "WS serialize error"); continue; }
        };

        if socket.send(Message::Text(json.into())).await.is_err() {
            // client disconnected
            break;
        }
    }
}

// ─────────────────────────────────────────────────────────────────────────
// Helpers
// ─────────────────────────────────────────────────────────────────────────

fn build_stats(state: &AppState) -> StatsSummary {
    use std::sync::atomic::Ordering;
    StatsSummary {
        interface:     state.shared_stats.interface.clone(),
        mode:          state.shared_stats.mode.clone(),
        uptime_secs:   state.shared_stats.started_at.elapsed().as_secs(),
        packets_total: state.shared_stats.packets_total.load(Ordering::Relaxed),
        sig_alerts:    state.shared_stats.sig_alerts.load(Ordering::Relaxed),
        anomalies:     state.shared_stats.anomalies.load(Ordering::Relaxed),
        responses:     state.shared_stats.responses.load(Ordering::Relaxed),
    }
}

fn build_blocked(state: &AppState) -> Vec<BanEntry> {
    state
        .response_engine
        .list_active_bans()
        .into_iter()
        .map(|(ip, secs)| BanEntry { ip, expires_secs: secs })
        .collect()
}

// ─────────────────────────────────────────────────────────────────────────
// Convenience: current unix time in milliseconds
// ─────────────────────────────────────────────────────────────────────────

pub fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}
