use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use axum::Router;
use axum::extract::{Query, State};
use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::response::IntoResponse;
use axum::extract::DefaultBodyLimit;
use axum::http::StatusCode;
use axum::routing::{get, post};
use axum::serve::ListenerExt;
use axum_server::accept::NoDelayAcceptor;
use axum_server::tls_rustls::RustlsAcceptor;
use proto::StepKind;
use proto::pipeline::{ClientOverrides, NextRound, PipelineConfig, PipelineServer, Schedule, ToClient};
use proto::protocol::{SweepPlan, zero_arena_root};
use proto::wire::{ClientMessage, MAX_MESSAGE_BYTES, PROTOCOL_VERSION, ServerMessage, decode_client, encode_server};
use tokio::sync::Semaphore;
use axum::http::{HeaderValue, header};
use tower_http::services::ServeDir;
use tower_http::set_header::SetResponseHeader;

struct Config {
    bind: SocketAddr,
    block_count: u64,
    session_reads: u32,
    session_steps: u32,
    sweep: SweepPlan,
    checks: usize,
    session_seconds: u64,
    setup_seconds: u64,
    session_step_ns: u64,
    sweep_step_ns: u64,
    slack_ms: u64,
    answer_ms: u64,
    session_slowest_ns: u64,
    sweep_slowest_ns: u64,
    pace_percent: u64,
    pace_round_ms: u64,
    pace_budget_ms: u64,
    max_sessions: usize,
    fill_chunks: u64,
    client_sizes_mb: Vec<u64>,
    web_dir: String,
    test_mode: bool,
}

struct App {
    config: Config,
    active: AtomicUsize,
    next_id: AtomicU64,
}

fn env_number(name: &str, default: u64) -> u64 {
    std::env::var(name).ok().and_then(|v| v.parse().ok()).unwrap_or(default)
}

fn load_config() -> Config {
    let test_mode = std::env::var("TEST_MODE").is_ok_and(|v| v == "1");
    if !test_mode {
        for name in ["TEST_CLIENT_SIZES_MB", "REPORT_DIR"] {
            if std::env::var_os(name).is_some() {
                eprintln!("{name} is set but TEST_MODE=1 is not; refusing to start");
                std::process::exit(2);
            }
        }
    }
    let megabytes = env_number("ARENA_MB", 256);
    let block_count = megabytes * 1024 * 1024 / 64;
    let chunks = env_number("FILL_CHUNKS", 16);
    let host = std::env::var("BIND").unwrap_or_else(|_| "127.0.0.1".to_string());
    Config {
        bind: format!("{}:{}", host, env_number("PORT", 8080)).parse().expect("bad BIND/PORT"),
        block_count,
        session_reads: 8,
        session_steps: env_number("SESSION_STEPS", 100_000) as u32,
        sweep: SweepPlan {
            chunk_steps: (block_count / chunks) as u32,
            first_refs: 8,
            second_refs: 4,
        },
        checks: env_number("CHECKS", 3) as usize,
        session_seconds: env_number("SESSION_SECONDS", 30),
        setup_seconds: env_number("SETUP_SECONDS", 60),
        session_step_ns: env_number("SESSION_STEP_NS", 3200),
        sweep_step_ns: env_number("SWEEP_STEP_NS", 2000),
        slack_ms: env_number("SLACK_MS", 300),
        answer_ms: env_number("ANSWER_MS", 2000),
        session_slowest_ns: env_number("SESSION_SLOWEST_NS", 2250),
        sweep_slowest_ns: env_number("SWEEP_SLOWEST_NS", 1200),
        pace_percent: env_number("PACE_PERCENT", 130),
        pace_round_ms: env_number("PACE_ROUND_MS", 250),
        pace_budget_ms: env_number("PACE_BUDGET_MS", 3000),
        max_sessions: env_number("MAX_SESSIONS", 32) as usize,
        fill_chunks: chunks,
        client_sizes_mb: std::env::var("TEST_CLIENT_SIZES_MB")
            .unwrap_or_default()
            .split(',')
            .filter_map(|v| v.trim().parse().ok())
            .collect(),
        web_dir: std::env::var("WEB_DIR").unwrap_or_else(|_| "web".to_string()),
        test_mode,
    }
}

fn random_challenge() -> [u8; 32] {
    let mut out = [0u8; 32];
    getrandom::fill(&mut out).expect("OS randomness unavailable");
    out
}

fn pipeline_config(config: &Config, block_count: u64, overrides: &ClientOverrides) -> PipelineConfig {
    let mut pipeline = PipelineConfig {
        block_count,
        session_reads: config.session_reads,
        session_steps: config.session_steps,
        sweep: SweepPlan {
            chunk_steps: (block_count / config.fill_chunks) as u32,
            ..config.sweep
        },
        checks: config.checks,
        slack_ms: config.slack_ms as f64,
        session_step_ns: config.session_step_ns as f64,
        sweep_step_ns: config.sweep_step_ns as f64,
        answer_ms: config.answer_ms as f64,
        session_ms: config.session_seconds as f64 * 1000.0,
        schedule: Some(Schedule {
            session_step_ns: config.session_slowest_ns as f64,
            sweep_step_ns: config.sweep_slowest_ns as f64,
            pace_factor: config.pace_percent as f64 / 100.0,
            round_ms: config.pace_round_ms as f64,
            budget_ms: config.pace_budget_ms as f64,
        }),
        fill_round_ms: None,
        hold_round_ms: None,
        allowed_misses: 0,
    };
    overrides.apply(&mut pipeline);
    pipeline
}

fn round_ms_text(ms: Option<f64>) -> String {
    ms.map_or("default".to_string(), |ms| format!("{ms:.0} ms"))
}

async fn send(socket: &mut WebSocket, message: &ServerMessage) -> Result<(), String> {
    socket
        .send(Message::Binary(encode_server(message).into()))
        .await
        .map_err(|e| format!("send failed: {e}"))
}

async fn receive(socket: &mut WebSocket, limit: Duration) -> Result<Option<(ClientMessage, usize)>, String> {
    let Ok(next) = tokio::time::timeout(limit, async {
        loop {
            match socket.recv().await {
                Some(Ok(Message::Binary(bytes))) => return Ok(bytes),
                Some(Ok(Message::Close(_))) | None => return Err("client disconnected".to_string()),
                Some(Ok(_)) => continue,
                Some(Err(e)) => return Err(format!("receive failed: {e}")),
            }
        }
    })
    .await
    else {
        return Ok(None);
    };
    let next = next?;
    if next.len() > MAX_MESSAGE_BYTES {
        return Err("message too large".to_string());
    }
    Ok(Some((decode_client(&next)?, next.len())))
}

struct RoundLog {
    round: u32,
    kind: &'static str,
    steps: u32,
    sent_at: f64,
    deadline_ms: f64,
    commit_ms: f64,
    checks_sent_at: f64,
}

impl RoundLog {
    fn late_mark(&self) -> &'static str {
        if self.commit_ms > self.deadline_ms { " LATE" } else { "" }
    }

    fn new(next: &NextRound, sent_at: f64) -> RoundLog {
        RoundLog {
            round: next.round,
            kind: if matches!(next.plan.kind, StepKind::Session { .. }) { "session" } else { "fill" },
            steps: next.plan.steps,
            sent_at,
            deadline_ms: next.deadline_at - sent_at,
            commit_ms: 0.0,
            checks_sent_at: 0.0,
        }
    }
}

async fn run_rounds(socket: &mut WebSocket, app: &App, id: u64, block_count: u64, overrides: ClientOverrides) -> Result<String, String> {
    let pipeline = pipeline_config(&app.config, block_count, &overrides);
    let mut machine = PipelineServer::new(pipeline, Box::new(random_challenge))?;
    println!("[{id}] arena {} MB", block_count * 64 >> 20);
    println!(
        "[{id}] hold {:.0} s | fill round deadline {} | hold round deadline {} | allowed misses {}",
        pipeline.session_ms / 1000.0,
        round_ms_text(pipeline.fill_round_ms),
        round_ms_text(pipeline.hold_round_ms),
        pipeline.allowed_misses
    );
    let result = exchange(socket, app, id, block_count, &mut machine).await;
    let late = machine.late_rounds();
    result.map(|detail| format!("{detail}, опозданий: {late}")).map_err(|detail| format!("{detail}, опозданий: {late}"))
}

async fn exchange(socket: &mut WebSocket, app: &App, id: u64, block_count: u64, machine: &mut PipelineServer) -> Result<String, String> {
    let config = &app.config;
    send(
        socket,
        &ServerMessage::Hello {
            version: PROTOCOL_VERSION,
            seed: machine.seed(),
            block_count,
        },
    )
    .await?;
    let setup_started = Instant::now();
    let (mut message, _) = receive(socket, Duration::from_secs(config.setup_seconds))
        .await
        .map_err(|e| format!("setup: {e}"))?
        .ok_or("setup: deadline missed")?;
    println!("[{id}] client ready after {:.2} s of setup", setup_started.elapsed().as_secs_f64());
    let started = Instant::now();
    let now = || started.elapsed().as_secs_f64() * 1000.0;
    let mut upload_bytes = 0usize;
    let mut fill_logged = false;
    let mut current: Option<RoundLog> = None;
    let mut upcoming: Option<RoundLog> = None;
    let mut received_at = now();
    let mut message_bytes = 0usize;
    loop {
        let is_answer = matches!(message, ClientMessage::Answer { .. });
        let handle_started = Instant::now();
        let replies = machine.handle(message, received_at);
        let handle_us = handle_started.elapsed().as_micros();
        if is_answer && machine.outcome().is_none_or(Result::is_ok) {
            if let Some(log) = current.take() {
                println!(
                    "[{id}] round {:3} {:<7} steps {:7} commit {:5.0} ms (deadline {:5.0} ms) answer {:4.0} ms {:4} KB verify {:4} us{}",
                    log.round,
                    log.kind,
                    log.steps,
                    log.commit_ms,
                    log.deadline_ms,
                    received_at - log.checks_sent_at,
                    message_bytes / 1024,
                    handle_us,
                    log.late_mark()
                );
            }
            current = upcoming.take();
        }
        for reply in &replies {
            let sent_at = now();
            match reply {
                ToClient::Start(next) => current = Some(RoundLog::new(next, sent_at)),
                ToClient::ChecksAndNext { next, .. } => {
                    if let Some(log) = current.as_mut() {
                        log.commit_ms = received_at - log.sent_at;
                        log.checks_sent_at = sent_at;
                    }
                    upcoming = next.as_ref().map(|n| RoundLog::new(n, sent_at));
                }
                ToClient::Done { .. } => continue,
            }
            send(socket, &reply.to_wire(sent_at)).await?;
        }
        if let (false, Some(hold_started_at)) = (fill_logged, machine.hold_started_at()) {
            fill_logged = true;
            println!("[{id}] fill finished in {:.2} s", hold_started_at / 1000.0);
        }
        match machine.outcome() {
            Some(Ok(_)) => {
                return Ok(format!(
                    "accepted after {} rounds, {:.1} s total, {:.1} MB uploaded",
                    machine.rounds_verified(),
                    now() / 1000.0,
                    upload_bytes as f64 / 1048576.0
                ));
            }
            Some(Err(e)) => return Err(e.clone()),
            None => {}
        }
        loop {
            let wait_ms = machine.deadline_at().map_or(0.0, |d| d - now()).max(0.0);
            match receive(socket, Duration::from_secs_f64(wait_ms / 1000.0)).await? {
                Some((next, bytes)) => {
                    received_at = now();
                    upload_bytes += bytes;
                    message_bytes = bytes;
                    message = next;
                    break;
                }
                None => {
                    machine.tick(now());
                    if let Some(Err(e)) = machine.outcome() {
                        return Err(e.clone());
                    }
                }
            }
        }
    }
}

async fn run_session(mut socket: WebSocket, app: Arc<App>, block_count: u64, overrides: ClientOverrides) {
    let id = app.next_id.fetch_add(1, Ordering::Relaxed);
    if app.active.fetch_add(1, Ordering::SeqCst) >= app.config.max_sessions {
        app.active.fetch_sub(1, Ordering::SeqCst);
        let _ = send(
            &mut socket,
            &ServerMessage::Done {
                accepted: false,
                detail: "server busy".to_string(),
            },
        )
        .await;
        return;
    }
    println!("[{id}] session started");
    let outcome = run_rounds(&mut socket, &app, id, block_count, overrides).await;
    let (accepted, detail) = match outcome {
        Ok(detail) => (true, detail),
        Err(detail) => (false, detail),
    };
    println!("[{id}] {} {detail}", if accepted { "ACCEPTED" } else { "REJECTED" });
    let _ = send(&mut socket, &ServerMessage::Done { accepted, detail }).await;
    app.active.fetch_sub(1, Ordering::SeqCst);
}

async fn upgrade(ws: WebSocketUpgrade, Query(params): Query<HashMap<String, String>>, State(app): State<Arc<App>>) -> impl IntoResponse {
    let requested = params.get("mb").and_then(|v| v.parse::<u64>().ok());
    let block_count = match requested {
        Some(mb) if app.config.client_sizes_mb.contains(&mb) => mb * 1024 * 1024 / 64,
        _ => app.config.block_count,
    };
    let overrides = if app.config.test_mode { ClientOverrides::from_query(&params) } else { ClientOverrides::default() };
    ws.max_message_size(MAX_MESSAGE_BYTES).on_upgrade(move |socket| run_session(socket, app, block_count, overrides))
}

#[allow(deprecated)]
async fn serve_tls(bind: SocketAddr, router: Router) {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let mut names: Vec<String> = vec!["localhost".to_string(), "127.0.0.1".to_string()];
    names.extend(std::env::var("TLS_NAMES").unwrap_or_default().split(',').filter(|n| !n.is_empty()).map(str::to_string));
    let certified = rcgen::generate_simple_self_signed(names.clone()).expect("cannot create certificate");
    let config = axum_server::tls_rustls::RustlsConfig::from_pem(
        certified.cert.pem().into_bytes(),
        certified.key_pair.serialize_pem().into_bytes(),
    )
    .await
    .expect("bad certificate");
    println!("TLS on with a self-signed certificate for {}", names.join(", "));
    axum_server::bind(bind)
        .acceptor(RustlsAcceptor::new(config).acceptor(NoDelayAcceptor::new()))
        .serve(router.into_make_service())
        .await
        .unwrap();
}

#[tokio::main]
async fn main() {
    let config = load_config();
    if config.test_mode {
        println!("WARNING: TEST_MODE=1, test-only features are on; never run this way in production");
        println!("WARNING: client-chosen arena sizes (MB): {:?}", config.client_sizes_mb);
    }
    let mut sizes: Vec<u64> = config.client_sizes_mb.iter().map(|mb| mb * 1024 * 1024 / 64).collect();
    sizes.push(config.block_count);
    tokio::task::spawn_blocking(move || sizes.into_iter().for_each(|b| { zero_arena_root(b); })).await.unwrap();
    println!(
        "pow_server on http://{} | protocol {PROTOCOL_VERSION} | arena {} MB | session {} s | fill chunk {} steps | checks {}+{} | session round {} steps | pace {}% of {}/{} ns + {} ms, budget {} ms",
        config.bind,
        config.block_count * 64 >> 20,
        config.session_seconds,
        config.sweep.chunk_steps,
        config.checks,
        config.checks,
        config.session_steps,
        config.pace_percent,
        config.session_slowest_ns,
        config.sweep_slowest_ns,
        config.pace_round_ms,
        config.pace_budget_ms
    );
    let bind = config.bind;
    let web_dir = config.web_dir.clone();
    let test_mode = config.test_mode;
    let app = Arc::new(App {
        config,
        active: AtomicUsize::new(0),
        next_id: AtomicU64::new(1),
    });
    let mut router = Router::new().route("/ws", get(upgrade));
    if let (true, Ok(dir)) = (test_mode, std::env::var("REPORT_DIR")) {
        std::fs::create_dir_all(&dir).expect("cannot create REPORT_DIR");
        let max_files = env_number("REPORT_MAX_FILES", 2000);
        let max_bytes = env_number("REPORT_MAX_BYTES", 100 * 1024 * 1024);
        println!("WARNING: test reports are saved to {dir} (at most {max_files} files, {max_bytes} bytes)");
        let reports = Router::new()
            .route("/report", post(save_report))
            .layer(DefaultBodyLimit::max(MAX_REPORT_BYTES))
            .with_state(Arc::new(ReportDir {
                dir,
                next: AtomicU64::new(1),
                files: AtomicU64::new(0),
                bytes: AtomicU64::new(0),
                max_files,
                max_bytes,
                writers: Semaphore::new(MAX_REPORT_WRITERS),
            }));
        router = router.merge(reports);
    }
    let router = router
        .fallback_service(SetResponseHeader::overriding(ServeDir::new(web_dir), header::CACHE_CONTROL, HeaderValue::from_static("no-cache")))
        .with_state(app);
    if std::env::var("TLS").is_ok() {
        serve_tls(bind, router).await;
    } else {
        let listener = tokio::net::TcpListener::bind(bind).await.expect("cannot bind").tap_io(|tcp| {
            let _ = tcp.set_nodelay(true);
        });
        axum::serve(listener, router).await.unwrap();
    }
}

const MAX_REPORT_BYTES: usize = 256 * 1024;
const MAX_REPORT_WRITERS: usize = 4;

struct ReportDir {
    dir: String,
    next: AtomicU64,
    files: AtomicU64,
    bytes: AtomicU64,
    max_files: u64,
    max_bytes: u64,
    writers: Semaphore,
}

fn reserve(counter: &AtomicU64, amount: u64, limit: u64) -> bool {
    counter
        .try_update(Ordering::SeqCst, Ordering::SeqCst, |used| used.checked_add(amount).filter(|total| *total <= limit))
        .is_ok()
}

async fn save_report(State(reports): State<Arc<ReportDir>>, body: String) -> StatusCode {
    let Ok(_writer) = reports.writers.try_acquire() else {
        return StatusCode::SERVICE_UNAVAILABLE;
    };
    let size = body.len() as u64;
    if !reserve(&reports.files, 1, reports.max_files) {
        return StatusCode::INSUFFICIENT_STORAGE;
    }
    if !reserve(&reports.bytes, size, reports.max_bytes) {
        reports.files.fetch_sub(1, Ordering::SeqCst);
        return StatusCode::INSUFFICIENT_STORAGE;
    }
    let stamp = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs());
    let number = reports.next.fetch_add(1, Ordering::Relaxed);
    let path = format!("{}/{stamp}-{number}.txt", reports.dir);
    match tokio::fs::write(&path, body).await {
        Ok(()) => {
            println!("test report saved: {path}");
            StatusCode::NO_CONTENT
        }
        Err(_) => {
            reports.files.fetch_sub(1, Ordering::SeqCst);
            reports.bytes.fetch_sub(size, Ordering::SeqCst);
            StatusCode::INTERNAL_SERVER_ERROR
        }
    }
}
