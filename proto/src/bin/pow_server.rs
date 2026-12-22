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
use proto::hold_server::HoldConfig;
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
    sweep: SweepPlan,
    checks: usize,
    hold: HoldConfig,
    setup_seconds: u64,
    sweep_step_ns: u64,
    first_round_step_ns: u64,
    slack_ms: u64,
    answer_ms: u64,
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

fn env_fraction(name: &str, default: f64) -> f64 {
    std::env::var(name).ok().and_then(|v| v.parse::<f64>().ok()).filter(|v| v.is_finite()).unwrap_or(default)
}

fn hold_config() -> HoldConfig {
    let mini_steps = env_number("MINI_STEPS", 4_096) as u32;
    let macro_steps = env_number("MACRO_STEPS", 131_072) as u32;
    let pace = env_number("HOLD_PACE_PERCENT", 260) as f64 / 100.0;
    let slowest_ns = env_number("SESSION_SLOWEST_NS", 2250) as f64;
    let overhead_ms = env_number("HOLD_OVERHEAD_MS", 80) as f64;
    let minis_per_macro = (macro_steps / mini_steps.max(1)).max(1) as f64;
    let period_ms = env_fraction("PERIOD_MS", pace * mini_steps as f64 * slowest_ns / 1e6 + overhead_ms / minis_per_macro);
    let window_min_ms = env_number("WINDOW_MIN_MS", 100) as f64;
    HoldConfig {
        reads: 8,
        macro_steps,
        mini_steps,
        random_checks: env_number("HOLD_RANDOM_CHECKS", 7) as usize,
        period_ms,
        max_in_flight: env_number("MAX_IN_FLIGHT", 64),
        max_unverified_macros: 3,
        window_min_ms,
        window_max_ms: env_number("WINDOW_MAX_MS", 300) as f64,
        median_factor: 1.5,
        warmup_tags: env_number("WARMUP_TAGS", 64),
        fee_per_s: env_fraction("FEE", 1.0),
        fee_base_ms: window_min_ms,
        stretch_max: env_fraction("STRETCH_MAX", 2.0),
        hard_ms: env_number("TAG_HARD_MS", 3000) as f64,
        answer_ms: env_number("ANSWER_MS", 2000) as f64,
        hold_ms: env_number("SESSION_SECONDS", 20) as f64 * 1000.0,
    }
}

/// Outside TEST_MODE the security parameters may not be weakened below the reviewed profile.
fn check_production_floor(c: &Config) -> Result<(), String> {
    let h = &c.hold;
    h.validate(c.block_count)?;
    if c.checks > 16 {
        return Err("CHECKS may not exceed 16".to_string());
    }
    let default_period_ms = 2.6 * 4096.0 * 2250e-6 + 80.0 / 32.0;
    let weak = [
        ("CHECKS", c.checks < 3),
        ("FILL_CHUNKS", c.fill_chunks < 16),
        ("WINDOW_MIN_MS", h.window_min_ms > 100.0),
        (
            "PERIOD_MS, HOLD_PACE_PERCENT, SESSION_SLOWEST_NS or HOLD_OVERHEAD_MS",
            h.period_ms / h.mini_steps as f64 > default_period_ms / 4096.0 * (1.0 + 1e-9),
        ),
        ("MINI_STEPS", h.mini_steps > 4096),
        ("MACRO_STEPS", h.macro_steps > 131_072),
        ("MAX_IN_FLIGHT", h.max_in_flight > 64),
        ("WARMUP_TAGS", h.warmup_tags > 64),
        ("ANSWER_MS", c.answer_ms > 2000 || h.answer_ms > 2000.0),
        ("SLACK_MS", c.slack_ms > 250),
        ("SWEEP_STEP_NS", c.sweep_step_ns > 3000),
        ("FIRST_ROUND_STEP_NS", c.first_round_step_ns > 8000),
        ("SWEEP_SLOWEST_NS", c.sweep_slowest_ns > 4800),
        ("PACE_PERCENT", c.pace_percent > 130),
        ("PACE_ROUND_MS", c.pace_round_ms > 250),
        ("PACE_BUDGET_MS", c.pace_budget_ms > 3000),
        ("HOLD_RANDOM_CHECKS", h.random_checks < 7),
        ("FEE", h.fee_per_s < 1.0),
        ("WINDOW_MAX_MS", h.window_max_ms > 300.0),
        ("STRETCH_MAX", h.stretch_max > 2.0),
        ("TAG_HARD_MS", h.hard_ms > 3000.0),
        ("SESSION_SECONDS", h.hold_ms < 20_000.0),
        ("ARENA_MB", c.block_count < (256 << 20) / 64),
    ];
    match weak.iter().find(|(_, bad)| *bad) {
        Some((name, _)) => Err(format!("{name} is weaker than the production floor")),
        None => Ok(()),
    }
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
    if megabytes == 0 || chunks == 0 || chunks > block_count / 4 {
        eprintln!("ARENA_MB must be positive and FILL_CHUNKS between 1 and the number of nodes; refusing to start");
        std::process::exit(2);
    }
    let host = std::env::var("BIND").unwrap_or_else(|_| "127.0.0.1".to_string());
    Config {
        bind: format!("{}:{}", host, env_number("PORT", 8080)).parse().expect("bad BIND/PORT"),
        block_count,
        sweep: SweepPlan {
            chunk_steps: (block_count / 4 / chunks) as u32,
            first_refs: 8,
            second_refs: 4,
        },
        checks: env_number("CHECKS", 3) as usize,
        hold: hold_config(),
        setup_seconds: env_number("SETUP_SECONDS", 60),
        sweep_step_ns: env_number("SWEEP_STEP_NS", 3000),
        first_round_step_ns: env_number("FIRST_ROUND_STEP_NS", 8000),
        slack_ms: env_number("SLACK_MS", 250),
        answer_ms: env_number("ANSWER_MS", 2000),
        sweep_slowest_ns: env_number("SWEEP_SLOWEST_NS", 4800),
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
        sweep: SweepPlan {
            chunk_steps: (block_count / 4 / config.fill_chunks) as u32,
            ..config.sweep
        },
        checks: config.checks,
        slack_ms: config.slack_ms as f64,
        sweep_step_ns: config.sweep_step_ns as f64,
        first_round_step_ns: config.first_round_step_ns as f64,
        answer_ms: config.answer_ms as f64,
        schedule: Some(Schedule {
            sweep_step_ns: config.sweep_slowest_ns as f64,
            pace_factor: config.pace_percent as f64 / 100.0,
            round_ms: config.pace_round_ms as f64,
            budget_ms: config.pace_budget_ms as f64,
        }),
        fill_round_ms: None,
        hold: config.hold,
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
    steps: u32,
    sent_at: f64,
    deadline_ms: f64,
    commit_ms: f64,
    checks_sent_at: f64,
}

impl RoundLog {
    fn new(next: &NextRound, sent_at: f64) -> RoundLog {
        RoundLog {
            round: next.round,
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
    let hold = pipeline.hold;
    println!("[{id}] arena {} MB", block_count * 64 >> 20);
    println!(
        "[{id}] hold {:.0} s | fill round deadline {} | mini-round {} steps every {:.2} ms, macro-round {} steps | window {:.0}..{:.0} ms | fee {:.2}/s | stretch {:.2}x",
        hold.hold_ms / 1000.0,
        round_ms_text(pipeline.fill_round_ms),
        hold.mini_steps,
        hold.period_ms,
        hold.macro_steps,
        hold.window_min_ms,
        hold.window_max_ms,
        hold.fee_per_s,
        hold.stretch_max
    );
    exchange(socket, app, id, block_count, &mut machine).await
}

async fn exchange(socket: &mut WebSocket, app: &App, id: u64, block_count: u64, machine: &mut PipelineServer) -> Result<String, String> {
    let config = &app.config;
    send(
        socket,
        &ServerMessage::Hello {
            version: PROTOCOL_VERSION,
            seed: machine.seed(),
            block_count,
            hold: machine.config().hold_shape(),
        },
    )
    .await?;
    let setup_started = Instant::now();
    let first = receive(socket, Duration::from_secs(config.setup_seconds))
        .await
        .map_err(|e| format!("setup: {e}"))?
        .ok_or("setup: deadline missed")?;
    println!("[{id}] client ready after {:.2} s of setup", setup_started.elapsed().as_secs_f64());
    let started = Instant::now();
    let now = || started.elapsed().as_secs_f64() * 1000.0;
    let mut upload_bytes = first.1;
    let mut download_bytes = 0usize;
    let mut hold_logged = false;
    let mut current: Option<RoundLog> = None;
    let mut upcoming: Option<RoundLog> = None;
    let mut macro_checks_sent_at = 0.0;
    let mut incoming = Some((first.0, first.1, now()));
    loop {
        let replies = match incoming.take() {
            Some((message, bytes, received_at)) => {
                let is_fill_answer = matches!(message, ClientMessage::Answer { .. });
                let macro_answer = match &message {
                    ClientMessage::MacroAnswer { index, .. } => Some(*index),
                    _ => None,
                };
                let handle_started = Instant::now();
                let replies = machine.handle(message, received_at);
                let handle_us = handle_started.elapsed().as_micros();
                let healthy = machine.outcome().is_none_or(Result::is_ok);
                if is_fill_answer && healthy {
                    if let Some(log) = current.take() {
                        println!(
                            "[{id}] round {:3} fill    steps {:7} commit {:5.0} ms (deadline {:5.0} ms) answer {:4.0} ms {:4} KB verify {:4} us",
                            log.round,
                            log.steps,
                            log.commit_ms,
                            log.deadline_ms,
                            received_at - log.checks_sent_at,
                            bytes / 1024,
                            handle_us
                        );
                    }
                    current = upcoming.take();
                }
                if let (Some(index), true, Some(hold)) = (macro_answer, healthy, machine.hold()) {
                    println!(
                        "[{id}] macro {index:3} answer {:4.0} ms {:4} KB verify {:5} us | tags {:5} window {:3.0} ms overdue {:5.0} ms fee {:4.1}% latency mean {:4.0} max {:4.0} ms",
                        received_at - macro_checks_sent_at,
                        bytes / 1024,
                        handle_us,
                        hold.tags_received(),
                        hold.window_ms(),
                        hold.overdue_ms(received_at),
                        100.0 * hold.fee(),
                        hold.mean_latency_ms(),
                        hold.max_latency_ms()
                    );
                }
                replies
            }
            None => machine.tick(now()),
        };
        for reply in &replies {
            let sent_at = now();
            match reply {
                ToClient::Start(next) => current = Some(RoundLog::new(next, sent_at)),
                ToClient::ChecksAndNext { next, .. } => {
                    if let Some(log) = current.as_mut() {
                        log.commit_ms = sent_at - log.sent_at;
                        log.checks_sent_at = sent_at;
                    }
                    upcoming = next.as_ref().map(|n| RoundLog::new(n, sent_at));
                }
                ToClient::MacroChecks { .. } => macro_checks_sent_at = sent_at,
                ToClient::Mini { .. } => {}
                ToClient::Done { .. } => continue,
            }
            let bytes = encode_server(&reply.to_wire(sent_at));
            download_bytes += bytes.len();
            socket.send(Message::Binary(bytes.into())).await.map_err(|e| format!("send failed: {e}"))?;
        }
        if let (false, Some(hold_started_at)) = (hold_logged, machine.hold_started_at()) {
            hold_logged = true;
            println!("[{id}] fill finished in {:.2} s after {} rounds, hold started", hold_started_at / 1000.0, machine.rounds_verified());
        }
        match machine.outcome() {
            Some(Ok(detail)) => {
                return Ok(format!(
                    "{detail}; fill {} rounds, {:.1} s total, {:.2} MB uploaded, {:.2} MB downloaded",
                    machine.rounds_verified(),
                    now() / 1000.0,
                    upload_bytes as f64 / 1048576.0,
                    download_bytes as f64 / 1048576.0
                ));
            }
            Some(Err(e)) => return Err(e.clone()),
            None => {}
        }
        let wait_ms = machine.next_wakeup().map_or(1000.0, |at| at - now()).max(0.0);
        if let Some((message, bytes)) = receive(socket, Duration::from_secs_f64(wait_ms / 1000.0)).await? {
            upload_bytes += bytes;
            incoming = Some((message, bytes, now()));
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
    if let Err(e) = config.hold.validate(config.block_count) {
        eprintln!("bad hold configuration: {e}; refusing to start");
        std::process::exit(2);
    }
    if !config.test_mode {
        if let Err(e) = check_production_floor(&config) {
            eprintln!("{e}; refusing to start without TEST_MODE=1");
            std::process::exit(2);
        }
    }
    if config.test_mode {
        println!("WARNING: TEST_MODE=1, test-only features are on; never run this way in production");
        println!("WARNING: client-chosen arena sizes (MB): {:?}", config.client_sizes_mb);
    }
    let mut sizes: Vec<u64> = config.client_sizes_mb.iter().map(|mb| mb * 1024 * 1024 / 64).collect();
    sizes.push(config.block_count);
    tokio::task::spawn_blocking(move || sizes.into_iter().for_each(|b| { zero_arena_root(b); })).await.unwrap();
    let hold = config.hold;
    println!(
        "pow_server on http://{} | protocol {PROTOCOL_VERSION} | arena {} MB | hold {:.0} s | fill chunk {} steps, checks 2+{}, pace {}% of {} ns + {} ms, budget {} ms | mini-round {} steps every {:.2} ms, macro-round {} steps, checks 2+{} random | window {:.0}..{:.0} ms, fee {:.2}/s, stretch {:.2}x, tag limit {:.0} ms",
        config.bind,
        config.block_count * 64 >> 20,
        hold.hold_ms / 1000.0,
        config.sweep.chunk_steps,
        config.checks,
        config.pace_percent,
        config.sweep_slowest_ns,
        config.pace_round_ms,
        config.pace_budget_ms,
        hold.mini_steps,
        hold.period_ms,
        hold.macro_steps,
        hold.random_checks,
        hold.window_min_ms,
        hold.window_max_ms,
        hold.fee_per_s,
        hold.stretch_max,
        hold.hard_ms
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
