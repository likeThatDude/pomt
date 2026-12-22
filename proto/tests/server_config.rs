use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

const EXIT_LIMIT: Duration = Duration::from_secs(10);
const START_LIMIT: Duration = Duration::from_secs(60);

fn server_binary() -> PathBuf {
    let built = PathBuf::from(env!("CARGO_BIN_EXE_pow_server"));
    if built.exists() {
        return built;
    }
    std::env::current_exe().unwrap().with_file_name("pow_server")
}

fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
}

fn launch(port: u16, vars: &[(&str, &str)]) -> Child {
    Command::new(server_binary())
        .env_clear()
        .env("PORT", port.to_string())
        .env("WEB_DIR", std::env::temp_dir())
        .envs(vars.iter().copied())
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("cannot start pow_server")
}

fn exit_of(vars: &[(&str, &str)]) -> Result<(Option<i32>, String), String> {
    let mut child = launch(free_port(), vars);
    let pid = child.id();
    let mut stderr = child.stderr.take().unwrap();
    let (done, finished) = mpsc::channel();
    std::thread::spawn(move || {
        let mut text = String::new();
        let _ = stderr.read_to_string(&mut text);
        let _ = done.send((child.wait().map(|s| s.code()), text));
    });
    match finished.recv_timeout(EXIT_LIMIT) {
        Ok((Ok(code), text)) => Ok((code, text)),
        Ok((Err(e), _)) => Err(format!("wait failed: {e}")),
        Err(_) => {
            unsafe { libc::kill(pid as i32, libc::SIGKILL) };
            Err(format!("still running after {EXIT_LIMIT:?}"))
        }
    }
}

fn listens(vars: &[(&str, &str)]) -> Result<String, String> {
    let port = free_port();
    let mut child = launch(port, vars);
    let stdout = child.stdout.take().unwrap();
    let (line, banner) = mpsc::channel();
    std::thread::spawn(move || {
        for text in BufReader::new(stdout).lines().map_while(Result::ok) {
            if text.starts_with("pow_server on") {
                let _ = line.send(text);
            }
        }
    });
    let deadline = Instant::now() + START_LIMIT;
    let verdict = match banner.recv_timeout(START_LIMIT) {
        Err(_) => Err("no start banner".to_string()),
        Ok(text) => loop {
            if let Some(status) = child.try_wait().unwrap() {
                break Err(format!("exited with {status}"));
            }
            if TcpStream::connect(("127.0.0.1", port)).is_ok() {
                break Ok(text);
            }
            if Instant::now() > deadline {
                break Err("not listening".to_string());
            }
        },
    };
    let _ = child.kill();
    let mut stderr = String::new();
    let _ = child.stderr.take().unwrap().read_to_string(&mut stderr);
    let _ = child.wait();
    verdict.map_err(|e| format!("{e}; stderr: {stderr}"))
}

fn assert_listens(vars: &[(&str, &str)]) -> String {
    listens(vars).unwrap_or_else(|e| panic!("{vars:?}: {e}"))
}

fn session_lines(vars: &[(&str, &str)], query: &str) -> Vec<String> {
    let port = free_port();
    let mut child = launch(port, vars);
    let stdout = child.stdout.take().unwrap();
    let (line, lines) = mpsc::channel();
    std::thread::spawn(move || {
        for text in BufReader::new(stdout).lines().map_while(Result::ok) {
            let _ = line.send(text);
        }
    });
    let deadline = Instant::now() + START_LIMIT;
    let mut seen = Vec::new();
    let mut socket = None;
    while Instant::now() < deadline && !seen.iter().any(|text: &String| text.starts_with("[1] hold")) {
        match lines.recv_timeout(Duration::from_millis(100)) {
            Ok(text) => {
                if text.starts_with("pow_server on") {
                    let mut stream = loop {
                        if let Ok(stream) = TcpStream::connect(("127.0.0.1", port)) {
                            break stream;
                        }
                        assert!(Instant::now() < deadline, "not listening");
                    };
                    write!(
                        stream,
                        "GET /ws?{query} HTTP/1.1\r\nHost: 127.0.0.1\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n"
                    )
                    .unwrap();
                    socket = Some(stream);
                }
                seen.push(text);
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {}
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
        }
    }
    drop(socket);
    let _ = child.kill();
    let _ = child.wait();
    seen
}

#[test]
fn production_defaults_start_and_listen_with_seven_random_hold_checks() {
    let banner = assert_listens(&[]);
    assert!(banner.contains("macro-round 131072 steps, checks 2+7 random"), "{banner}");
}

#[test]
fn default_values_set_explicitly_start_and_listen() {
    assert_listens(&[
        ("CHECKS", "3"),
        ("FILL_CHUNKS", "16"),
        ("WINDOW_MIN_MS", "100"),
        ("PERIOD_MS", "26.4616"),
        ("HOLD_PACE_PERCENT", "260"),
        ("SESSION_SLOWEST_NS", "2250"),
        ("HOLD_OVERHEAD_MS", "80"),
        ("MINI_STEPS", "4096"),
        ("MACRO_STEPS", "131072"),
        ("MAX_IN_FLIGHT", "64"),
        ("WARMUP_TAGS", "64"),
        ("ANSWER_MS", "2000"),
        ("SLACK_MS", "250"),
        ("SWEEP_STEP_NS", "3000"),
        ("FIRST_ROUND_STEP_NS", "8000"),
        ("SWEEP_SLOWEST_NS", "4800"),
        ("PACE_PERCENT", "130"),
        ("PACE_ROUND_MS", "250"),
        ("PACE_BUDGET_MS", "3000"),
        ("HOLD_RANDOM_CHECKS", "7"),
        ("FEE", "1.0"),
        ("WINDOW_MAX_MS", "300"),
        ("STRETCH_MAX", "2.0"),
        ("TAG_HARD_MS", "3000"),
        ("SESSION_SECONDS", "20"),
        ("ARENA_MB", "256"),
    ]);
}

#[test]
fn stricter_values_without_test_mode_start_and_listen() {
    let banner = assert_listens(&[
        ("MINI_STEPS", "2048"),
        ("FILL_CHUNKS", "32"),
        ("SLACK_MS", "200"),
        ("CHECKS", "4"),
        ("SESSION_SECONDS", "30"),
    ]);
    assert!(banner.contains("fill chunk 32768 steps, checks 2+4"), "{banner}");
    assert!(banner.contains("mini-round 2048 steps"), "{banner}");
}

#[test]
fn each_setting_slightly_weaker_than_default_refuses_without_test_mode_and_starts_with_it() {
    let period = "PERIOD_MS, HOLD_PACE_PERCENT, SESSION_SLOWEST_NS or HOLD_OVERHEAD_MS";
    let cases: &[(&str, &str, &str)] = &[
        ("CHECKS", "2", "CHECKS"),
        ("FILL_CHUNKS", "15", "FILL_CHUNKS"),
        ("WINDOW_MIN_MS", "101", "WINDOW_MIN_MS"),
        ("PERIOD_MS", "26.47", period),
        ("HOLD_PACE_PERCENT", "261", period),
        ("SESSION_SLOWEST_NS", "2251", period),
        ("HOLD_OVERHEAD_MS", "81", period),
        ("MINI_STEPS", "8192", "MINI_STEPS"),
        ("MACRO_STEPS", "262144", "MACRO_STEPS"),
        ("MAX_IN_FLIGHT", "65", "MAX_IN_FLIGHT"),
        ("WARMUP_TAGS", "65", "WARMUP_TAGS"),
        ("ANSWER_MS", "2001", "ANSWER_MS"),
        ("SLACK_MS", "251", "SLACK_MS"),
        ("SWEEP_STEP_NS", "3001", "SWEEP_STEP_NS"),
        ("FIRST_ROUND_STEP_NS", "8001", "FIRST_ROUND_STEP_NS"),
        ("SWEEP_SLOWEST_NS", "4801", "SWEEP_SLOWEST_NS"),
        ("PACE_PERCENT", "131", "PACE_PERCENT"),
        ("PACE_ROUND_MS", "251", "PACE_ROUND_MS"),
        ("PACE_BUDGET_MS", "3001", "PACE_BUDGET_MS"),
        ("HOLD_RANDOM_CHECKS", "6", "HOLD_RANDOM_CHECKS"),
        ("FEE", "0.99", "FEE"),
        ("WINDOW_MAX_MS", "301", "WINDOW_MAX_MS"),
        ("STRETCH_MAX", "2.01", "STRETCH_MAX"),
        ("TAG_HARD_MS", "3001", "TAG_HARD_MS"),
        ("SESSION_SECONDS", "19", "SESSION_SECONDS"),
        ("ARENA_MB", "128", "ARENA_MB"),
    ];
    let mut wrong = Vec::new();
    for &(name, value, reported) in cases {
        let expected = format!("{reported} is weaker than the production floor; refusing to start without TEST_MODE=1");
        match exit_of(&[(name, value)]) {
            Ok((Some(2), text)) if text.contains(&expected) => {}
            other => wrong.push(format!("{name}={value} without TEST_MODE: {other:?}")),
        }
        if let Err(e) = listens(&[(name, value), ("TEST_MODE", "1")]) {
            wrong.push(format!("{name}={value} with TEST_MODE=1: {e}"));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

#[test]
fn page_settings_apply_only_in_test_mode() {
    let query = "hold_s=5&fill_ms=10000&window_min_ms=20&window_max_ms=2000&fee=0&stretch_max=5&mb=64";
    let production = session_lines(&[], query).join("\n");
    assert!(production.contains("[1] arena 256 MB"), "{production}");
    assert!(production.contains("[1] hold 20 s | fill round deadline default |"), "{production}");
    assert!(production.contains("| window 100..300 ms | fee 1.00/s | stretch 2.00x"), "{production}");
    let test = session_lines(&[("TEST_MODE", "1"), ("TEST_CLIENT_SIZES_MB", "64")], query).join("\n");
    assert!(test.contains("[1] arena 64 MB"), "{test}");
    assert!(test.contains("[1] hold 5 s | fill round deadline 10000 ms |"), "{test}");
    assert!(test.contains("| window 20..2000 ms | fee 0.00/s | stretch 5.00x"), "{test}");
}

#[test]
fn weakened_or_broken_settings_without_test_mode_refuse_to_start() {
    let cases: &[(&str, &str, &str)] = &[
        ("WINDOW_MIN_MS", "300", "WINDOW_MIN_MS is weaker than the production floor"),
        ("ANSWER_MS", "4001", "ANSWER_MS is weaker than the production floor"),
        ("ANSWER_MS", "60000", "ANSWER_MS is weaker than the production floor"),
        ("MACRO_STEPS", "1048576", "MACRO_STEPS is weaker than the production floor"),
        ("CHECKS", "17", "CHECKS may not exceed 16; refusing to start without TEST_MODE=1"),
        ("CHECKS", "300", "CHECKS may not exceed 16; refusing to start without TEST_MODE=1"),
        ("WARMUP_TAGS", "65", "WARMUP_TAGS is weaker than the production floor"),
        ("PERIOD_MS", "53", "HOLD_OVERHEAD_MS is weaker than the production floor"),
        ("HOLD_PACE_PERCENT", "560", "HOLD_OVERHEAD_MS is weaker than the production floor"),
        ("SESSION_SLOWEST_NS", "4900", "HOLD_OVERHEAD_MS is weaker than the production floor"),
        ("HOLD_OVERHEAD_MS", "1000", "HOLD_OVERHEAD_MS is weaker than the production floor"),
        ("SLACK_MS", "601", "SLACK_MS is weaker than the production floor"),
        ("SWEEP_STEP_NS", "16001", "SWEEP_STEP_NS is weaker than the production floor"),
        ("SWEEP_SLOWEST_NS", "9601", "SWEEP_SLOWEST_NS is weaker than the production floor"),
        ("PACE_PERCENT", "261", "PACE_PERCENT is weaker than the production floor"),
        ("PACE_ROUND_MS", "501", "PACE_ROUND_MS is weaker than the production floor"),
        ("PACE_BUDGET_MS", "6001", "PACE_BUDGET_MS is weaker than the production floor"),
        ("HOLD_RANDOM_CHECKS", "6", "HOLD_RANDOM_CHECKS is weaker than the production floor"),
        ("MINI_STEPS", "256", "mini-rounds per macro-round fit in a message"),
        ("ARENA_MB", "300", "block count must be a multiple of macro steps"),
        ("ARENA_MB", "0", "ARENA_MB must be positive"),
        ("FILL_CHUNKS", "0", "ARENA_MB must be positive"),
        ("TEST_CLIENT_SIZES_MB", "64", "TEST_CLIENT_SIZES_MB is set but TEST_MODE=1 is not"),
        ("REPORT_DIR", "reports", "REPORT_DIR is set but TEST_MODE=1 is not"),
    ];
    let mut wrong = Vec::new();
    for &(name, value, expected) in cases {
        match exit_of(&[(name, value)]) {
            Ok((Some(2), text)) if text.contains(expected) => {}
            other => wrong.push(format!("{name}={value}: {other:?}")),
        }
    }
    assert!(wrong.is_empty(), "started or failed for another reason:\n{}", wrong.join("\n"));
}
