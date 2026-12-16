use std::io::{BufRead, BufReader, Read};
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

fn assert_listens(vars: &[(&str, &str)]) -> String {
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
    verdict.unwrap_or_else(|e| panic!("{vars:?}: {e}; stderr: {stderr}"))
}

#[test]
fn production_defaults_start_and_listen_with_seven_random_hold_checks() {
    let banner = assert_listens(&[]);
    assert!(banner.contains("macro-round 131072 steps, checks 2+7 random"), "{banner}");
}

#[test]
fn values_on_the_production_floor_start_and_listen() {
    assert_listens(&[
        ("WINDOW_MIN_MS", "100"),
        ("CHECKS", "16"),
        ("ANSWER_MS", "4000"),
        ("MACRO_STEPS", "262144"),
        ("WARMUP_TAGS", "64"),
        ("PERIOD_MS", "52.9"),
        ("SLACK_MS", "600"),
        ("SWEEP_STEP_NS", "16000"),
        ("SWEEP_SLOWEST_NS", "9600"),
        ("PACE_PERCENT", "260"),
        ("PACE_ROUND_MS", "500"),
        ("PACE_BUDGET_MS", "6000"),
        ("HOLD_RANDOM_CHECKS", "7"),
    ]);
}

#[test]
fn weakened_or_broken_settings_without_test_mode_refuse_to_start() {
    let cases: &[(&str, &str, &str)] = &[
        ("WINDOW_MIN_MS", "300", "WINDOW_MIN_MS is weaker than the production floor"),
        ("ANSWER_MS", "4001", "ANSWER_MS is weaker than the production floor"),
        ("ANSWER_MS", "60000", "ANSWER_MS is weaker than the production floor"),
        ("MACRO_STEPS", "1048576", "MACRO_STEPS is weaker than the production floor"),
        ("CHECKS", "17", "CHECKS is weaker than the production floor"),
        ("CHECKS", "300", "CHECKS is weaker than the production floor"),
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
