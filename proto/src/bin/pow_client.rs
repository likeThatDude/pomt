use std::time::Instant;

use futures_util::{FutureExt, SinkExt, StreamExt};
use proto::driver::{ClientDriver, DriverOutcome};
use tokio_tungstenite::connect_async;
use tokio_tungstenite::tungstenite::Message;

#[tokio::main]
async fn main() {
    let url = std::env::args().nth(1).unwrap_or_else(|| "ws://127.0.0.1:8080/ws".to_string());
    let (mut socket, _) = connect_async(url.as_str()).await.expect("cannot connect");
    let mut driver = ClientDriver::default();
    let started = Instant::now();
    let mut compute_ms = 0.0f64;
    let mut peak_memory = 0usize;
    let mut sent_bytes = 0usize;
    let mut received_bytes = 0usize;
    let mut busy = false;
    loop {
        let next = if busy { socket.next().now_or_never() } else { Some(socket.next().await) };
        let outcome = match next {
            Some(Some(message)) => {
                let bytes = match message.expect("socket error") {
                    Message::Binary(bytes) => bytes,
                    Message::Close(_) => break,
                    _ => continue,
                };
                received_bytes += bytes.len();
                let t0 = Instant::now();
                let outcome = driver.handle_server_bytes(&bytes).expect("protocol error");
                compute_ms += t0.elapsed().as_secs_f64() * 1000.0;
                outcome
            }
            Some(None) => break,
            None => {
                let t0 = Instant::now();
                let outcome = driver.continue_work().expect("protocol error");
                compute_ms += t0.elapsed().as_secs_f64() * 1000.0;
                outcome
            }
        };
        peak_memory = peak_memory.max(driver.memory_bytes());
        while let Some(reply) = driver.take_outgoing() {
            sent_bytes += reply.len();
            socket.send(Message::Binary(reply.into())).await.expect("send failed");
        }
        match outcome {
            DriverOutcome::Idle => busy = false,
            DriverOutcome::Busy => busy = true,
            DriverOutcome::Finished { accepted, detail } => {
                println!(
                    "{} after {:.1} s (client compute {:.1} s, peak client memory ~{} MB, sent {:.2} MB, received {:.2} MB): {detail}",
                    if accepted { "ACCEPTED" } else { "REJECTED" },
                    started.elapsed().as_secs_f64(),
                    compute_ms / 1000.0,
                    peak_memory >> 20,
                    sent_bytes as f64 / 1048576.0,
                    received_bytes as f64 / 1048576.0
                );
                break;
            }
        }
    }
}
