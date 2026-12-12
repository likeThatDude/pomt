use std::time::Instant;

use futures_util::{SinkExt, StreamExt};
use proto::driver::{ClientDriver, DriverOutcome};
use tokio_tungstenite::connect_async;
use tokio_tungstenite::tungstenite::Message;

#[tokio::main]
async fn main() {
    let url = std::env::args().nth(1).unwrap_or_else(|| "ws://127.0.0.1:8080/ws".to_string());
    let (mut socket, _) = connect_async(url.as_str()).await.expect("cannot connect");
    let mut driver = ClientDriver::default();
    let started = Instant::now();
    let mut compute_ms = 0u128;
    let mut peak_memory = 0usize;
    while let Some(message) = socket.next().await {
        let bytes = match message.expect("socket error") {
            Message::Binary(bytes) => bytes,
            Message::Close(_) => break,
            _ => continue,
        };
        let t0 = Instant::now();
        let mut outcome = driver.handle_server_bytes(&bytes).expect("protocol error");
        compute_ms += t0.elapsed().as_millis();
        if let DriverOutcome::ReplyThenContinue(reply) = outcome {
            socket.send(Message::Binary(reply.into())).await.expect("send failed");
            let t0 = Instant::now();
            outcome = driver.continue_round().expect("protocol error");
            compute_ms += t0.elapsed().as_millis();
        }
        peak_memory = peak_memory.max(driver.memory_bytes());
        match outcome {
            DriverOutcome::Idle | DriverOutcome::ReplyThenContinue(_) => {}
            DriverOutcome::Reply(reply) => socket.send(Message::Binary(reply.into())).await.expect("send failed"),
            DriverOutcome::Finished { accepted, detail } => {
                println!(
                    "{} after {:.1} s (client compute {:.1} s, peak client memory ~{} MB): {detail}",
                    if accepted { "ACCEPTED" } else { "REJECTED" },
                    started.elapsed().as_secs_f64(),
                    compute_ms as f64 / 1000.0,
                    peak_memory >> 20
                );
                break;
            }
        }
    }
}
