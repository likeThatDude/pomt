use crate::protocol::Client;
use crate::wire::{ClientMessage, ServerMessage, decode_server, encode_client};

pub enum DriverOutcome {
    Idle,
    Reply(Vec<u8>),
    Finished { accepted: bool, detail: String },
}

#[derive(Default)]
pub struct ClientDriver {
    client: Option<Client>,
    clock: Option<fn() -> f64>,
    pub last_steps_ms: f64,
    pub last_commit_ms: f64,
}

impl ClientDriver {
    pub fn with_clock(clock: fn() -> f64) -> ClientDriver {
        ClientDriver {
            clock: Some(clock),
            ..ClientDriver::default()
        }
    }

    fn now(&self) -> f64 {
        self.clock.map_or(0.0, |c| c())
    }

    pub fn memory_bytes(&self) -> usize {
        self.client.as_ref().map_or(0, |c| c.memory_bytes())
    }

    pub fn handle_server_bytes(&mut self, data: &[u8]) -> Result<DriverOutcome, String> {
        match decode_server(data)? {
            ServerMessage::Hello { seed, block_count } => {
                self.client = Some(Client::new(&seed, block_count));
                Ok(DriverOutcome::Reply(encode_client(&ClientMessage::Ready)))
            }
            ServerMessage::Challenge { challenge, plan, .. } => {
                let t0 = self.now();
                let client = self.client.as_mut().ok_or("challenge before hello")?;
                client.run_round(&plan, &challenge);
                let t1 = self.now();
                let client = self.client.as_mut().ok_or("challenge before hello")?;
                let commitment = client.commit();
                let t2 = self.now();
                self.last_steps_ms = t1 - t0;
                self.last_commit_ms = t2 - t1;
                Ok(DriverOutcome::Reply(encode_client(&ClientMessage::Commit(commitment))))
            }
            ServerMessage::Checks(checks) => {
                let client = self.client.as_mut().ok_or("checks before hello")?;
                Ok(DriverOutcome::Reply(encode_client(&ClientMessage::Answer(client.answer(&checks)))))
            }
            ServerMessage::Done { accepted, detail } => {
                self.client = None;
                Ok(DriverOutcome::Finished { accepted, detail })
            }
        }
    }
}
