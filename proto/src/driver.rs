use crate::protocol::Client;
use crate::wire::{ClientMessage, PROTOCOL_VERSION, RoundChallenge, ServerMessage, decode_server, encode_client};

pub enum DriverOutcome {
    Idle,
    Reply(Vec<u8>),
    ReplyThenContinue(Vec<u8>),
    Finished { accepted: bool, detail: String },
}

#[derive(Default)]
pub struct ClientDriver {
    client: Option<Client>,
    clock: Option<fn() -> f64>,
    next_round: Option<RoundChallenge>,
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

    fn compute_round(&mut self, round: &RoundChallenge) -> Result<Vec<u8>, String> {
        let t0 = self.now();
        let client = self.client.as_mut().ok_or("challenge before hello")?;
        client.run_round(&round.plan, &round.challenge);
        let t1 = self.now();
        let client = self.client.as_mut().ok_or("challenge before hello")?;
        let commitment = client.commit();
        let t2 = self.now();
        self.last_steps_ms = t1 - t0;
        self.last_commit_ms = t2 - t1;
        Ok(encode_client(&ClientMessage::Commit {
            round: round.round,
            commitment,
        }))
    }

    pub fn continue_round(&mut self) -> Result<DriverOutcome, String> {
        match self.next_round.take() {
            Some(round) => Ok(DriverOutcome::Reply(self.compute_round(&round)?)),
            None => Ok(DriverOutcome::Idle),
        }
    }

    pub fn handle_server_bytes(&mut self, data: &[u8]) -> Result<DriverOutcome, String> {
        match decode_server(data)? {
            ServerMessage::Hello { version, seed, block_count } => {
                if version != PROTOCOL_VERSION {
                    return Err(format!(
                        "server speaks protocol version {version}, this client speaks {PROTOCOL_VERSION}; reload the page"
                    ));
                }
                self.client = Some(Client::new(&seed, block_count));
                Ok(DriverOutcome::Reply(encode_client(&ClientMessage::Ready {
                    version: PROTOCOL_VERSION,
                })))
            }
            ServerMessage::Challenge(round) => Ok(DriverOutcome::Reply(self.compute_round(&round)?)),
            ServerMessage::ChecksAndNext { round, checks, next } => {
                let client = self.client.as_mut().ok_or("checks before hello")?;
                let answer = encode_client(&ClientMessage::Answer {
                    round,
                    answer: client.answer(&checks),
                });
                self.next_round = next;
                Ok(match next {
                    Some(_) => DriverOutcome::ReplyThenContinue(answer),
                    None => DriverOutcome::Reply(answer),
                })
            }
            ServerMessage::Done { accepted, detail } => {
                self.client = None;
                self.next_round = None;
                Ok(DriverOutcome::Finished { accepted, detail })
            }
        }
    }
}
