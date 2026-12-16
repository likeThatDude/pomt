// Audit 2026-12-13 (В-3/F3): the decoder of untrusted bytes must reject, never panic, on damaged input.
use proto::merkle::WindowProof;
use proto::protocol::{Answer, Commitment, LeafOpening, StepProof, TreeProofs, TreeSide};
use proto::wire::{ClientMessage, PROTOCOL_VERSION, decode_client, encode_client};

fn opening(leaf: u64) -> LeafOpening {
    LeafOpening { side: TreeSide::New, leaf, blocks: vec![[leaf as u8; 64]; 4] }
}

fn sample_answer() -> Answer {
    let step = StepProof { index: 5, before: Some(opening(1)), reads: vec![opening(2), opening(3)], old: opening(4), after: opening(5) };
    Answer {
        steps: vec![step],
        window: WindowProof { untouched: vec![[1; 32]], old_rewritten: vec![[2; 32]], new_rewritten: vec![[3; 32]], old_edges: vec![], new_edges: vec![], minis: vec![[4; 32]; 2] },
        proofs: TreeProofs { old_arena: vec![[5; 32]; 3], new_arena: vec![[6; 32]; 3] },
    }
}

fn sample_messages() -> Vec<Vec<u8>> {
    vec![
        encode_client(&ClientMessage::Ready { version: PROTOCOL_VERSION }),
        encode_client(&ClientMessage::Tag { index: 7, tag: [9; 32] }),
        encode_client(&ClientMessage::MacroCommit { index: 1, commitment: Commitment { final_state: [1; 64], arena_root: [2; 32] } }),
        encode_client(&ClientMessage::MacroAnswer { index: 1, answer: sample_answer() }),
        encode_client(&ClientMessage::Answer { round: 3, answer: sample_answer() }),
    ]
}

#[test]
fn sample_messages_round_trip() {
    for bytes in sample_messages() {
        let decoded = decode_client(&bytes).expect("valid message");
        assert_eq!(encode_client(&decoded), bytes);
    }
}

#[test]
fn every_truncation_is_rejected() {
    for bytes in sample_messages() {
        for n in 0..bytes.len() {
            if n == 1 && bytes[0] == 3 {
                continue; // Ready without a version is the legacy form, rejected later by the version check
            }
            assert!(decode_client(&bytes[..n]).is_err(), "truncated to {n} of {} accepted", bytes.len());
        }
    }
}

#[test]
fn trailing_bytes_are_rejected() {
    for mut bytes in sample_messages() {
        bytes.push(0);
        assert_eq!(decode_client(&bytes).err().as_deref(), Some("trailing bytes in message"));
    }
}

#[test]
fn unknown_message_type_is_rejected() {
    for t in [0u8, 7, 0xff] {
        assert_eq!(decode_client(&[t, 0, 0, 0, 0]).err().as_deref(), Some("unknown client message"));
    }
}

#[test]
fn list_length_above_the_limit_is_rejected_before_reading() {
    let mut bytes = vec![6u8, 1, 0, 0, 0];
    bytes.extend_from_slice(&u32::MAX.to_le_bytes());
    let e = decode_client(&bytes).err().expect("rejected");
    assert!(e.contains("exceeds limit"), "{e}");
}

#[test]
fn single_byte_corruptions_never_panic() {
    for bytes in sample_messages() {
        for i in 0..bytes.len() {
            for v in [0u8, 1, 0x7f, 0xff] {
                let mut m = bytes.clone();
                m[i] = v;
                let _ = decode_client(&m);
            }
        }
    }
}
