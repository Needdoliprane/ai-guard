//! Wire codec for the deterministic test peer. Every operation occupies one
//! complete LF-delimited frame on the private input or output of a worker.
//! The protocol version is independent of the broker execution profile.

use crate::control::{
    ControlFailure, invalid,
    session_control::{SESSION_MESSAGE_MAX_CONTENT_BYTES, canonical_uuid},
};
use sha2::{Digest, Sha256};
use uuid::Uuid;

pub fn hello(challenge: Uuid) -> String {
    format!("HELLO 1 {challenge}\n")
}

/// Digest of the verified challenge and response on this channel incarnation.
pub fn handshake_digest(challenge: Uuid, response: &str) -> anyhow::Result<String> {
    invalid(!challenge.is_nil() && response == format!("READY 1 {challenge}\n"))?;
    let mut digest = Sha256::new();
    digest.update(b"ai-guard:deterministic-peer:handshake:v1\0");
    digest.update(hello(challenge));
    digest.update(response);
    Ok(hex::encode(digest.finalize()))
}

pub fn turn(message: Uuid, intent: Uuid, rpc_id: u64, text: &str) -> anyhow::Result<String> {
    invalid(
        !message.is_nil()
            && !intent.is_nil()
            && rpc_id > 0
            && !text.is_empty()
            && text.len() <= SESSION_MESSAGE_MAX_CONTENT_BYTES
            && text
                .chars()
                .all(|c| !c.is_control() || matches!(c, '\t' | '\n')),
    )?;
    // The test wire permits any allowed UTF-8 bytes, including line breaks.
    let encoded = hex::encode(text.as_bytes());
    Ok(format!("TURN {message} {intent} {rpc_id} {encoded}\n"))
}

pub fn acknowledge(
    message: Uuid,
    intent: Uuid,
    rpc_id: u64,
    response: &str,
) -> anyhow::Result<Uuid> {
    invalid(!message.is_nil() && !intent.is_nil() && rpc_id > 0)?;
    let turn = response
        .strip_prefix(&format!("ACK {message} {intent} {rpc_id} "))
        .and_then(|s| s.strip_suffix('\n'))
        .filter(|s| s.len() == 36)
        .ok_or(ControlFailure::InvalidRequest)?;
    let turn = canonical_uuid(turn)?;
    invalid(!turn.is_nil())?;
    Ok(turn)
}

pub fn completed(message: Uuid, intent: Uuid, turn: Uuid, response: &str) -> anyhow::Result<()> {
    invalid(
        !message.is_nil()
            && !intent.is_nil()
            && !turn.is_nil()
            && response == format!("RESULT {message} {intent} {turn} OK\n"),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    const CHALLENGE: Uuid = uuid::uuid!("5464e421-00a8-484e-bc62-b50659a0fe41");
    const MESSAGE: Uuid = uuid::uuid!("1b616ee2-2583-48eb-ba40-ab6f338a2f3c");
    const INTENT: Uuid = uuid::uuid!("a61ae712-f943-4697-9503-77902ed46ae0");
    const TURN: Uuid = uuid::uuid!("70650000-0001-8000-8000-000000000007");

    #[test]
    fn handshake_requires_the_exact_challenge_and_revision() {
        let response = format!("READY 1 {CHALLENGE}\n");
        assert_eq!(hello(CHALLENGE), format!("HELLO 1 {CHALLENGE}\n"));
        assert_eq!(handshake_digest(CHALLENGE, &response).unwrap().len(), 64);
        assert!(handshake_digest(INTENT, &response).is_err());
        assert!(handshake_digest(CHALLENGE, response.trim_end()).is_err());
        assert!(handshake_digest(CHALLENGE, &format!("READY 2 {CHALLENGE}\n")).is_err());
    }

    #[test]
    fn accepts_utf8_at_byte_limit_and_preserves_line_boundaries() {
        let frame = turn(MESSAGE, INTENT, 7, "é\n\t").unwrap();
        assert_eq!(frame, format!("TURN {MESSAGE} {INTENT} 7 c3a90a09\n"));
        assert!(turn(MESSAGE, INTENT, 7, &"é".repeat(4096)).is_ok());
        assert!(turn(MESSAGE, INTENT, 7, &format!("{}a", "é".repeat(4096))).is_err());
        assert!(turn(MESSAGE, INTENT, 7, "a\0b").is_err());
        assert!(turn(MESSAGE, INTENT, 0, "x").is_err());
    }

    #[test]
    fn turn_ack_and_result_bind_distinct_complete_frames_and_all_correlations() {
        let ack = format!("ACK {MESSAGE} {INTENT} 7 {TURN}\n");
        let result = format!("RESULT {MESSAGE} {INTENT} {TURN} OK\n");
        assert_eq!(acknowledge(MESSAGE, INTENT, 7, &ack).unwrap(), TURN);
        assert!(acknowledge(MESSAGE, INTENT, 7, &result).is_err());
        assert!(acknowledge(INTENT, MESSAGE, 7, &ack).is_err());
        assert!(acknowledge(MESSAGE, INTENT, 6, &ack).is_err());
        assert!(acknowledge(MESSAGE, INTENT, 7, ack.trim_end()).is_err());
        assert!(completed(MESSAGE, INTENT, TURN, &result).is_ok());
        assert!(completed(MESSAGE, INTENT, CHALLENGE, &result).is_err());
        assert!(completed(MESSAGE, INTENT, TURN, result.trim_end()).is_err());
        assert!(completed(MESSAGE, INTENT, TURN, &ack).is_err());
    }
}
