//! Deterministic, network-independent participant for the owned conversation test.
//! Compile with stable rustc. The worker receives only application frames on stdin.

use std::{
    io::{self, BufRead, Read, Write},
    process::ExitCode,
};

const MAX_FRAME: usize = 64 * 1024;
const MAX_INSTRUCTION: usize = 8192;

fn invalid() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "invalid conversation frame")
}

fn read_frame(reader: &mut impl BufRead, line: &mut String) -> io::Result<bool> {
    line.clear();
    let read = reader.take((MAX_FRAME + 1) as u64).read_line(line)?;
    if read == 0 {
        return Ok(false);
    }
    if read > MAX_FRAME || !line.ends_with('\n') {
        return Err(invalid());
    }
    line.pop();
    Ok(true)
}

fn canonical_id(s: &str) -> bool {
    s.len() == 36
        && s != "00000000-0000-0000-0000-000000000000"
        && s.bytes().enumerate().all(|(i, b)| match i {
            8 | 13 | 18 | 23 => b == b'-',
            _ => b.is_ascii_digit() || (b'a'..=b'f').contains(&b),
        })
}

fn decode_instruction(hex: &str) -> Option<String> {
    fn nibble(b: u8) -> Option<u8> {
        match b {
            b'0'..=b'9' => Some(b - b'0'),
            b'a'..=b'f' => Some(b - b'a' + 10),
            _ => None,
        }
    }
    if hex.is_empty() || hex.len() > MAX_INSTRUCTION * 2 || !hex.len().is_multiple_of(2) {
        return None;
    }
    let bytes = hex
        .as_bytes()
        .chunks_exact(2)
        .map(|pair| Some((nibble(pair[0])? << 4) | nibble(pair[1])?))
        .collect::<Option<Vec<u8>>>()?;
    let text = String::from_utf8(bytes).ok()?;
    text.chars()
        .all(|c| !c.is_control() || matches!(c, '\t' | '\n'))
        .then_some(text)
}

fn serve(mut input: impl BufRead, mut output: impl Write, exit_before_ack: bool) -> io::Result<()> {
    let mut line = String::new();
    if !read_frame(&mut input, &mut line)? {
        return Err(invalid());
    }
    let challenge = line
        .strip_prefix("HELLO 1 ")
        .filter(|s| canonical_id(s))
        .ok_or_else(invalid)?;
    writeln!(output, "READY 1 {challenge}")?;
    output.flush()?;

    let mut last_rpc = 0;
    while read_frame(&mut input, &mut line)? {
        let mut fields = line.split(' ');
        let verb = fields.next();
        let message = fields
            .next()
            .filter(|s| canonical_id(s))
            .ok_or_else(invalid)?;
        let intent = fields
            .next()
            .filter(|s| canonical_id(s))
            .ok_or_else(invalid)?;
        let rpc = fields.next().ok_or_else(invalid)?;
        let rpc_id = rpc.parse::<u64>().map_err(|_| invalid())?;
        let text = fields.next().and_then(decode_instruction);
        if verb != Some("TURN")
            || fields.next().is_some()
            || text.is_none()
            || rpc_id <= last_rpc
            || rpc_id.to_string() != rpc
        {
            return Err(invalid());
        }
        // A separate fault-test image exits only after validating the complete
        // instruction. Nothing on stdout can then prove its receipt to the broker.
        if exit_before_ack {
            return Ok(());
        }
        // A turn identifier issued by this peer is unique on its stdio channel.
        let turn = format!(
            "7065{:04x}-0001-8000-8000-{:012x}",
            rpc_id >> 48,
            rpc_id & 0x0000_ffff_ffff_ffff
        );
        writeln!(output, "ACK {message} {intent} {rpc_id} {turn}")?;
        output.flush()?;
        writeln!(output, "RESULT {message} {intent} {turn} OK")?;
        output.flush()?;
        last_rpc = rpc_id;
    }
    Ok(())
}

fn main() -> ExitCode {
    // Never echo an input frame or its text, including on an invalid stream.
    match serve(
        io::stdin().lock(),
        io::stdout().lock(),
        cfg!(peer_exit_before_ack),
    ) {
        Ok(()) => ExitCode::SUCCESS,
        Err(_) => ExitCode::FAILURE,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    const CHALLENGE: &str = "5464e421-00a8-484e-bc62-b50659a0fe41";
    const MESSAGE: &str = "1b616ee2-2583-48eb-ba40-ab6f338a2f3c";
    const INTENT: &str = "a61ae712-f943-4697-9503-77902ed46ae0";

    #[test]
    fn exact_exchange_returns_distinct_correlated_frames() {
        let input = format!("HELLO 1 {CHALLENGE}\nTURN {MESSAGE} {INTENT} 7 c3a90a09\n");
        let mut out = Vec::new();
        serve(input.as_bytes(), &mut out, false).unwrap();
        let turn = "70650000-0001-8000-8000-000000000007";
        assert_eq!(
            String::from_utf8(out).unwrap(),
            format!(
                "READY 1 {CHALLENGE}\nACK {MESSAGE} {INTENT} 7 {turn}\nRESULT {MESSAGE} {INTENT} {turn} OK\n"
            )
        );
    }

    #[test]
    fn cut_image_exits_after_reading_the_turn_without_an_ack_or_result() {
        let input = format!("HELLO 1 {CHALLENGE}\nTURN {MESSAGE} {INTENT} 7 c3a90a09\n");
        let mut out = Vec::new();
        serve(input.as_bytes(), &mut out, true).unwrap();
        assert_eq!(
            String::from_utf8(out).unwrap(),
            format!("READY 1 {CHALLENGE}\n")
        );
    }

    #[test]
    fn invalid_or_partial_frames_never_get_an_ack() {
        for body in [
            "",
            "ff",
            "00",
            "6",
            "6G",
            "6100",
            "61 extra",
            &"61".repeat(8193),
        ] {
            let input = format!("HELLO 1 {CHALLENGE}\nTURN {MESSAGE} {INTENT} 7 {body}\n");
            let mut out = Vec::new();
            assert!(serve(input.as_bytes(), &mut out, false).is_err());
            assert_eq!(
                String::from_utf8(out).unwrap(),
                format!("READY 1 {CHALLENGE}\n")
            );
        }
        let input = format!("HELLO 1 {CHALLENGE}\nTURN {MESSAGE} {INTENT} 7 61");
        let mut out = Vec::new();
        assert!(serve(input.as_bytes(), &mut out, false).is_err());
        assert_eq!(
            String::from_utf8(out).unwrap(),
            format!("READY 1 {CHALLENGE}\n")
        );
    }

    #[test]
    fn wrong_version_and_repeated_rpc_are_rejected() {
        let mut out = Vec::new();
        assert!(serve(format!("HELLO 2 {CHALLENGE}\n").as_bytes(), &mut out, false).is_err());
        assert!(out.is_empty());
        let turn = format!("TURN {MESSAGE} {INTENT} 1 61\n");
        let input = format!("HELLO 1 {CHALLENGE}\n{turn}{turn}");
        assert!(serve(input.as_bytes(), &mut out, false).is_err());
        assert_eq!(String::from_utf8(out).unwrap().lines().count(), 3);
    }
}
