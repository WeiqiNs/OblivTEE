//! The real attester: asks the Confidential Space launcher for a PKI token over its local Unix socket
//! (`POST /v1/token` on `/run/container_launcher/teeserver.sock`, see `docs/attestation.md`). Standard library only:
//! one HTTP/1.1 request with `Connection: close`, reading the reply to the end of the stream, plain or chunked, with
//! read and write timeouts so a stalled launcher cannot block a caller forever.

use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;

use serde::Serialize;

use crate::Attester;
use crate::error::AttestError;

/// The launcher's socket inside a Confidential Space VM.
pub const LAUNCHER_SOCKET: &str = "/run/container_launcher/teeserver.sock";

/// How long one read or write to the launcher may block.
const IO_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

/// Requests PKI tokens from the Confidential Space launcher.
#[derive(Clone, Debug)]
pub struct ConfidentialSpace {
    socket: PathBuf,
}

impl Default for ConfidentialSpace {
    fn default() -> Self {
        Self {
            socket: PathBuf::from(LAUNCHER_SOCKET),
        }
    }
}

#[derive(Serialize)]
struct TokenRequest<'a> {
    audience: &'a str,
    token_type: &'static str,
    nonces: &'a [String],
}

fn failed(context: &str, error: impl std::fmt::Display) -> AttestError {
    AttestError::Attester(format!("{context}: {error}"))
}

impl ConfidentialSpace {
    /// An attester talking to the launcher at `socket` (tests point it at a fake launcher).
    #[must_use]
    pub fn at(socket: impl Into<PathBuf>) -> Self {
        Self {
            socket: socket.into(),
        }
    }
}

/// Decodes an HTTP/1.1 chunked body.
fn dechunk(mut body: &[u8]) -> Result<Vec<u8>, AttestError> {
    let mut out = Vec::new();
    loop {
        let line_end = body
            .windows(2)
            .position(|w| w == b"\r\n")
            .ok_or_else(|| failed("chunk", "no size line"))?;
        let size_text = std::str::from_utf8(body.get(..line_end).unwrap_or_default())
            .map_err(|e| failed("chunk", e))?;
        let size = usize::from_str_radix(size_text.split(';').next().unwrap_or("").trim(), 16)
            .map_err(|e| failed("chunk size", e))?;
        let rest = body.get(line_end + 2..).unwrap_or_default();
        if size == 0 {
            return Ok(out);
        }
        out.extend_from_slice(
            rest.get(..size)
                .ok_or_else(|| failed("chunk", "truncated"))?,
        );
        body = rest
            .get(size + 2..)
            .ok_or_else(|| failed("chunk", "truncated"))?;
    }
}

/// Splits a raw HTTP response into status code and body.
fn parse_response(raw: &[u8]) -> Result<(u16, Vec<u8>), AttestError> {
    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| failed("response", "no header end"))?;
    let head = std::str::from_utf8(raw.get(..split).unwrap_or_default())
        .map_err(|e| failed("response", e))?;
    let body = raw.get(split + 4..).unwrap_or_default();
    let mut lines = head.split("\r\n");
    let status = lines
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|code| code.parse().ok())
        .ok_or_else(|| failed("response", "no status"))?;
    let chunked = lines.any(|line| {
        let lower = line.to_ascii_lowercase();
        lower.starts_with("transfer-encoding:") && lower.contains("chunked")
    });
    Ok((
        status,
        if chunked {
            dechunk(body)?
        } else {
            body.to_vec()
        },
    ))
}

impl Attester for ConfidentialSpace {
    fn token(&self, audience: &str, nonces: &[String]) -> Result<String, AttestError> {
        let body = serde_json::to_vec(&TokenRequest {
            audience,
            token_type: "PKI",
            nonces,
        })
        .map_err(|e| failed("encoding the request", e))?;
        let mut stream = UnixStream::connect(&self.socket)
            .map_err(|e| failed("connecting to the launcher", e))?;
        stream
            .set_read_timeout(Some(IO_TIMEOUT))
            .and_then(|()| stream.set_write_timeout(Some(IO_TIMEOUT)))
            .map_err(|e| failed("setting timeouts", e))?;
        let head = format!(
            "POST /v1/token HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        );
        stream
            .write_all(head.as_bytes())
            .and_then(|()| stream.write_all(&body))
            .map_err(|e| failed("sending", e))?;
        let mut raw = Vec::new();
        stream
            .read_to_end(&mut raw)
            .map_err(|e| failed("reading", e))?;
        let (status, reply) = parse_response(&raw)?;
        if status != 200 {
            let detail = String::from_utf8_lossy(&reply);
            return Err(failed(
                "the launcher refused",
                format!("HTTP {status}: {}", detail.trim()),
            ));
        }
        Ok(String::from_utf8(reply)
            .map_err(|e| failed("token", e))?
            .trim()
            .to_owned())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::net::UnixListener;

    fn fake_launcher(reply: &'static [u8]) -> (PathBuf, std::thread::JoinHandle<Vec<u8>>) {
        let path = std::env::temp_dir().join(format!(
            "oblivtee-launcher-{}-{}",
            std::process::id(),
            reply.len()
        ));
        let _ = std::fs::remove_file(&path);
        let listener = UnixListener::bind(&path).unwrap();
        let handle = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            // Read the whole request (headers, then Content-Length bytes) before replying: closing with request bytes
            // still unread makes the kernel reset the connection, which the client would see as a read error.
            let mut request = Vec::new();
            let mut buffer = [0u8; 4096];
            loop {
                let n = stream.read(&mut buffer).unwrap();
                request.extend_from_slice(&buffer[..n]);
                let text = String::from_utf8_lossy(&request);
                if let Some(end) = text.find("\r\n\r\n") {
                    let length: usize = text
                        .lines()
                        .find_map(|line| line.strip_prefix("Content-Length: "))
                        .map_or(0, |value| value.trim().parse().unwrap());
                    if request.len() >= end + 4 + length {
                        break;
                    }
                }
                assert!(n > 0, "the client closed before sending a whole request");
            }
            stream.write_all(reply).unwrap();
            request
        });
        (path, handle)
    }

    #[test]
    fn requests_a_pki_token_with_the_nonces_and_reads_plain_or_chunked_replies() {
        let (path, launcher) =
            fake_launcher(b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\nheader.pa");
        let token = ConfidentialSpace::at(&path)
            .token("aud", &["aa".repeat(32)])
            .unwrap();
        assert_eq!(token, "header.pa");
        let request = String::from_utf8(launcher.join().unwrap()).unwrap();
        assert!(request.starts_with("POST /v1/token HTTP/1.1\r\n"));
        assert!(request.contains(r#""token_type":"PKI""#) && request.contains(&"aa".repeat(32)));
        std::fs::remove_file(&path).unwrap();

        let (path, launcher) =
            fake_launcher(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nabc.\r\n3\r\ndef\r\n0\r\n\r\n");
        assert_eq!(
            ConfidentialSpace::at(&path).token("aud", &[]).unwrap(),
            "abc.def"
        );
        let _ = launcher.join();
        std::fs::remove_file(&path).unwrap();
    }

    #[test]
    fn a_refusal_or_missing_launcher_is_an_attester_error() {
        let (path, launcher) =
            fake_launcher(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 3\r\n\r\nbad");
        assert!(matches!(
            ConfidentialSpace::at(&path).token("aud", &[]),
            Err(AttestError::Attester(_))
        ));
        let _ = launcher.join();
        std::fs::remove_file(&path).unwrap();
        assert!(matches!(
            ConfidentialSpace::at("/nonexistent/socket").token("aud", &[]),
            Err(AttestError::Attester(_))
        ));
    }
}
