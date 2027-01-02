//! Pure-Rust HTTP/HTTPS REST client for OpenROS-Rust with real SHA-256 TOFU TLS pinning.

use std::fmt::Write as _;
use std::io::{Read, Write};
use std::net::{IpAddr, TcpStream, ToSocketAddrs};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{
    ClientConfig, ClientConnection, DigitallySignedStruct, Error, SignatureScheme, StreamOwned,
};
use serde_json::Value;
use sha2::{Digest, Sha256};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(6);
const IO_TIMEOUT: Duration = Duration::from_secs(12);

/// Result of a TLS server certificate check under TOFU pinning.
#[derive(Debug, Clone)]
pub enum TlsError {
    /// No pin stored yet; user must explicitly confirm trusting this SHA-256 fingerprint.
    UntrustedFirstUse { fingerprint: String },
    /// Stored pin does not match the presented certificate (possible MITM or cert rotation).
    FingerprintMismatch { expected: String, actual: String },
}

#[derive(Debug)]
struct TofuVerifier {
    expected_sha256: Option<String>,
    observed_sha256: Arc<Mutex<Option<String>>>,
    algorithms: rustls::crypto::WebPkiSupportedAlgorithms,
}

impl ServerCertVerifier for TofuVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        let fp = sha256_hex(end_entity.as_ref());
        if let Ok(mut slot) = self.observed_sha256.lock() {
            *slot = Some(fp.clone());
        }
        match &self.expected_sha256 {
            Some(expected) if expected.eq_ignore_ascii_case(&fp) => {
                Ok(ServerCertVerified::assertion())
            }
            Some(expected) => Err(Error::General(format!("TLS_PIN_MISMATCH:{expected}:{fp}"))),
            None => Err(Error::General(format!("TLS_PIN_REQUIRED:{fp}"))),
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &self.algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algorithms.supported_schemes()
    }
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(digest.len() * 2);
    for b in digest {
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

pub fn format_fingerprint(hex: &str) -> String {
    let upper = hex.to_ascii_uppercase();
    upper
        .as_bytes()
        .chunks(2)
        .map(|c| std::str::from_utf8(c).unwrap_or("??"))
        .collect::<Vec<_>>()
        .join(":")
}

#[derive(Debug)]
pub enum RequestError {
    Tls(TlsError),
    Http { status: u16, message: String },
    Network(String),
}

impl std::fmt::Display for RequestError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Tls(TlsError::UntrustedFirstUse { fingerprint }) => {
                write!(f, "Untrusted TLS certificate ({fingerprint})")
            }
            Self::Tls(TlsError::FingerprintMismatch { expected, actual }) => {
                write!(
                    f,
                    "TLS fingerprint mismatch! expected {expected}, got {actual}"
                )
            }
            Self::Http { status, message } => write!(f, "HTTP {status}: {message}"),
            Self::Network(msg) => write!(f, "{msg}"),
        }
    }
}

#[derive(Debug, Clone)]
pub struct RouterClient {
    pub host: String,
    pub port: u16,
    pub use_tls: bool,
    pub username: String,
    /// Kept strictly in memory for the active session.
    pub password: String,
    pub pinned_sha256: Option<String>,
}

impl RouterClient {
    pub fn endpoint_key(&self) -> String {
        format!("{}:{}", self.host.trim(), self.port)
    }

    pub fn get_json(&self, path: &str) -> Result<Value, RequestError> {
        self.request_json("GET", path, None)
    }

    pub fn post_json(&self, path: &str, body: &Value) -> Result<Value, RequestError> {
        self.request_json("POST", path, Some(body))
    }

    pub fn put_json(&self, path: &str, body: &Value) -> Result<Value, RequestError> {
        self.request_json("PUT", path, Some(body))
    }

    pub fn delete(&self, path: &str) -> Result<Value, RequestError> {
        self.request_json("DELETE", path, None)
    }

    pub fn request_json(
        &self,
        method: &str,
        path: &str,
        body: Option<&Value>,
    ) -> Result<Value, RequestError> {
        let addr_str = format!("{}:{}", self.host.trim(), self.port);
        let sock_addr = addr_str
            .to_socket_addrs()
            .map_err(|e| RequestError::Network(format!("DNS resolve failed for {addr_str}: {e}")))?
            .next()
            .ok_or_else(|| RequestError::Network(format!("no address resolved for {addr_str}")))?;

        let tcp = TcpStream::connect_timeout(&sock_addr, CONNECT_TIMEOUT)
            .map_err(|e| RequestError::Network(format!("connect {addr_str} failed: {e}")))?;
        let _ = tcp.set_read_timeout(Some(IO_TIMEOUT));
        let _ = tcp.set_write_timeout(Some(IO_TIMEOUT));

        let payload = body
            .map(|v| serde_json::to_vec(v).unwrap_or_default())
            .unwrap_or_default();
        let auth = B64.encode(format!("{}:{}", self.username, self.password));
        let host_hdr = if self.host.contains(':') && !self.host.starts_with('[') {
            format!("[{}]:{}", self.host.trim(), self.port)
        } else {
            format!("{}:{}", self.host.trim(), self.port)
        };

        let mut req = format!(
            "{method} {path} HTTP/1.1\r\n\
             Host: {host_hdr}\r\n\
             Authorization: Basic {auth}\r\n\
             X-OpenROS-Request: 1\r\n\
             Accept: application/json\r\n\
             Connection: close\r\n"
        );
        if body.is_some() {
            let _ = write!(
                req,
                "Content-Type: application/json\r\nContent-Length: {}\r\n",
                payload.len()
            );
        }
        req.push_str("\r\n");

        let raw_response = if self.use_tls {
            #[allow(deprecated)]
            let provider = Arc::new(rustls::crypto::ring::default_provider());
            let observed = Arc::new(Mutex::new(None));
            let verifier = Arc::new(TofuVerifier {
                expected_sha256: self.pinned_sha256.clone(),
                observed_sha256: Arc::clone(&observed),
                algorithms: provider.signature_verification_algorithms,
            });
            let cfg = ClientConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .map_err(|e| RequestError::Network(format!("TLS protocol init failed: {e}")))?
                .dangerous()
                .with_custom_certificate_verifier(verifier)
                .with_no_client_auth();
            let server_name = make_server_name(self.host.trim())?;
            let conn = ClientConnection::new(Arc::new(cfg), server_name)
                .map_err(|e| RequestError::Network(format!("TLS init failed: {e}")))?;
            let mut stream = StreamOwned::new(conn, tcp);
            if let Err(e) = stream
                .write_all(req.as_bytes())
                .and_then(|_| stream.flush())
            {
                return Err(map_tls_or_io_error(e, &observed, &self.pinned_sha256));
            }
            if !payload.is_empty()
                && let Err(e) = stream.write_all(&payload).and_then(|_| stream.flush())
            {
                return Err(map_tls_or_io_error(e, &observed, &self.pinned_sha256));
            }
            let mut buf = Vec::new();
            match stream.read_to_end(&mut buf) {
                Ok(_) => buf,
                Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof && !buf.is_empty() => buf,
                Err(e) => return Err(map_tls_or_io_error(e, &observed, &self.pinned_sha256)),
            }
        } else {
            let mut stream = tcp;
            stream
                .write_all(req.as_bytes())
                .and_then(|_| {
                    if !payload.is_empty() {
                        stream.write_all(&payload)?;
                    }
                    stream.flush()
                })
                .map_err(|e| RequestError::Network(format!("write failed: {e}")))?;
            let mut buf = Vec::new();
            stream
                .read_to_end(&mut buf)
                .map_err(|e| RequestError::Network(format!("read failed: {e}")))?;
            buf
        };

        let (status, resp_body) = parse_http_response(&raw_response)?;
        if !(200..300).contains(&status) {
            let msg = serde_json::from_slice::<Value>(&resp_body)
                .ok()
                .and_then(|v| v.get("message").and_then(|m| m.as_str()).map(String::from))
                .unwrap_or_else(|| String::from_utf8_lossy(&resp_body).into_owned());
            return Err(RequestError::Http {
                status,
                message: msg,
            });
        }

        if resp_body.is_empty() {
            return Ok(Value::Null);
        }
        serde_json::from_slice::<Value>(&resp_body)
            .map_err(|e| RequestError::Network(format!("invalid JSON response: {e}")))
    }
}

fn make_server_name(host: &str) -> Result<ServerName<'static>, RequestError> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        Ok(ServerName::IpAddress(ip.into()))
    } else {
        ServerName::try_from(host.to_string())
            .map_err(|e| RequestError::Network(format!("invalid TLS host '{host}': {e}")))
    }
}

fn map_tls_or_io_error(
    err: std::io::Error,
    observed: &Arc<Mutex<Option<String>>>,
    expected: &Option<String>,
) -> RequestError {
    let text = err.to_string();
    if let Some(fp) = observed.lock().ok().and_then(|g| g.clone()) {
        if let Some(exp) = expected {
            if !exp.eq_ignore_ascii_case(&fp) {
                return RequestError::Tls(TlsError::FingerprintMismatch {
                    expected: exp.clone(),
                    actual: fp,
                });
            }
        } else if text.contains("TLS_PIN_REQUIRED") || text.contains("invalid peer certificate") {
            return RequestError::Tls(TlsError::UntrustedFirstUse { fingerprint: fp });
        }
    }
    if let Some(rest) = text.split("TLS_PIN_REQUIRED:").nth(1) {
        let fp = rest.split_whitespace().next().unwrap_or("").to_string();
        return RequestError::Tls(TlsError::UntrustedFirstUse { fingerprint: fp });
    }
    RequestError::Network(format!("TLS I/O error: {text}"))
}

fn parse_http_response(raw: &[u8]) -> Result<(u16, Vec<u8>), RequestError> {
    let sep = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| RequestError::Network("malformed HTTP response".into()))?;
    let head = String::from_utf8_lossy(&raw[..sep]);
    let mut lines = head.lines();
    let status_line = lines
        .next()
        .ok_or_else(|| RequestError::Network("empty HTTP status line".into()))?;
    let status = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or_else(|| RequestError::Network(format!("bad HTTP status: {status_line}")))?;

    let is_chunked = lines.any(|l| {
        let lower = l.to_ascii_lowercase();
        lower.starts_with("transfer-encoding:") && lower.contains("chunked")
    });
    let body_raw = &raw[sep + 4..];
    let body = if is_chunked {
        decode_chunked(body_raw)
    } else {
        body_raw.to_vec()
    };
    Ok((status, body))
}

fn decode_chunked(mut data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    while let Some(pos) = data.windows(2).position(|w| w == b"\r\n") {
        let len_line = String::from_utf8_lossy(&data[..pos]);
        let size_str = len_line.split(';').next().unwrap_or("").trim();
        let Ok(chunk_len) = usize::from_str_radix(size_str, 16) else {
            break;
        };
        data = &data[pos + 2..];
        if chunk_len == 0 || data.len() < chunk_len {
            break;
        }
        out.extend_from_slice(&data[..chunk_len]);
        data = &data[chunk_len..];
        if let Some(rest) = data.strip_prefix(b"\r\n") {
            data = rest;
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_plain_and_chunked_http_responses() {
        let plain = b"HTTP/1.1 200 OK\r\nContent-Length: 11\r\n\r\n{\"ok\":true}";
        let (st, body) = parse_http_response(plain).expect("plain");
        assert_eq!(st, 200);
        assert_eq!(body, br#"{"ok":true}"#);

        let chunked = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n";
        let (st2, body2) = parse_http_response(chunked).expect("chunked");
        assert_eq!(st2, 200);
        assert_eq!(body2, b"hello world");
    }

    #[test]
    fn formats_sha256_fingerprint_with_colons() {
        assert_eq!(format_fingerprint("0a1b2c"), "0A:1B:2C");
    }
}
