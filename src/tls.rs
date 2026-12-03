//! Outside check: real TLS handshakes with rustls (aws-lc-rs provider).
//! Two handshakes per endpoint: one that offers ONLY the hybrid post-quantum group X25519MLKEM768
//! (success = the server supports it), and one that offers only classical groups, to read the TLS
//! version, key exchange and certificate the server falls back to.
use crate::model::{CertInfo, Endpoint};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::aws_lc_rs::{self, kx_group};
use rustls::crypto::{CryptoProvider, SupportedKxGroup};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, SignatureScheme, SupportedProtocolVersion};
use sha2::{Digest, Sha256};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::net::TcpStream;
use tokio::time::timeout;
use tokio_rustls::TlsConnector;

/// Accepts any certificate: we inspect certificates, we do not trust them, and we send no data.
#[derive(Debug)]
struct Inspect(Arc<CryptoProvider>);

impl ServerCertVerifier for Inspect {
    fn verify_server_cert(&self, _: &CertificateDer<'_>, _: &[CertificateDer<'_>], _: &ServerName<'_>, _: &[u8], _: UnixTime)
        -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(&self, m: &[u8], c: &CertificateDer<'_>, d: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(m, c, d, &self.0.signature_verification_algorithms)
    }
    fn verify_tls13_signature(&self, m: &[u8], c: &CertificateDer<'_>, d: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(m, c, d, &self.0.signature_verification_algorithms)
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

struct Hs {
    version: String,
    group: String,
    suite: String,
    cert: Option<Vec<u8>>,
}

/// What to say before TLS starts: nothing (HTTPS, Redis/MongoDB with TLS), or the database's own
/// "switch to TLS" request (PostgreSQL SSLRequest, MySQL SSL request packet).
#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Prelude { None, Postgres, Mysql }

/// Marker in errors when the server answered but has TLS switched off.
pub const NO_TLS: &str = "TLS is not enabled";

/// How long each step may wait. Scans use `WAIT`; tests pass shorter limits.
#[derive(Clone, Copy, PartialEq, Debug)]
struct Wait {
    /// the first connect that checks anything listens on the port
    reach: Duration,
    /// the connect before each handshake
    connect: Duration,
    /// each read of a database's answer before TLS starts
    reply: Duration,
    /// the TLS handshake itself
    handshake: Duration,
}

const WAIT: Wait = Wait { reach: Duration::from_secs(4), connect: Duration::from_secs(6), reply: Duration::from_secs(5), handshake: Duration::from_secs(8) };

/// PostgreSQL SSLRequest: length 8, then the request code 80877103.
const PG_SSL_REQUEST: [u8; 8] = [0, 0, 0, 8, 0x04, 0xd2, 0x16, 0x2f];

/// MySQL capability flag: the server can switch to TLS.
const CLIENT_SSL: u16 = 0x0800;

async fn prelude(s: &mut TcpStream, p: Prelude, wait: Duration) -> anyhow::Result<()> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    match p {
        Prelude::None => Ok(()),
        Prelude::Postgres => {
            s.write_all(&PG_SSL_REQUEST).await?;
            let mut b = [0u8; 1];
            timeout(wait, s.read_exact(&mut b)).await??;
            postgres_answer(b[0])
        }
        Prelude::Mysql => {
            let mut h = [0u8; 4];
            timeout(wait, s.read_exact(&mut h)).await??;
            let mut g = vec![0u8; mysql_len(h)?];
            timeout(wait, s.read_exact(&mut g)).await??;
            s.write_all(&mysql_ssl_request(h, &g)?).await?;
            Ok(())
        }
    }
}

/// The one-byte answer to an SSLRequest: 'S' starts TLS, 'N' (or an error from a server too old to
/// know SSL) means TLS is off; anything else is not PostgreSQL.
fn postgres_answer(b: u8) -> anyhow::Result<()> {
    match b {
        b'S' => Ok(()),
        b'N' | b'E' => anyhow::bail!("{NO_TLS}"),
        _ => anyhow::bail!("not a PostgreSQL server"),
    }
}

/// Payload length from a MySQL packet header (3 bytes little-endian length, 1 byte sequence number).
fn mysql_len(h: [u8; 4]) -> anyhow::Result<usize> {
    let n = u32::from_le_bytes([h[0], h[1], h[2], 0]) as usize;
    anyhow::ensure!(n > 0 && n < 65536, "not a MySQL server");
    Ok(n)
}

/// Reads the server greeting `g` (sent with header `h`) and builds the client's SSL request packet:
/// header, then capabilities, max packet size, character set and 23 zero bytes.
/// Only a protocol 10 greeting (every MySQL and MariaDB since 3.21) is read for capabilities, so
/// another service's banner is "not a MySQL server" rather than a plaintext database.
fn mysql_ssl_request(h: [u8; 4], g: &[u8]) -> anyhow::Result<Vec<u8>> {
    match g.first() {
        Some(0xff) => anyhow::bail!("the server refused the connection"),
        Some(10) => {}
        _ => anyhow::bail!("not a MySQL server"),
    }
    // protocol version, server version (NUL-terminated), connection id (4), auth data (8), filler (1), capabilities (2)
    let i = 1 + g[1..].iter().position(|b| *b == 0).ok_or_else(|| anyhow::anyhow!("not a MySQL server"))? + 1 + 4 + 8 + 1;
    anyhow::ensure!(g.len() >= i + 2, "not a MySQL server");
    let caps = u16::from_le_bytes([g[i], g[i + 1]]);
    anyhow::ensure!(caps & CLIENT_SSL != 0, "{NO_TLS}");
    let mut req = vec![32, 0, 0, h[3].wrapping_add(1)];
    req.extend_from_slice(&(u32::from(CLIENT_SSL) | 0x0200 | 0x8000 | 0x0008_0000).to_le_bytes());
    req.extend_from_slice(&(16u32 * 1024 * 1024).to_le_bytes());
    req.push(0x2d);
    req.extend_from_slice(&[0u8; 23]);
    Ok(req)
}

/// Opens the TCP connection for a probe: to `host` resolved by the system, or, with `dial`, only to
/// those addresses (already vetted by the caller; the name is not resolved again). An empty `dial`
/// connects nowhere.
async fn connect(host: &str, port: u16, dial: Option<&[IpAddr]>) -> std::io::Result<TcpStream> {
    match dial {
        None => TcpStream::connect((host, port)).await,
        Some(ips) => TcpStream::connect(&ips.iter().map(|ip| SocketAddr::new(*ip, port)).collect::<Vec<_>>()[..]).await,
    }
}

async fn handshake_with(host: &str, port: u16, dial: Option<&[IpAddr]>, pre: Prelude, groups: Vec<&'static dyn SupportedKxGroup>, versions: &[&'static SupportedProtocolVersion], wait: Wait)
    -> anyhow::Result<Hs> {
    let mut p = aws_lc_rs::default_provider();
    p.kx_groups = groups;
    let p = Arc::new(p);
    let cfg = ClientConfig::builder_with_provider(p.clone())
        .with_protocol_versions(versions)?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(Inspect(p)))
        .with_no_client_auth();
    let mut tcp = timeout(wait.connect, connect(host, port, dial)).await??;
    prelude(&mut tcp, pre, wait.reply).await?;
    let name = ServerName::try_from(host.to_string())?;
    let tls = timeout(wait.handshake, TlsConnector::from(Arc::new(cfg)).connect(name, tcp)).await??;
    let (_, c) = tls.get_ref();
    let version = match c.protocol_version() {
        Some(rustls::ProtocolVersion::TLSv1_3) => "TLS 1.3".to_string(),
        Some(rustls::ProtocolVersion::TLSv1_2) => "TLS 1.2".to_string(),
        v => format!("{:?}", v),
    };
    let group = c.negotiated_key_exchange_group().map(|g| group_name(g.name())).unwrap_or_default();
    let suite = c.negotiated_cipher_suite().map(|s| format!("{:?}", s.suite())).unwrap_or_default();
    let cert = c.peer_certificates().and_then(|cs| cs.first()).map(|d| d.as_ref().to_vec());
    Ok(Hs { version, group, suite, cert })
}

fn group_name(g: rustls::NamedGroup) -> String {
    let s = format!("{:?}", g);
    match s.as_str() {
        "secp256r1" => "ECDHE P-256".into(),
        "secp384r1" => "ECDHE P-384".into(),
        "secp521r1" => "ECDHE P-521".into(),
        "X25519MLKEM768" => "X25519MLKEM768".into(),
        "X25519" => "X25519".into(),
        other => other.to_string(),
    }
}

pub async fn probe(host: &str, port: u16) -> Endpoint {
    probe_with(host, port, Prelude::None, "").await
}

/// Like `probe`, but connects only to `addrs` (in order) and never resolves `host` again; the
/// handshakes still name `host` (SNI). The website uses it with addresses it checked are public.
pub async fn probe_at(host: &str, addrs: &[IpAddr], port: u16) -> Endpoint {
    probe_dial(host, port, Some(addrs), Prelude::None, "", WAIT).await
}

/// Like `probe`, for databases: `pre` asks the server to switch to TLS first; `proto` names the database.
pub async fn probe_with(host: &str, port: u16, pre: Prelude, proto: &str) -> Endpoint {
    probe_within(host, port, pre, proto, WAIT).await
}

async fn probe_within(host: &str, port: u16, pre: Prelude, proto: &str, wait: Wait) -> Endpoint {
    probe_dial(host, port, None, pre, proto, wait).await
}

async fn probe_dial(host: &str, port: u16, dial: Option<&[IpAddr]>, pre: Prelude, proto: &str, wait: Wait) -> Endpoint {
    let t = Instant::now();
    let mut ep = Endpoint::new(host, port, "");
    // a host that does not answer on the port is reported once, without two slow handshakes
    let down = match timeout(wait.reach, connect(host, port, dial)).await {
        Ok(Ok(_)) => None,
        Ok(Err(e)) => Some(if e.to_string().contains("refused") { "Connection refused".into() } else { e.to_string() }),
        Err(_) => Some("No answer on this port".to_string()),
    };
    if down.is_some() {
        ep.error = down;
    } else {
        let all = &[&rustls::version::TLS13, &rustls::version::TLS12][..];
        let pq = handshake_with(host, port, dial, pre, vec![kx_group::X25519MLKEM768], &[&rustls::version::TLS13], wait).await;
        let classic = handshake_with(host, port, dial, pre, vec![kx_group::X25519, kx_group::SECP256R1, kx_group::SECP384R1], all, wait).await;
        merge(&mut ep, pq, classic);
    }
    if !proto.is_empty() {
        database(&mut ep, proto);
    }
    ep.ms = t.elapsed().as_millis() as u64;
    ep
}

/// Fills in what the two handshakes found: version, group, suite and certificate from the classical
/// one (the post-quantum one when only it worked), and why, when neither worked.
fn merge(ep: &mut Endpoint, pq: anyhow::Result<Hs>, classic: anyhow::Result<Hs>) {
    ep.pq = pq.is_ok();
    match (pq, classic) {
        (_, Ok(h)) | (Ok(h), Err(_)) => {
            ep.protocol = h.version;
            ep.kx = if ep.pq { "X25519MLKEM768".into() } else { h.group };
            ep.suite = h.suite;
            ep.cert = h.cert.as_deref().map(cert_info);
        }
        (Err(_), Err(e)) => {
            let (msg, legacy) = failure(&e.to_string());
            if legacy {
                ep.protocol = "Legacy TLS".into();
            }
            ep.error = Some(msg);
        }
    }
}

/// Words for a failed handshake, and whether it means the server only speaks legacy TLS
/// (no shared ECDHE group or suite, or a protocol older than TLS 1.2).
fn failure(msg: &str) -> (String, bool) {
    if msg.contains("deadline") || msg.contains("elapsed") {
        ("No answer on this port".into(), false)
    } else if msg.contains("Connection refused") || msg.contains("actively refused") {
        // the OS's words for a closed port (Unix, Windows); a database that answered "refused" keeps its own words
        ("Connection refused".into(), false)
    } else if ["HandshakeFailure", "fatal alert: ProtocolVersion", "peer is incompatible"].iter().any(|s| msg.contains(s)) {
        ("No TLS 1.2 ECDHE or TLS 1.3: legacy RSA key exchange or an old protocol".into(), true)
    } else {
        (msg.to_string(), false)
    }
}

/// For a database: TLS switched off is a finding (plaintext), not an error, and the protocol names the database.
fn database(ep: &mut Endpoint, proto: &str) {
    ep.db = proto.to_string();
    if ep.error.as_deref().map(|e| e.contains(NO_TLS)).unwrap_or(false) {
        ep.error = None;
        ep.plaintext = true;
        ep.protocol = format!("{proto} without TLS");
        ep.kx = "none".into();
    } else if ep.error.is_none() {
        ep.protocol = format!("{proto} · {}", ep.protocol);
    }
}

/// Reads the parts of a certificate that matter here: key type and size, signature, expiry, CA flag.
pub fn cert_info(der: &[u8]) -> CertInfo {
    use x509_parser::prelude::*;
    let sha = hex::encode(Sha256::digest(der));
    let Ok((_, c)) = X509Certificate::from_der(der) else {
        return CertInfo { sha256: sha, key: "unreadable".into(), ..Default::default() };
    };
    let spki = c.public_key();
    let oid = spki.algorithm.algorithm.to_id_string();
    let (key, quantum_safe) = match oid.as_str() {
        "1.2.840.113549.1.1.1" => (match spki.parsed() { Ok(x509_parser::public_key::PublicKey::RSA(r)) => format!("RSA-{}", r.key_size()), _ => "RSA".into() }, false),
        "1.2.840.10045.2.1" => {
            let curve = spki.algorithm.parameters.as_ref().and_then(|p| p.as_oid().ok()).map(|o| o.to_id_string()).unwrap_or_default();
            (format!("ECDSA {}", match curve.as_str() { "1.2.840.10045.3.1.7" => "P-256", "1.3.132.0.34" => "P-384", "1.3.132.0.35" => "P-521", _ => "curve" }), false)
        }
        "1.3.101.112" => ("Ed25519".into(), false),
        "1.3.101.113" => ("Ed448".into(), false),
        "2.16.840.1.101.3.4.3.17" => ("ML-DSA-44".into(), true),
        "2.16.840.1.101.3.4.3.18" => ("ML-DSA-65".into(), true),
        "2.16.840.1.101.3.4.3.19" => ("ML-DSA-87".into(), true),
        o => (format!("key {}", o), false),
    };
    let sig = match c.signature_algorithm.algorithm.to_id_string().as_str() {
        "1.2.840.113549.1.1.11" => "RSA-SHA256", "1.2.840.113549.1.1.12" => "RSA-SHA384", "1.2.840.113549.1.1.13" => "RSA-SHA512",
        "1.2.840.10045.4.3.2" => "ECDSA-SHA256", "1.2.840.10045.4.3.3" => "ECDSA-SHA384", "1.3.101.112" => "Ed25519",
        "1.2.840.113549.1.1.10" => "RSA-PSS", _ => "other",
    }.to_string();
    let na = c.validity().not_after;
    let dt = na.to_datetime();
    let not_after = format!("{}-{:02}-{:02}", dt.year(), u8::from(dt.month()), dt.day());
    let cn = |n: &X509Name| n.iter_common_name().next().and_then(|a| a.as_str().ok()).map(|s| s.to_string())
        .unwrap_or_else(|| n.to_string());
    let is_ca = c.basic_constraints().ok().flatten().map(|b| b.value.ca).unwrap_or(false);
    let sans = c.subject_alternative_name().ok().flatten().map(|s| s.value.general_names.iter().filter_map(|g| match g {
        GeneralName::DNSName(n) => Some(n.to_lowercase()), _ => None }).collect()).unwrap_or_default();
    CertInfo { subject: cn(c.subject()), issuer: cn(c.issuer()), key, sig, not_after, not_after_year: dt.year(), is_ca, sha256: sha, quantum_safe, sans }
}

#[cfg(test)]
#[path = "tests/tls.rs"]
mod suite;
