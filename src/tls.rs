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

async fn handshake(host: &str, port: u16, groups: Vec<&'static dyn SupportedKxGroup>, versions: &[&'static SupportedProtocolVersion])
    -> anyhow::Result<Hs> {
    let mut p = aws_lc_rs::default_provider();
    p.kx_groups = groups;
    let p = Arc::new(p);
    let cfg = ClientConfig::builder_with_provider(p.clone())
        .with_protocol_versions(versions)?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(Inspect(p)))
        .with_no_client_auth();
    let tcp = timeout(Duration::from_secs(6), TcpStream::connect((host, port))).await??;
    let name = ServerName::try_from(host.to_string())?;
    let tls = timeout(Duration::from_secs(8), TlsConnector::from(Arc::new(cfg)).connect(name, tcp)).await??;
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
    let t = Instant::now();
    // a host that does not answer on the port is reported once, without two slow handshakes
    match timeout(Duration::from_secs(4), TcpStream::connect((host, port))).await {
        Ok(Ok(_)) => {}
        Ok(Err(e)) => {
            let mut ep = Endpoint::new(host, port, "");
            ep.error = Some(if e.to_string().contains("refused") { "Connection refused".into() } else { e.to_string() });
            ep.ms = t.elapsed().as_millis() as u64;
            return ep;
        }
        Err(_) => {
            let mut ep = Endpoint::new(host, port, "");
            ep.error = Some("No answer on this port".into());
            ep.ms = t.elapsed().as_millis() as u64;
            return ep;
        }
    }
    let all = &[&rustls::version::TLS13, &rustls::version::TLS12][..];
    let pq = handshake(host, port, vec![kx_group::X25519MLKEM768], &[&rustls::version::TLS13]).await;
    let classic = handshake(host, port, vec![kx_group::X25519, kx_group::SECP256R1, kx_group::SECP384R1], all).await;
    let mut ep = Endpoint::new(host, port, "");
    ep.pq = pq.is_ok();
    match (&pq, classic) {
        (_, Ok(h)) => {
            ep.protocol = h.version;
            ep.kx = if ep.pq { "X25519MLKEM768".into() } else { h.group };
            ep.suite = h.suite;
            ep.cert = h.cert.as_deref().map(cert_info);
        }
        (Ok(h), Err(_)) => {
            ep.protocol = h.version.clone();
            ep.kx = "X25519MLKEM768".into();
            ep.suite = h.suite.clone();
            ep.cert = h.cert.as_deref().map(cert_info);
        }
        (Err(_), Err(e)) => {
            let msg = e.to_string();
            ep.error = Some(if msg.contains("deadline") || msg.contains("elapsed") { "No answer on this port".into() }
                            else if msg.contains("refused") { "Connection refused".into() }
                            else if msg.contains("HandshakeFailure") || msg.contains("PeerIncompatible") || msg.contains("AlertReceived") {
                                ep.protocol = "Legacy TLS".into();
                                "No TLS 1.2 ECDHE or TLS 1.3: legacy RSA key exchange or an old protocol".into()
                            } else { msg });
        }
    }
    ep.ms = t.elapsed().as_millis() as u64;
    ep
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
