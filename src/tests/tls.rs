//! Tests for `tls` (a child module of it, so private items are reachable via `super::`).
//! Pure tests for certificate reading, database preludes and the verdict, then whole probes against
//! rustls servers and plain-TCP mocks on 127.0.0.1. Certificates and keys are generated per test.
use super::*;
use proptest::prelude::*;
use rcgen::{BasicConstraints, CertificateParams, DistinguishedName, DnType, IsCa, Issuer, KeyPair, RsaKeySize, SanType, SignatureAlgorithm};
use rustls::crypto::aws_lc_rs::cipher_suite;
use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::{ServerConfig, SupportedCipherSuite};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::mpsc;

// ---------- certificates ----------

/// A generated certificate (DER) and its PKCS#8 private key (DER). Lives only in memory.
#[derive(Clone)]
struct Made {
    der: Vec<u8>,
    key: Vec<u8>,
}

fn dn(cn: &str) -> DistinguishedName {
    let mut d = DistinguishedName::new();
    d.push(DnType::CommonName, cn);
    d
}

fn keypair(alg: &'static SignatureAlgorithm, rsa: Option<RsaKeySize>) -> KeyPair {
    match rsa { Some(size) => KeyPair::generate_rsa_for(alg, size), None => KeyPair::generate_for(alg) }.unwrap()
}

/// A self-signed certificate for `api.example.test`, adjusted by `edit`.
fn self_signed(alg: &'static SignatureAlgorithm, rsa: Option<RsaKeySize>, edit: impl FnOnce(&mut CertificateParams)) -> Made {
    let kp = keypair(alg, rsa);
    let mut p = CertificateParams::new(vec!["api.example.test".to_string()]).unwrap();
    p.distinguished_name = dn("api.example.test");
    edit(&mut p);
    Made { der: p.self_signed(&kp).unwrap().der().to_vec(), key: kp.serialize_der() }
}

fn ecdsa() -> Made { self_signed(&rcgen::PKCS_ECDSA_P256_SHA256, None, |_| {}) }

/// A leaf (RSA-2048) for `db.example.internal` signed by an ECDSA P-384 CA: returns (leaf, CA).
fn ca_signed_rsa_leaf() -> (Made, Made) {
    let ca_key = keypair(&rcgen::PKCS_ECDSA_P384_SHA384, None);
    let mut ca = CertificateParams::default();
    ca.distinguished_name = dn("Example Test Root CA");
    ca.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let ca_der = ca.self_signed(&ca_key).unwrap().der().to_vec();
    let issuer = Issuer::new(ca, &ca_key);
    let leaf_key = keypair(&rcgen::PKCS_RSA_SHA256, Some(RsaKeySize::_2048));
    let mut leaf = CertificateParams::new(vec!["db.example.internal".to_string(), "DB-Replica.Example.Internal".to_string()]).unwrap();
    leaf.distinguished_name = dn("db.example.internal");
    leaf.not_after = rcgen::date_time_ymd(2030, 7, 4);
    let der = leaf.signed_by(&leaf_key, &issuer).unwrap().der().to_vec();
    (Made { der, key: leaf_key.serialize_der() }, Made { der: ca_der, key: ca_key.serialize_der() })
}

fn sha_hex(b: &[u8]) -> String { hex::encode(Sha256::digest(b)) }

#[test]
fn reads_an_ecdsa_p256_certificate() {
    let m = self_signed(&rcgen::PKCS_ECDSA_P256_SHA256, None, |p| {
        p.subject_alt_names.push(SanType::DnsName("www.example.test".try_into().unwrap()));
        p.not_after = rcgen::date_time_ymd(2031, 3, 5);
    });
    let c = cert_info(&m.der);
    assert_eq!(c.key, "ECDSA P-256");
    assert_eq!(c.sig, "ECDSA-SHA256");
    assert_eq!(c.subject, "api.example.test");
    assert_eq!(c.issuer, "api.example.test", "self-signed: issuer is the subject");
    assert_eq!(c.not_after, "2031-03-05", "month and day are zero-padded");
    assert_eq!(c.not_after_year, 2031);
    assert_eq!(c.sans, vec!["api.example.test".to_string(), "www.example.test".to_string()]);
    assert!(!c.is_ca);
    assert!(!c.quantum_safe);
    assert_eq!(c.sha256, sha_hex(&m.der));
}

#[test]
fn reads_ecdsa_p384_and_p521_curves() {
    let c = cert_info(&self_signed(&rcgen::PKCS_ECDSA_P384_SHA384, None, |_| {}).der);
    assert_eq!((c.key.as_str(), c.sig.as_str()), ("ECDSA P-384", "ECDSA-SHA384"));
    let c = cert_info(&self_signed(&rcgen::PKCS_ECDSA_P521_SHA256, None, |_| {}).der);
    assert_eq!((c.key.as_str(), c.sig.as_str()), ("ECDSA P-521", "ECDSA-SHA256"));
}

#[test]
fn reads_rsa_key_size_and_signature_hash() {
    let c = cert_info(&self_signed(&rcgen::PKCS_RSA_SHA256, Some(RsaKeySize::_2048), |_| {}).der);
    assert_eq!((c.key.as_str(), c.sig.as_str()), ("RSA-2048", "RSA-SHA256"));
    let c = cert_info(&self_signed(&rcgen::PKCS_RSA_SHA384, Some(RsaKeySize::_3072), |_| {}).der);
    assert_eq!((c.key.as_str(), c.sig.as_str()), ("RSA-3072", "RSA-SHA384"));
    let c = cert_info(&self_signed(&rcgen::PKCS_RSA_SHA512, Some(RsaKeySize::_2048), |_| {}).der);
    assert_eq!(c.sig, "RSA-SHA512");
    assert!(!c.quantum_safe);
}

#[test]
fn reads_ed25519_certificates() {
    let c = cert_info(&self_signed(&rcgen::PKCS_ED25519, None, |_| {}).der);
    assert_eq!((c.key.as_str(), c.sig.as_str(), c.quantum_safe), ("Ed25519", "Ed25519", false));
}

#[test]
fn ml_dsa_certificates_are_quantum_safe() {
    for (alg, want) in [(&rcgen::PKCS_ML_DSA_44, "ML-DSA-44"), (&rcgen::PKCS_ML_DSA_65, "ML-DSA-65"), (&rcgen::PKCS_ML_DSA_87, "ML-DSA-87")] {
        let c = cert_info(&self_signed(alg, None, |_| {}).der);
        assert_eq!(c.key, want);
        assert!(c.quantum_safe, "{want}");
    }
}

#[test]
fn reads_issuer_ca_flag_and_lowercased_dns_names_of_a_ca_signed_certificate() {
    let (leaf, ca) = ca_signed_rsa_leaf();
    let c = cert_info(&leaf.der);
    assert_eq!(c.subject, "db.example.internal");
    assert_eq!(c.issuer, "Example Test Root CA");
    assert_eq!(c.key, "RSA-2048");
    assert_eq!(c.sig, "ECDSA-SHA384", "the signature is the CA's");
    assert_eq!(c.not_after, "2030-07-04");
    assert_eq!(c.sans, vec!["db.example.internal".to_string(), "db-replica.example.internal".to_string()]);
    assert!(!c.is_ca);
    let ca = cert_info(&ca.der);
    assert!(ca.is_ca);
    assert_eq!((ca.subject.as_str(), ca.issuer.as_str()), ("Example Test Root CA", "Example Test Root CA"));
}

#[test]
fn keeps_only_dns_names_from_the_subject_alternative_names() {
    let m = self_signed(&rcgen::PKCS_ECDSA_P256_SHA256, None, |p| {
        p.subject_alt_names = vec![
            SanType::IpAddress("127.0.0.1".parse().unwrap()),
            SanType::Rfc822Name("ops@example.org".try_into().unwrap()),
            SanType::DnsName("*.Example.ORG".try_into().unwrap()),
            SanType::URI("https://example.org/".try_into().unwrap()),
        ];
    });
    assert_eq!(cert_info(&m.der).sans, vec!["*.example.org".to_string()]);
    let none = self_signed(&rcgen::PKCS_ECDSA_P256_SHA256, None, |p| p.subject_alt_names.clear());
    assert!(cert_info(&none.der).sans.is_empty());
}

#[test]
fn falls_back_to_the_whole_name_when_there_is_no_common_name() {
    let m = self_signed(&rcgen::PKCS_ECDSA_P256_SHA256, None, |p| {
        let mut d = DistinguishedName::new();
        d.push(DnType::OrganizationName, "Example Org");
        p.distinguished_name = d;
    });
    let c = cert_info(&m.der);
    assert_eq!(c.subject, "O=Example Org");
    assert_eq!(c.issuer, "O=Example Org");
}

#[test]
fn reports_an_expired_certificate_with_its_real_dates() {
    let m = self_signed(&rcgen::PKCS_ECDSA_P256_SHA256, None, |p| {
        p.not_before = rcgen::date_time_ymd(2019, 1, 1);
        p.not_after = rcgen::date_time_ymd(2020, 1, 1);
    });
    let c = cert_info(&m.der);
    assert_eq!((c.not_after.as_str(), c.not_after_year), ("2020-01-01", 2020));
    assert_eq!(c.key, "ECDSA P-256");
}

#[test]
fn unreadable_bytes_give_an_unreadable_certificate_with_its_hash() {
    let c = cert_info(&[]);
    assert_eq!(c.key, "unreadable");
    assert_eq!(c.sha256, "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
    assert_eq!((c.subject.as_str(), c.issuer.as_str(), c.sig.as_str(), c.not_after.as_str()), ("", "", "", ""));
    assert_eq!(c.not_after_year, 0);
    assert!(c.sans.is_empty() && !c.is_ca && !c.quantum_safe);
    let pem = crate::testkit::self_signed(&["localhost"]).0;
    assert_eq!(cert_info(pem.as_bytes()).key, "unreadable", "PEM text is not DER");
}

// ---------- pure: database preludes ----------

#[test]
fn postgres_ssl_request_is_the_standard_eight_bytes() {
    assert_eq!(PG_SSL_REQUEST, [0, 0, 0, 8, 4, 210, 22, 47]);
    assert_eq!(u32::from_be_bytes([4, 210, 22, 47]), 80877103);
}

#[test]
fn postgres_answer_s_starts_tls_and_n_or_e_means_tls_is_off() {
    assert!(postgres_answer(b'S').is_ok());
    assert_eq!(postgres_answer(b'N').unwrap_err().to_string(), NO_TLS);
    assert_eq!(postgres_answer(b'E').unwrap_err().to_string(), NO_TLS);
}

#[test]
fn postgres_answer_from_something_else_is_not_mistaken_for_plaintext_postgres() {
    // regression: any byte other than 'S' used to mean "PostgreSQL without TLS"
    for b in [b'H', b's', 0u8, 0x16, 0xff] {
        assert_eq!(postgres_answer(b).unwrap_err().to_string(), "not a PostgreSQL server", "{b:#x}");
    }
}

/// A MySQL server greeting (protocol 10) with `caps` as the lower capability flags, sent as packet `seq`.
fn mysql_greeting(caps: u16, seq: u8) -> Vec<u8> {
    let mut g = vec![10u8];
    g.extend_from_slice(b"8.0.40-example\0");
    g.extend_from_slice(&7u32.to_le_bytes());
    g.extend_from_slice(b"abcdefgh");
    g.push(0);
    g.extend_from_slice(&caps.to_le_bytes());
    g.push(0x2d);
    g.extend_from_slice(&2u16.to_le_bytes());
    g.extend_from_slice(&0x81ffu16.to_le_bytes());
    g.push(21);
    g.extend_from_slice(&[0; 10]);
    g.extend_from_slice(b"ijklmnopqrst\0");
    g.extend_from_slice(b"caching_sha2_password\0");
    let mut p = (g.len() as u32).to_le_bytes()[..3].to_vec();
    p.push(seq);
    p.extend(g);
    p
}

const CAPS_TLS: u16 = 0xffff;
const CAPS_NO_TLS: u16 = 0xf7ff;

fn split(p: &[u8]) -> ([u8; 4], &[u8]) { (p[..4].try_into().unwrap(), &p[4..]) }

/// The SSL request the client must send after a greeting numbered `seq`.
fn expected_mysql_request(seq: u8) -> Vec<u8> {
    let mut want = vec![32, 0, 0, seq];
    want.extend_from_slice(&[0x00, 0x8a, 0x08, 0x00]); // CLIENT_SSL | PROTOCOL_41 | SECURE_CONNECTION | PLUGIN_AUTH
    want.extend_from_slice(&[0x00, 0x00, 0x00, 0x01]); // max packet 16 MiB
    want.push(0x2d); // utf8mb4
    want.extend_from_slice(&[0; 23]);
    want
}

#[test]
fn mysql_ssl_request_answers_the_greeting_with_the_next_sequence_number() {
    let p = mysql_greeting(CAPS_TLS, 0);
    let (h, g) = split(&p);
    assert_eq!(mysql_len(h).unwrap(), g.len());
    let req = mysql_ssl_request(h, g).unwrap();
    assert_eq!(req.len(), 36);
    assert_eq!(req, expected_mysql_request(1));
    let p = mysql_greeting(CAPS_TLS, 255);
    let (h, g) = split(&p);
    assert_eq!(mysql_ssl_request(h, g).unwrap()[3], 0, "the sequence number wraps");
}

#[test]
fn mysql_without_client_ssl_means_tls_is_off() {
    let p = mysql_greeting(CAPS_NO_TLS, 0);
    let (h, g) = split(&p);
    assert_eq!(mysql_ssl_request(h, g).unwrap_err().to_string(), NO_TLS);
    let p = mysql_greeting(CLIENT_SSL, 0);
    let (h, g) = split(&p);
    assert!(mysql_ssl_request(h, g).is_ok(), "CLIENT_SSL alone is enough");
}

#[test]
fn mysql_error_packet_means_the_server_refused_us() {
    let mut g = vec![0xff, 0x6a, 0x04];
    g.extend_from_slice(b"Host is not allowed to connect to this MySQL server");
    assert_eq!(mysql_ssl_request([g.len() as u8, 0, 0, 0], &g).unwrap_err().to_string(), "the server refused the connection");
}

#[test]
fn malformed_mysql_greetings_are_not_mysql() {
    let h = [0u8; 4];
    assert_eq!(mysql_ssl_request(h, &[]).unwrap_err().to_string(), "not a MySQL server");
    assert_eq!(mysql_ssl_request(h, &[10]).unwrap_err().to_string(), "not a MySQL server");
    assert_eq!(mysql_ssl_request(h, b"\x0a8.0.40 with no terminator").unwrap_err().to_string(), "not a MySQL server");
    // version, NUL, then one byte short of the capability flags
    let mut g = b"\x0a8.0\0".to_vec();
    g.extend_from_slice(&[0; 4 + 8 + 1 + 1]);
    assert_eq!(mysql_ssl_request(h, &g).unwrap_err().to_string(), "not a MySQL server");
    g.push(0x08); // now exactly long enough: capabilities = 0x0800
    assert!(mysql_ssl_request(h, &g).is_ok());
}

#[test]
fn another_services_banner_on_a_mysql_port_is_not_a_plaintext_mysql() {
    // long enough to reach the capability bytes, which are zero: read as MySQL it would be "TLS is not enabled" (D1)
    let mut g = b"SSH-2.0-OpenSSH_9.6\0".to_vec();
    g.extend_from_slice(&[0; 4 + 8 + 1 + 2]);
    assert_eq!(mysql_ssl_request([0; 4], &g).unwrap_err().to_string(), "not a MySQL server");
    g[0] = 9; // protocol 9 (MySQL 3.20 and older) has a different greeting layout
    assert_eq!(mysql_ssl_request([0; 4], &g).unwrap_err().to_string(), "not a MySQL server");
    g[0] = 10;
    assert_eq!(mysql_ssl_request([0; 4], &g).unwrap_err().to_string(), NO_TLS, "the same bytes as a protocol 10 greeting");
}

#[test]
fn mysql_packet_length_must_be_between_1_and_65535() {
    assert_eq!(mysql_len([0, 0, 0, 0]).unwrap_err().to_string(), "not a MySQL server");
    assert_eq!(mysql_len([1, 0, 0, 9]).unwrap(), 1, "the sequence byte is not part of the length");
    assert_eq!(mysql_len([0xff, 0xff, 0, 0]).unwrap(), 65535);
    assert_eq!(mysql_len([0, 0, 1, 0]).unwrap_err().to_string(), "not a MySQL server");
    assert_eq!(mysql_len(*b"HTTP").unwrap_err().to_string(), "not a MySQL server");
    assert_eq!(mysql_len(*b"SSH-").unwrap_err().to_string(), "not a MySQL server");
}

// ---------- pure: verdict ----------

fn hs(version: &str, group: &str, cert: Option<Vec<u8>>) -> anyhow::Result<Hs> {
    Ok(Hs { version: version.into(), group: group.into(), suite: format!("{version} suite"), cert })
}

fn fail(msg: &str) -> anyhow::Result<Hs> { Err(anyhow::anyhow!(msg.to_string())) }

fn merged(pq: anyhow::Result<Hs>, classic: anyhow::Result<Hs>) -> Endpoint {
    let mut ep = Endpoint::new("api.example.test", 443, "");
    merge(&mut ep, pq, classic);
    ep
}

#[test]
fn both_handshakes_working_is_post_quantum_with_the_classical_details() {
    let cert = ecdsa();
    let ep = merged(hs("TLS 1.3", "X25519MLKEM768", None), hs("TLS 1.2", "X25519", Some(cert.der.clone())));
    assert!(ep.pq);
    assert_eq!(ep.kx, "X25519MLKEM768");
    assert_eq!(ep.protocol, "TLS 1.2");
    assert_eq!(ep.suite, "TLS 1.2 suite");
    assert_eq!(ep.cert.unwrap().sha256, sha_hex(&cert.der));
    assert_eq!(ep.error, None);
}

#[test]
fn only_the_classical_handshake_working_is_classical() {
    let ep = merged(fail("received fatal alert: HandshakeFailure"), hs("TLS 1.3", "ECDHE P-256", None));
    assert!(!ep.pq);
    assert_eq!(ep.kx, "ECDHE P-256");
    assert_eq!(ep.protocol, "TLS 1.3");
    assert!(ep.cert.is_none());
    assert_eq!(ep.error, None, "a failed post-quantum handshake is a result, not an error");
}

#[test]
fn only_the_post_quantum_handshake_working_still_reports_the_server() {
    let ep = merged(hs("TLS 1.3", "X25519MLKEM768", Some(b"junk".to_vec())), fail("received fatal alert: HandshakeFailure"));
    assert!(ep.pq);
    assert_eq!((ep.protocol.as_str(), ep.kx.as_str(), ep.suite.as_str()), ("TLS 1.3", "X25519MLKEM768", "TLS 1.3 suite"));
    assert_eq!(ep.cert.unwrap().key, "unreadable");
    assert_eq!(ep.error, None);
}

#[test]
fn both_handshakes_failing_reports_the_classical_failure() {
    let ep = merged(fail("deadline has elapsed"), fail("received fatal alert: HandshakeFailure"));
    assert_eq!(ep.protocol, "Legacy TLS");
    assert_eq!(ep.error.as_deref(), Some("No TLS 1.2 ECDHE or TLS 1.3: legacy RSA key exchange or an old protocol"));
    assert!(!ep.pq && ep.kx.is_empty() && ep.cert.is_none());
    let ep = merged(fail("received fatal alert: HandshakeFailure"), fail("tls handshake eof"));
    assert_eq!((ep.protocol.as_str(), ep.error.as_deref()), ("", Some("tls handshake eof")));
}

#[test]
fn failures_are_put_in_words() {
    let legacy = "No TLS 1.2 ECDHE or TLS 1.3: legacy RSA key exchange or an old protocol";
    for (msg, want, is_legacy) in [
        ("deadline has elapsed", "No answer on this port", false),
        ("Connection refused (os error 61)", "Connection refused", false),
        ("Connection refused (os error 111)", "Connection refused", false),
        ("No connection could be made because the target machine actively refused it. (os error 10061)", "Connection refused", false),
        // regression: a MySQL error packet used to be reported as a closed port
        ("the server refused the connection", "the server refused the connection", false),
        ("received fatal alert: HandshakeFailure", legacy, true),
        ("received fatal alert: ProtocolVersion", legacy, true),
        ("peer is incompatible: ServerDoesNotSupportTls12Or13", legacy, true),
        ("peer is incompatible: NoKxGroupsInCommon", legacy, true),
        ("received corrupt message of type InvalidContentType", "received corrupt message of type InvalidContentType", false),
        ("received fatal alert: InternalError", "received fatal alert: InternalError", false),
        ("tls handshake eof", "tls handshake eof", false),
        (NO_TLS, NO_TLS, false),
    ] {
        assert_eq!(failure(msg), (want.to_string(), is_legacy), "{msg}");
    }
}

#[test]
fn database_with_tls_off_is_plaintext_not_an_error() {
    let mut ep = Endpoint::new("db.example.internal", 5432, "");
    ep.error = Some(NO_TLS.into());
    database(&mut ep, "PostgreSQL");
    assert_eq!(ep.error, None);
    assert!(ep.plaintext);
    assert_eq!((ep.db.as_str(), ep.protocol.as_str(), ep.kx.as_str()), ("PostgreSQL", "PostgreSQL without TLS", "none"));
}

#[test]
fn database_with_tls_names_the_database_in_the_protocol() {
    let mut ep = merged(hs("TLS 1.3", "", None), hs("TLS 1.3", "X25519", None));
    database(&mut ep, "MySQL");
    assert_eq!((ep.db.as_str(), ep.protocol.as_str(), ep.plaintext), ("MySQL", "MySQL · TLS 1.3", false));
}

#[test]
fn database_errors_keep_the_database_kind_and_the_legacy_marker() {
    let mut ep = merged(fail("x"), fail("received fatal alert: HandshakeFailure"));
    database(&mut ep, "MySQL");
    assert_eq!((ep.db.as_str(), ep.protocol.as_str(), ep.plaintext), ("MySQL", "Legacy TLS", false));
    assert!(ep.error.is_some());
}

#[test]
fn group_names_are_spelled_for_people() {
    use rustls::NamedGroup as G;
    for (g, want) in [(G::secp256r1, "ECDHE P-256"), (G::secp384r1, "ECDHE P-384"), (G::secp521r1, "ECDHE P-521"),
                      (G::X25519, "X25519"), (G::X25519MLKEM768, "X25519MLKEM768"), (G::MLKEM768, "MLKEM768"), (G::FFDHE2048, "FFDHE2048")] {
        assert_eq!(group_name(g), want);
    }
}

#[test]
fn default_waits_are_the_scan_values() {
    assert_eq!(WAIT, Wait { reach: Duration::from_secs(4), connect: Duration::from_secs(6), reply: Duration::from_secs(5), handshake: Duration::from_secs(8) });
}

// ---------- properties ----------

proptest! {
    #![proptest_config(ProptestConfig { cases: 128, ..ProptestConfig::default() })]

    #[test]
    fn cert_info_never_panics_on_random_bytes(b in proptest::collection::vec(any::<u8>(), 0..600)) {
        let c = cert_info(&b);
        prop_assert_eq!(c.key, "unreadable");
        prop_assert_eq!(c.sha256, sha_hex(&b));
    }

    #[test]
    fn mysql_ssl_request_never_panics_and_always_asks_for_tls(seq in any::<u8>(), g in proptest::collection::vec(any::<u8>(), 0..80)) {
        if let Ok(req) = mysql_ssl_request([g.len() as u8, 0, 0, seq], &g) {
            prop_assert_eq!(req, expected_mysql_request(seq.wrapping_add(1)));
        }
    }

    #[test]
    fn failure_is_legacy_only_with_a_marker_and_otherwise_keeps_the_message(msg in "[ -~]{0,60}") {
        let (text, legacy) = failure(&msg);
        let marked = ["HandshakeFailure", "fatal alert: ProtocolVersion", "peer is incompatible"].iter().any(|s| msg.contains(s));
        let timed = msg.contains("deadline") || msg.contains("elapsed") || msg.contains("Connection refused") || msg.contains("actively refused");
        prop_assert_eq!(legacy, marked && !timed);
        if !marked && !timed { prop_assert_eq!(text, msg); }
    }
}

#[test]
fn cert_info_never_panics_on_a_damaged_certificate() {
    let der = ca_signed_rsa_leaf().0.der;
    proptest!(ProptestConfig { cases: 256, ..ProptestConfig::default() }, |(cut in 0usize..2000, at in 0usize..2000, v in any::<u8>())| {
        let mut b = der.clone();
        let at = at % b.len();
        b[at] = v;
        b.truncate(cut.min(b.len()));
        let c = cert_info(&b);
        prop_assert_eq!(c.sha256.len(), 64);
    });
}

// ---------- servers on 127.0.0.1 ----------

fn server_config(groups: &[&'static dyn SupportedKxGroup], versions: &[&'static SupportedProtocolVersion], suites: Option<&[SupportedCipherSuite]>,
                 chain: &[&Made]) -> Arc<ServerConfig> {
    let mut p = aws_lc_rs::default_provider();
    p.kx_groups = groups.to_vec();
    if let Some(s) = suites { p.cipher_suites = s.to_vec(); }
    let certs = chain.iter().map(|m| CertificateDer::from(m.der.clone())).collect();
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(chain[0].key.clone()));
    Arc::new(ServerConfig::builder_with_provider(Arc::new(p)).with_protocol_versions(versions).unwrap()
        .with_no_client_auth().with_single_cert(certs, key).unwrap())
}

fn tls13(groups: &[&'static dyn SupportedKxGroup], cert: &Made) -> Arc<ServerConfig> {
    server_config(groups, &[&rustls::version::TLS13], None, &[cert])
}

/// What a mock server does with each connection.
#[derive(Clone)]
enum Act {
    /// TLS straight away
    Tls(Arc<ServerConfig>),
    /// PostgreSQL: read the SSLRequest, answer this byte, TLS after 'S'
    Pg(u8, Arc<ServerConfig>),
    /// PostgreSQL that reads the SSLRequest and never answers
    PgSilent,
    /// MySQL: a greeting with these capabilities, then the client's SSL request, then TLS
    My(u16, Arc<ServerConfig>),
    /// wait for the client's first bytes, answer these, then close
    Reply(Vec<u8>),
    /// send these as soon as the client connects, then close
    Greet(Vec<u8>),
    /// close as soon as the connection is accepted
    Close,
    /// accept and never answer
    Silent,
}

/// Starts a mock server; the receiver gets every database "switch to TLS" request it read.
async fn serve(act: Act) -> (u16, mpsc::UnboundedReceiver<Vec<u8>>) {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    let (tx, rx) = mpsc::unbounded_channel();
    tokio::spawn(async move {
        while let Ok((s, _)) = l.accept().await {
            tokio::spawn(handle(s, act.clone(), tx.clone()));
        }
    });
    (port, rx)
}

async fn handle(mut s: TcpStream, act: Act, tx: mpsc::UnboundedSender<Vec<u8>>) {
    match act {
        Act::Tls(cfg) => accept_tls(s, cfg).await,
        Act::Pg(answer, cfg) => {
            let mut req = [0u8; 8];
            if s.read_exact(&mut req).await.is_err() { return; }
            let _ = tx.send(req.to_vec());
            if s.write_all(&[answer]).await.is_err() { return; }
            if answer == b'S' { accept_tls(s, cfg).await } else { drain(s).await }
        }
        Act::PgSilent => {
            let mut req = [0u8; 8];
            if s.read_exact(&mut req).await.is_ok() { let _ = tx.send(req.to_vec()); }
            hold(s).await
        }
        Act::My(caps, cfg) => {
            if s.write_all(&mysql_greeting(caps, 0)).await.is_err() { return; }
            let mut req = [0u8; 36];
            if s.read_exact(&mut req).await.is_err() { return; }
            let _ = tx.send(req.to_vec());
            accept_tls(s, cfg).await
        }
        Act::Reply(bytes) => {
            let mut b = [0u8; 4096];
            if let Ok(1..) = s.read(&mut b).await { let _ = s.write_all(&bytes).await; }
            drain(s).await
        }
        Act::Greet(bytes) => {
            let _ = s.write_all(&bytes).await;
            drain(s).await
        }
        Act::Close => drop(s),
        Act::Silent => hold(s).await,
    }
}

async fn accept_tls(s: TcpStream, cfg: Arc<ServerConfig>) {
    if let Ok(mut t) = tokio_rustls::TlsAcceptor::from(cfg).accept(s).await {
        let mut b = [0u8; 1024];
        while let Ok(1..) = t.read(&mut b).await {}
    }
}

/// Ends our side, then reads until the client hangs up (so nothing is reset under its feet).
async fn drain(mut s: TcpStream) {
    let _ = s.shutdown().await;
    hold(s).await
}

async fn hold(mut s: TcpStream) {
    let mut b = [0u8; 4096];
    while let Ok(1..) = s.read(&mut b).await {}
}

async fn closed_port() -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    l.local_addr().unwrap().port()
}

/// Every probe here must finish on its own well within this.
const GUARD: Duration = Duration::from_secs(20);

async fn probe_tls(port: u16) -> Endpoint {
    tokio::time::timeout(GUARD, probe("127.0.0.1", port)).await.expect("the probe must finish on its own")
}

async fn probe_db(port: u16, pre: Prelude, proto: &str) -> Endpoint {
    tokio::time::timeout(GUARD, probe_with("127.0.0.1", port, pre, proto)).await.expect("the probe must finish on its own")
}

async fn probe_fast(port: u16, pre: Prelude, proto: &str, wait: Wait) -> Endpoint {
    tokio::time::timeout(GUARD, probe_within("127.0.0.1", port, pre, proto, wait)).await.expect("the probe must finish on its own")
}

/// Short waits for the tests that are meant to time out.
const SHORT: Wait = Wait { reach: Duration::from_secs(3), connect: Duration::from_secs(3), reply: Duration::from_millis(300), handshake: Duration::from_millis(300) };

/// Same TLS outcome, ignoring timings.
fn assert_ok(ep: &Endpoint) {
    assert_eq!(ep.error, None, "{ep:?}");
    assert_eq!(ep.host, "127.0.0.1");
    assert!(ep.cert.is_some(), "the certificate is always read");
}

#[tokio::test]
async fn hybrid_only_server_is_post_quantum() {
    let cert = ecdsa();
    let (port, _) = serve(Act::Tls(tls13(&[kx_group::X25519MLKEM768], &cert))).await;
    let ep = probe_tls(port).await;
    assert_ok(&ep);
    assert!(ep.pq);
    assert_eq!(ep.kx, "X25519MLKEM768");
    assert_eq!(ep.protocol, "TLS 1.3", "read from the post-quantum handshake when the classical one fails");
    assert!(ep.suite.starts_with("TLS13_"), "{}", ep.suite);
    assert_eq!(ep.port, port);
    assert_eq!(ep.cert.unwrap().sha256, sha_hex(&cert.der));
}

#[tokio::test]
async fn x25519_only_server_is_classical() {
    let (port, _) = serve(Act::Tls(tls13(&[kx_group::X25519], &ecdsa()))).await;
    let ep = probe_tls(port).await;
    assert_ok(&ep);
    assert!(!ep.pq);
    assert_eq!((ep.kx.as_str(), ep.protocol.as_str()), ("X25519", "TLS 1.3"));
}

#[tokio::test]
async fn p256_only_server_records_ecdhe_p256() {
    let (port, _) = serve(Act::Tls(tls13(&[kx_group::SECP256R1], &ecdsa()))).await;
    let ep = probe_tls(port).await;
    assert_ok(&ep);
    assert!(!ep.pq);
    assert_eq!(ep.kx, "ECDHE P-256");
}

#[tokio::test]
async fn p384_only_server_records_ecdhe_p384() {
    let (port, _) = serve(Act::Tls(tls13(&[kx_group::SECP384R1], &ecdsa()))).await;
    let ep = probe_tls(port).await;
    assert_ok(&ep);
    assert!(!ep.pq);
    assert_eq!(ep.kx, "ECDHE P-384");
}

#[tokio::test]
async fn hybrid_and_classical_server_is_post_quantum() {
    let (port, _) = serve(Act::Tls(tls13(&[kx_group::X25519MLKEM768, kx_group::X25519, kx_group::SECP256R1], &ecdsa()))).await;
    let ep = probe_tls(port).await;
    assert_ok(&ep);
    assert!(ep.pq);
    assert_eq!((ep.kx.as_str(), ep.protocol.as_str()), ("X25519MLKEM768", "TLS 1.3"));
}

#[tokio::test]
async fn tls12_only_server_records_tls12_and_no_post_quantum() {
    let (port, _) = serve(Act::Tls(server_config(&[kx_group::X25519, kx_group::SECP256R1], &[&rustls::version::TLS12],
        Some(&[cipher_suite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256]), &[&ecdsa()]))).await;
    let ep = probe_tls(port).await;
    assert_ok(&ep);
    assert!(!ep.pq);
    assert_eq!(ep.protocol, "TLS 1.2");
    assert_eq!(ep.kx, "X25519");
    assert_eq!(ep.suite, "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256");
}

#[tokio::test]
async fn tls12_server_with_an_rsa_certificate_reports_the_rsa_key() {
    let rsa = self_signed(&rcgen::PKCS_RSA_SHA256, Some(RsaKeySize::_2048), |_| {});
    let (port, _) = serve(Act::Tls(server_config(&[kx_group::SECP384R1], &[&rustls::version::TLS12],
        Some(&[cipher_suite::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384]), &[&rsa]))).await;
    let ep = probe_tls(port).await;
    assert_ok(&ep);
    assert_eq!((ep.protocol.as_str(), ep.kx.as_str(), ep.suite.as_str()), ("TLS 1.2", "ECDHE P-384", "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384"));
    let c = ep.cert.unwrap();
    assert_eq!((c.key.as_str(), c.sig.as_str()), ("RSA-2048", "RSA-SHA256"));
}

#[tokio::test]
async fn the_negotiated_cipher_suite_is_recorded() {
    let (port, _) = serve(Act::Tls(server_config(&[kx_group::X25519], &[&rustls::version::TLS13],
        Some(&[cipher_suite::TLS13_CHACHA20_POLY1305_SHA256]), &[&ecdsa()]))).await;
    let ep = probe_tls(port).await;
    assert_ok(&ep);
    assert_eq!(ep.suite, "TLS13_CHACHA20_POLY1305_SHA256");
}

#[tokio::test]
async fn the_leaf_certificate_is_read_from_a_served_chain() {
    let (leaf, ca) = ca_signed_rsa_leaf();
    let (port, _) = serve(Act::Tls(server_config(&[kx_group::X25519MLKEM768, kx_group::X25519], &[&rustls::version::TLS13], None, &[&leaf, &ca]))).await;
    let ep = probe_tls(port).await;
    assert_ok(&ep);
    let c = ep.cert.unwrap();
    assert_eq!(c.sha256, sha_hex(&leaf.der), "the leaf, not the CA");
    assert_eq!((c.subject.as_str(), c.issuer.as_str(), c.key.as_str()), ("db.example.internal", "Example Test Root CA", "RSA-2048"));
    assert_eq!(c.sans, vec!["db.example.internal".to_string(), "db-replica.example.internal".to_string()]);
    assert_eq!(c.not_after, "2030-07-04");
    assert!(!c.is_ca);
}

#[tokio::test]
async fn an_expired_certificate_is_reported_not_refused() {
    let old = self_signed(&rcgen::PKCS_ECDSA_P384_SHA384, None, |p| {
        p.not_before = rcgen::date_time_ymd(2018, 6, 1);
        p.not_after = rcgen::date_time_ymd(2020, 1, 1);
    });
    let (port, _) = serve(Act::Tls(tls13(&[kx_group::X25519], &old))).await;
    let ep = probe_tls(port).await;
    assert_ok(&ep);
    let c = ep.cert.unwrap();
    assert_eq!((c.not_after.as_str(), c.not_after_year, c.key.as_str()), ("2020-01-01", 2020, "ECDSA P-384"));
}

#[tokio::test]
async fn a_server_refusing_every_offer_is_legacy_tls() {
    // what a server that only knows RSA key exchange answers: a handshake_failure alert
    let (port, _) = serve(Act::Reply(vec![0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 40])).await;
    let ep = probe_tls(port).await;
    assert_eq!(ep.protocol, "Legacy TLS");
    assert_eq!(ep.error.as_deref(), Some("No TLS 1.2 ECDHE or TLS 1.3: legacy RSA key exchange or an old protocol"));
    assert!(!ep.pq && ep.cert.is_none());
}

#[tokio::test]
async fn a_server_rejecting_the_protocol_version_is_legacy_tls() {
    // regression: the protocol_version alert used to come back as a raw error, so the endpoint was dropped as "down"
    let (port, _) = serve(Act::Reply(vec![0x15, 0x03, 0x01, 0x00, 0x02, 0x02, 70])).await;
    let ep = probe_tls(port).await;
    assert_eq!(ep.protocol, "Legacy TLS");
    assert_eq!(ep.error.as_deref(), Some("No TLS 1.2 ECDHE or TLS 1.3: legacy RSA key exchange or an old protocol"));
}

#[tokio::test]
async fn a_tls10_only_server_is_legacy_tls() {
    // regression: a TLS 1.0 ServerHello ("peer is incompatible") used to come back as a raw error
    let mut hello = vec![0x03, 0x01];
    hello.extend_from_slice(&[0x42; 32]);
    hello.extend_from_slice(&[0x00, 0x00, 0x2f, 0x00]); // no session id, TLS_RSA_WITH_AES_128_CBC_SHA, no compression
    let mut hs = vec![0x02, 0x00, 0x00, hello.len() as u8];
    hs.extend(hello);
    let mut record = vec![0x16, 0x03, 0x01, 0x00, hs.len() as u8];
    record.extend(hs);
    let (port, _) = serve(Act::Reply(record)).await;
    let ep = probe_tls(port).await;
    assert_eq!(ep.protocol, "Legacy TLS");
    assert_eq!(ep.error.as_deref(), Some("No TLS 1.2 ECDHE or TLS 1.3: legacy RSA key exchange or an old protocol"));
}

#[tokio::test]
async fn a_plain_http_server_is_an_error_not_a_tls_result() {
    let (port, _) = serve(Act::Reply(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec())).await;
    let ep = probe_tls(port).await;
    let err = ep.error.clone().expect("an error");
    assert!(err.contains("corrupt message"), "{err}");
    assert_eq!((ep.protocol.as_str(), ep.kx.as_str(), ep.pq), ("", "", false));
    assert!(ep.cert.is_none());
    assert!(ep.ms < 5000);
}

#[tokio::test]
async fn a_server_that_hangs_up_at_once_is_an_error_without_waiting() {
    let (port, _) = serve(Act::Close).await;
    let ep = probe_fast(port, Prelude::None, "", Wait { handshake: Duration::from_secs(5), ..SHORT }).await;
    let err = ep.error.clone().expect("an error");
    assert_ne!(err, "No answer on this port");
    assert_eq!((ep.protocol.as_str(), ep.pq), ("", false), "{err}");
    assert!(ep.ms < 4000, "a hang-up must not wait for the handshake timeout: {} ms", ep.ms);
}

#[tokio::test]
async fn a_server_that_never_answers_respects_the_handshake_timeout() {
    let (port, _) = serve(Act::Silent).await;
    let ep = probe_fast(port, Prelude::None, "", SHORT).await;
    assert_eq!(ep.error.as_deref(), Some("No answer on this port"));
    assert_eq!((ep.protocol.as_str(), ep.pq), ("", false));
    assert!(ep.ms >= 600, "both handshakes wait their 300 ms: {} ms", ep.ms);
    assert!(ep.ms < 4000, "{} ms", ep.ms);
}

#[tokio::test]
async fn a_closed_port_fails_fast_with_connection_refused() {
    let port = closed_port().await;
    let ep = probe_tls(port).await;
    assert_eq!(ep.error.as_deref(), Some("Connection refused"));
    assert_eq!((ep.protocol.as_str(), ep.kx.as_str(), ep.pq, ep.db.as_str()), ("", "", false, ""));
    assert!(ep.cert.is_none());
    assert!(ep.ms < 1000, "{} ms", ep.ms);
}

#[tokio::test]
async fn postgres_that_says_s_is_probed_over_tls() {
    let (port, mut seen) = serve(Act::Pg(b'S', tls13(&[kx_group::X25519MLKEM768, kx_group::X25519], &ecdsa()))).await;
    let ep = probe_db(port, Prelude::Postgres, "PostgreSQL").await;
    assert_ok(&ep);
    assert!(ep.pq);
    assert_eq!((ep.db.as_str(), ep.protocol.as_str(), ep.kx.as_str(), ep.plaintext), ("PostgreSQL", "PostgreSQL · TLS 1.3", "X25519MLKEM768", false));
    let mut reqs = vec![];
    while let Ok(r) = seen.try_recv() { reqs.push(r); }
    assert_eq!(reqs, vec![vec![0, 0, 0, 8, 4, 210, 22, 47]; 2], "one SSLRequest per handshake");
}

#[tokio::test]
async fn postgres_that_says_n_accepts_plaintext() {
    let (port, _) = serve(Act::Pg(b'N', tls13(&[kx_group::X25519], &ecdsa()))).await;
    let ep = probe_db(port, Prelude::Postgres, "PostgreSQL").await;
    assert_eq!(ep.error, None);
    assert!(ep.plaintext);
    assert!(!ep.pq);
    assert_eq!((ep.db.as_str(), ep.protocol.as_str(), ep.kx.as_str()), ("PostgreSQL", "PostgreSQL without TLS", "none"));
    assert!(ep.cert.is_none());
}

#[tokio::test]
async fn a_non_postgres_answer_is_not_reported_as_plaintext_postgres() {
    // regression: an HTTP server on the PostgreSQL port was reported as "PostgreSQL without TLS"
    let (port, _) = serve(Act::Reply(b"HTTP/1.1 400 Bad Request\r\n\r\n".to_vec())).await;
    let ep = probe_db(port, Prelude::Postgres, "PostgreSQL").await;
    assert_eq!(ep.error.as_deref(), Some("not a PostgreSQL server"));
    assert!(!ep.plaintext);
    assert_eq!((ep.db.as_str(), ep.protocol.as_str()), ("PostgreSQL", ""));
}

#[tokio::test]
async fn postgres_that_never_answers_the_ssl_request_respects_the_timeout() {
    let (port, _) = serve(Act::PgSilent).await;
    let ep = probe_fast(port, Prelude::Postgres, "PostgreSQL", SHORT).await;
    assert_eq!(ep.error.as_deref(), Some("No answer on this port"));
    assert_eq!(ep.db, "PostgreSQL");
    assert!(!ep.plaintext);
    assert!(ep.ms >= 600 && ep.ms < 4000, "{} ms", ep.ms);
}

#[tokio::test]
async fn mysql_offering_ssl_is_probed_over_tls() {
    let (port, mut seen) = serve(Act::My(CAPS_TLS, tls13(&[kx_group::X25519], &ecdsa()))).await;
    let ep = probe_db(port, Prelude::Mysql, "MySQL").await;
    assert_ok(&ep);
    assert!(!ep.pq);
    assert_eq!((ep.db.as_str(), ep.protocol.as_str(), ep.kx.as_str(), ep.plaintext), ("MySQL", "MySQL · TLS 1.3", "X25519", false));
    let mut reqs = vec![];
    while let Ok(r) = seen.try_recv() { reqs.push(r); }
    assert_eq!(reqs, vec![expected_mysql_request(1); 2], "one SSL request per handshake");
}

#[tokio::test]
async fn mysql_without_ssl_accepts_plaintext() {
    let (port, mut seen) = serve(Act::My(CAPS_NO_TLS, tls13(&[kx_group::X25519], &ecdsa()))).await;
    let ep = probe_db(port, Prelude::Mysql, "MySQL").await;
    assert_eq!(ep.error, None);
    assert!(ep.plaintext);
    assert_eq!((ep.db.as_str(), ep.protocol.as_str(), ep.kx.as_str()), ("MySQL", "MySQL without TLS", "none"));
    assert!(seen.try_recv().is_err(), "no SSL request is sent to a server that cannot do TLS");
}

#[tokio::test]
async fn mysql_that_refuses_us_is_an_error() {
    // regression: "refused" in this message used to turn it into "Connection refused", as if nothing listened
    let mut g = vec![0xff, 0x6a, 0x04];
    g.extend_from_slice(b"Host is not allowed to connect");
    let mut p = vec![g.len() as u8, 0, 0, 0];
    p.extend(g);
    let (port, _) = serve(Act::Greet(p)).await;
    let ep = probe_db(port, Prelude::Mysql, "MySQL").await;
    assert_eq!(ep.error.as_deref(), Some("the server refused the connection"));
    assert!(!ep.plaintext);
    assert_eq!(ep.db, "MySQL");
}

#[tokio::test]
async fn something_else_on_the_mysql_port_is_not_mysql() {
    let (port, _) = serve(Act::Greet(b"SSH-2.0-ExampleSSH_9.9\r\n".to_vec())).await;
    let ep = probe_db(port, Prelude::Mysql, "MySQL").await;
    assert_eq!(ep.error.as_deref(), Some("not a MySQL server"));
    assert!(!ep.plaintext);
}

#[tokio::test]
async fn an_unreachable_database_keeps_its_kind() {
    // regression: the early "nothing listens" return dropped `db`, so the live view never updated the database row
    let port = closed_port().await;
    let ep = probe_db(port, Prelude::Postgres, "PostgreSQL").await;
    assert_eq!(ep.error.as_deref(), Some("Connection refused"));
    assert_eq!((ep.db.as_str(), ep.protocol.as_str(), ep.plaintext), ("PostgreSQL", "", false));
}

#[tokio::test]
async fn direct_tls_databases_name_the_database_in_the_protocol() {
    let (port, _) = serve(Act::Tls(tls13(&[kx_group::SECP256R1], &ecdsa()))).await;
    let ep = probe_db(port, Prelude::None, "Redis").await;
    assert_ok(&ep);
    assert_eq!((ep.db.as_str(), ep.protocol.as_str(), ep.kx.as_str()), ("Redis", "Redis · TLS 1.3", "ECDHE P-256"));
}

// ---------- connecting to vetted addresses (the website) ----------

/// A TLS server on 127.0.0.1 that reports the server name (SNI) of every handshake.
async fn sni_server(cfg: Arc<ServerConfig>) -> (u16, mpsc::UnboundedReceiver<Option<String>>) {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    let (tx, rx) = mpsc::unbounded_channel();
    tokio::spawn(async move {
        while let Ok((s, _)) = l.accept().await {
            let (cfg, tx) = (cfg.clone(), tx.clone());
            tokio::spawn(async move {
                if let Ok(mut t) = tokio_rustls::TlsAcceptor::from(cfg).accept(s).await {
                    let _ = tx.send(t.get_ref().1.server_name().map(String::from));
                    let mut b = [0u8; 1024];
                    while let Ok(1..) = t.read(&mut b).await {}
                }
            });
        }
    });
    (port, rx)
}

#[tokio::test]
async fn probe_at_connects_to_the_given_address_and_names_the_host_without_resolving_it() {
    // ".invalid" never resolves (RFC 6761): the probe can only succeed by dialling the address it was given
    let (port, mut sni) = sni_server(tls13(&[kx_group::X25519MLKEM768, kx_group::X25519], &ecdsa())).await;
    let host = "www.rot8-probe.invalid";
    let ep = tokio::time::timeout(GUARD, probe_at(host, &["127.0.0.1".parse().unwrap()], port)).await.expect("the probe must finish on its own");
    assert_eq!(ep.error, None, "{ep:?}");
    assert_eq!((ep.host.as_str(), ep.port, ep.pq), (host, port, true));
    for _ in 0..2 {
        let name = tokio::time::timeout(GUARD, sni.recv()).await.expect("the server saw both handshakes").unwrap();
        assert_eq!(name.as_deref(), Some(host), "both handshakes send the host name as SNI");
    }
    // probing the name itself fails: there is nothing to resolve it to
    let by_name = tokio::time::timeout(GUARD, probe(host, port)).await.unwrap();
    assert!(by_name.error.is_some());
}

#[tokio::test]
async fn probe_at_reports_a_closed_port_on_the_given_address() {
    let refused = closed_port().await;
    let ep = tokio::time::timeout(GUARD, probe_at("api.rot8-probe.invalid", &["127.0.0.1".parse().unwrap()], refused)).await.unwrap();
    assert_eq!(ep.error.as_deref(), Some("Connection refused"));
    assert!(ep.cert.is_none());
}

#[tokio::test]
async fn probe_at_with_no_addresses_connects_nowhere() {
    let (port, mut sni) = sni_server(tls13(&[kx_group::X25519], &ecdsa())).await;
    let ep = tokio::time::timeout(GUARD, probe_at("localhost", &[], port)).await.unwrap();
    assert!(ep.error.is_some(), "{ep:?}");
    assert!(ep.cert.is_none());
    assert!(tokio::time::timeout(Duration::from_millis(200), sni.recv()).await.is_err(), "no handshake reached the server");
}
