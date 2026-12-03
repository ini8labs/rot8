//! Tests for `files` (a child module of it, so private items are reachable via `super::`).
//!
//! Every key and certificate is generated at test time (rcgen) into a temporary folder. No key material is
//! committed, and "PRIVATE KEY" labels are assembled at runtime so secret scanners have nothing to match.
#![allow(unused_imports)]
use super::*;
use crate::model::{Class, Finding, Lock, Prio};
use crate::rules::decide;
use base64::engine::general_purpose::STANDARD;
use proptest::prelude::*;
use rcgen::{BasicConstraints, CertificateParams, DistinguishedName, DnType, IsCa, Issuer, KeyPair, PublicKeyData, SignatureAlgorithm};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use tempfile::TempDir;

// ---------------------------------------------------------------------------------------------------------------
// Fixtures
// ---------------------------------------------------------------------------------------------------------------

/// A scratch repository at `<tmp>/<name>`. Finding paths are relative to the folder above the root, so they start
/// with the root's own name ("repo/...").
struct Repo {
    _tmp: TempDir,
    root: PathBuf,
}

impl Repo {
    fn new() -> Self { Self::named("repo") }
    fn named(rel: &str) -> Self {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join(rel);
        fs::create_dir_all(&root).unwrap();
        Repo { _tmp: tmp, root }
    }
    fn write(&self, rel: &str, content: impl AsRef<[u8]>) -> PathBuf {
        let p = self.root.join(rel);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(&p, content).unwrap();
        p
    }
    fn abs(&self, rel: &str) -> String { self.root.join(rel).display().to_string() }
    fn scan(&self) -> Vec<Finding> { scan_dir(&self.root, "Repo").0 }
    fn files(&self) -> usize { scan_dir(&self.root, "Repo").1 }
    fn images(&self) -> Vec<String> { referenced_images(&self.root) }
}

/// "<kind> PRIVATE KEY" (or "PRIVATE KEY" for an empty kind), assembled so the source never spells a key header.
fn key_label(kind: &str) -> String {
    let pk = ["PRIV", "ATE ", "KEY"].concat();
    if kind.is_empty() { pk } else { format!("{kind} {pk}") }
}

fn pem(label: &str, der: &[u8]) -> String {
    let b64 = STANDARD.encode(der);
    let body: Vec<&str> = b64.as_bytes().chunks(64).map(|c| std::str::from_utf8(c).unwrap()).collect();
    format!("-----BEGIN {label}-----\n{}\n-----END {label}-----\n", body.join("\n"))
}

#[derive(Clone, Copy, Debug)]
enum Alg { Rsa2048, P256, P384, Ed25519 }

/// One key per algorithm for the whole test run (RSA generation is the slow part).
fn key(alg: Alg) -> &'static KeyPair {
    static RSA: OnceLock<KeyPair> = OnceLock::new();
    static P256: OnceLock<KeyPair> = OnceLock::new();
    static P384: OnceLock<KeyPair> = OnceLock::new();
    static ED: OnceLock<KeyPair> = OnceLock::new();
    match alg {
        Alg::Rsa2048 => RSA.get_or_init(|| KeyPair::generate_rsa_for(&rcgen::PKCS_RSA_SHA256, rcgen::RsaKeySize::_2048).unwrap()),
        Alg::P256 => P256.get_or_init(|| KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap()),
        Alg::P384 => P384.get_or_init(|| KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384).unwrap()),
        Alg::Ed25519 => ED.get_or_init(|| KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap()),
    }
}

/// A PKCS#8 private key in PEM, as written by most tools today.
fn pkcs8_pem(alg: Alg) -> String { pem(&key_label(""), key(alg).serialized_der()) }

fn tlv(tag: u8, v: &[u8]) -> Vec<u8> {
    let mut o = vec![tag];
    match v.len() {
        l if l < 0x80 => o.push(l as u8),
        l if l < 0x100 => o.extend([0x81, l as u8]),
        l => o.extend([0x82, (l >> 8) as u8, l as u8]),
    }
    o.extend(v);
    o
}

/// (tag, contents, rest) of the first DER element in `b`.
fn der_read(b: &[u8]) -> (u8, &[u8], &[u8]) {
    let (len, hdr) = if b[1] < 0x80 { (b[1] as usize, 2) } else {
        let n = (b[1] & 0x7f) as usize;
        (b[2..2 + n].iter().fold(0usize, |a, x| (a << 8) | *x as usize), 2 + n)
    };
    (b[0], &b[hdr..hdr + len], &b[hdr + len..])
}

/// The algorithm-specific key inside a PKCS#8 envelope: PKCS#1 RSAPrivateKey or SEC1 ECPrivateKey.
fn traditional_der(alg: Alg) -> Vec<u8> {
    let (_, mut seq, _) = der_read(key(alg).serialized_der());
    while !seq.is_empty() {
        let (tag, contents, rest) = der_read(seq);
        if tag == 0x04 { return contents.to_vec(); }
        seq = rest;
    }
    panic!("no OCTET STRING in PKCS#8")
}

/// An RSA public key of any size, for certificates (generating a real 4096-bit key takes seconds in a debug build).
struct RsaPublic(Vec<u8>);

impl RsaPublic {
    fn bits(bits: usize) -> Self {
        let mut modulus = vec![0x00];
        modulus.extend(std::iter::repeat_n(0xC5u8, bits / 8));
        *modulus.last_mut().unwrap() |= 1;
        RsaPublic(tlv(0x30, &[tlv(0x02, &modulus), tlv(0x02, &[0x01, 0x00, 0x01])].concat()))
    }
}

impl PublicKeyData for RsaPublic {
    fn der_bytes(&self) -> &[u8] { &self.0 }
    fn algorithm(&self) -> &'static SignatureAlgorithm { &rcgen::PKCS_RSA_SHA256 }
}

fn params(cn: &str, ca: bool, not_after: (i32, u8, u8)) -> CertificateParams {
    let mut p = CertificateParams::new(Vec::<String>::new()).unwrap();
    p.distinguished_name = DistinguishedName::new();
    if !cn.is_empty() { p.distinguished_name.push(DnType::CommonName, cn); }
    p.is_ca = if ca { IsCa::Ca(BasicConstraints::Unconstrained) } else { IsCa::ExplicitNoCa };
    p.not_before = rcgen::date_time_ymd(2020, 1, 1);
    p.not_after = rcgen::date_time_ymd(not_after.0, not_after.1, not_after.2);
    p
}

/// A self-signed certificate: (PEM, DER).
fn self_signed_cert(cn: &str, alg: Alg, ca: bool, not_after: (i32, u8, u8)) -> (String, Vec<u8>) {
    let c = params(cn, ca, not_after).self_signed(key(alg)).unwrap();
    (c.pem(), c.der().to_vec())
}

/// `n` distinct CA certificates in one PEM bundle (fast: one P-256 key signs them all).
fn ca_bundle(n: usize) -> String {
    (0..n).map(|i| self_signed_cert(&format!("Example Bundle Root {i:02}"), Alg::P256, true, (2040, 1, 1)).0).collect()
}

fn certs(f: &[Finding]) -> Vec<&Finding> { f.iter().filter(|x| matches!(x.class, Class::Certificate { .. })).collect() }
fn keys(f: &[Finding]) -> Vec<&Finding> { f.iter().filter(|x| x.class == Class::PrivateKey).collect() }
fn code(f: &[Finding]) -> Vec<&Finding> {
    f.iter().filter(|x| matches!(x.class, Class::CodeSignature | Class::CodeEncryption | Class::CodeKeyExchange | Class::CodeToken)).collect()
}
fn paths(f: &[Finding]) -> Vec<String> { f.iter().map(|x| x.place.path.clone()).collect() }
fn rules(l: &Lock) -> Vec<&str> { l.hits.iter().map(|h| h.rule.as_str()).collect() }

/// No 16-character slice of the key's base64 appears anywhere in the findings.
fn assert_no_key_material(f: &[Finding], der: &[u8]) {
    let all = format!("{f:?}");
    let b64 = STANDARD.encode(der);
    for chunk in b64.as_bytes().as_chunks::<16>().0 {
        let s = std::str::from_utf8(chunk).unwrap();
        assert!(!all.contains(s), "finding text carries key material ({s})");
    }
}

// ---------------------------------------------------------------------------------------------------------------
// Certificates
// ---------------------------------------------------------------------------------------------------------------

#[test]
fn records_an_rsa_2048_pem_certificate_with_its_size_expiry_and_later_verdict() {
    let r = Repo::new();
    r.write("certs/billing.pem", self_signed_cert("billing.example.com", Alg::Rsa2048, false, (2031, 5, 17)).0);
    let f = r.scan();
    assert_eq!(f.len(), 1);
    let x = &f[0];
    assert_eq!(x.algorithm, "RSA-2048");
    assert_eq!(x.title, "billing.example.com");
    assert_eq!(x.what, "Certificate, valid to 2031-05-17");
    assert_eq!(x.key, "cert:billing.example.com|2031-05-17");
    assert_eq!(x.class, Class::Certificate { is_ca: false, year: 2031, quantum_safe: false });
    assert_eq!(x.extra.as_deref(), Some("Issuer: billing.example.com"));
    assert_eq!((x.place.kind.as_str(), x.place.path.as_str(), x.place.how.as_str()), ("Repo", "repo/certs/billing.pem", "Certificate file"));
    assert!(!x.internet_facing);
    let locks = decide(f, None);
    assert_eq!(locks.len(), 1);
    assert_eq!((locks[0].priority, locks[0].fix.as_str()), (Prio::Later, "Planned"));
    assert_eq!(rules(&locks[0]), vec!["R7"]);
}

#[test]
fn records_rsa_3072_and_4096_certificate_key_sizes() {
    let r = Repo::new();
    let issuer_params = params("Example Signing CA", true, (2040, 1, 1));
    let issuer = Issuer::from_params(&issuer_params, key(Alg::Rsa2048));
    for bits in [3072, 4096] {
        let c = params(&format!("rsa{bits}.example.com"), false, (2029, 1, 31)).signed_by(&RsaPublic::bits(bits), &issuer).unwrap();
        r.write(&format!("certs/rsa{bits}.pem"), c.pem());
    }
    let f = r.scan();
    let got: Vec<(&str, &str, &str)> = f.iter().map(|x| (x.title.as_str(), x.algorithm.as_str(), x.extra.as_deref().unwrap())).collect();
    assert_eq!(got, vec![
        ("rsa3072.example.com", "RSA-3072", "Issuer: Example Signing CA"),
        ("rsa4096.example.com", "RSA-4096", "Issuer: Example Signing CA"),
    ]);
}

#[test]
fn records_ecdsa_p256_p384_and_ed25519_certificates_by_curve() {
    let r = Repo::new();
    r.write("a/p256.pem", self_signed_cert("p256.example.com", Alg::P256, false, (2028, 2, 29)).0);
    r.write("b/p384.pem", self_signed_cert("p384.example.com", Alg::P384, false, (2028, 3, 1)).0);
    r.write("c/ed25519.pem", self_signed_cert("ed.example.com", Alg::Ed25519, false, (2028, 3, 2)).0);
    let f = r.scan();
    let got: Vec<(&str, &str, &str)> = f.iter().map(|x| (x.title.as_str(), x.algorithm.as_str(), x.what.as_str())).collect();
    assert_eq!(got, vec![
        ("p256.example.com", "ECDSA P-256", "Certificate, valid to 2028-02-29"),
        ("p384.example.com", "ECDSA P-384", "Certificate, valid to 2028-03-01"),
        ("ed.example.com", "Ed25519", "Certificate, valid to 2028-03-02"),
    ]);
    assert!(f.iter().all(|x| matches!(x.class, Class::Certificate { is_ca: false, year: 2028, quantum_safe: false })));
}

#[test]
fn reads_der_certificates_only_by_their_extension() {
    let r = Repo::new();
    let (_, der) = self_signed_cert("der.example.com", Alg::P256, false, (2030, 6, 30));
    r.write("pki/a.der", &der);
    r.write("pki/b.cer", &der);
    r.write("pki/c.CRT", &der);
    r.write("pki/d.bin", &der);
    r.write("pki/e.der", [&[0x31u8][..], &der[1..]].concat());
    let f = r.scan();
    assert_eq!(paths(&f), vec!["repo/pki/a.der", "repo/pki/b.cer", "repo/pki/c.CRT"]);
    assert!(f.iter().all(|x| x.algorithm == "ECDSA P-256" && x.title == "der.example.com"));
    assert_eq!(r.files(), 5);
    let locks = decide(f, None);
    assert_eq!(locks.len(), 1, "the same certificate in three files is one lock");
    assert_eq!(locks[0].places.len(), 3);
}

#[test]
fn reports_every_certificate_of_a_chain_file_with_its_issuer() {
    let r = Repo::new();
    let root_p = params("Example Root CA", true, (2040, 1, 1));
    let root = root_p.self_signed(key(Alg::P384)).unwrap();
    let root_issuer = Issuer::from_params(&root_p, key(Alg::P384));
    let int_p = params("Example Issuing CA", true, (2035, 6, 30));
    let int = int_p.signed_by(key(Alg::P256), &root_issuer).unwrap();
    let int_issuer = Issuer::from_params(&int_p, key(Alg::P256));
    let leaf = params("api.example.com", false, (2027, 3, 1)).signed_by(key(Alg::Ed25519), &int_issuer).unwrap();
    r.write("deploy/fullchain.pem", format!("{}{}{}", leaf.pem(), int.pem(), root.pem()));

    let f = r.scan();
    let got: Vec<(&str, &str, &str, &str)> = f.iter().map(|x| (x.title.as_str(), x.algorithm.as_str(), x.what.as_str(), x.extra.as_deref().unwrap())).collect();
    assert_eq!(got, vec![
        ("api.example.com", "Ed25519", "Certificate, valid to 2027-03-01", "Issuer: Example Issuing CA"),
        ("Example Issuing CA", "ECDSA P-256", "CA certificate, valid to 2035-06-30", "Issuer: Example Root CA"),
        ("Example Root CA", "ECDSA P-384", "CA certificate, valid to 2040-01-01", "Issuer: Example Root CA"),
    ]);
    assert!(f.iter().all(|x| x.place.path == "repo/deploy/fullchain.pem"));

    let locks = decide(f, None);
    let prio = |t: &str| locks.iter().find(|l| l.title == t).map(|l| (l.priority, rules(l)[0].to_string())).unwrap();
    assert_eq!(prio("Example Root CA"), (Prio::Now, "R4".into()));
    assert_eq!(prio("Example Issuing CA"), (Prio::Now, "R4".into()));
    assert_eq!(prio("api.example.com"), (Prio::Later, "R7".into()));
}

#[test]
fn ca_valid_through_2030_ranks_later_and_one_valid_into_2031_ranks_now() {
    let r = Repo::new();
    r.write("ca/2030.pem", self_signed_cert("CA ending 2030", Alg::P256, true, (2030, 12, 31)).0);
    r.write("ca/2031.pem", self_signed_cert("CA ending 2031", Alg::P256, true, (2031, 1, 1)).0);
    let locks = decide(r.scan(), None);
    let get = |t: &str| locks.iter().find(|l| l.title == t).unwrap();
    assert_eq!((get("CA ending 2030").priority, rules(get("CA ending 2030"))), (Prio::Later, vec!["R7"]));
    assert_eq!((get("CA ending 2031").priority, rules(get("CA ending 2031"))), (Prio::Now, vec!["R4"]));
    assert_eq!(get("CA ending 2031").fix, "Project");
}

#[test]
fn expired_certificate_is_still_reported_with_its_past_expiry() {
    let r = Repo::new();
    r.write("old/legacy.crt", self_signed_cert("legacy.example.org", Alg::Rsa2048, false, (2021, 3, 1)).0);
    let f = r.scan();
    assert_eq!(f.len(), 1);
    assert_eq!(f[0].what, "Certificate, valid to 2021-03-01");
    assert_eq!(f[0].class, Class::Certificate { is_ca: false, year: 2021, quantum_safe: false });
    assert_eq!(decide(f, None)[0].priority, Prio::Later);
}

#[test]
fn certificate_without_a_subject_is_titled_by_its_file_name() {
    let r = Repo::new();
    r.write("anon.pem", self_signed_cert("", Alg::P256, false, (2029, 9, 9)).0);
    let f = r.scan();
    assert_eq!(f.len(), 1);
    assert_eq!(f[0].title, "anon.pem");
    assert_eq!(f[0].key, "cert:|2029-09-09");
}

#[test]
fn unreadable_certificate_blocks_are_ignored() {
    let r = Repo::new();
    r.write("bad/garbage.pem", pem("CERTIFICATE", b"not a certificate at all"));
    r.write("bad/not-base64.pem", "-----BEGIN CERTIFICATE-----\n!!!! not base64 ****\n-----END CERTIFICATE-----\n");
    r.write("bad/truncated.pem", "-----BEGIN CERTIFICATE-----\nMIIB\n");
    assert!(r.scan().is_empty());
    assert_eq!(r.files(), 3);
}

#[test]
fn public_keys_and_certificate_requests_are_not_findings() {
    let r = Repo::new();
    r.write("pub/key.pub.pem", pem("PUBLIC KEY", &key(Alg::P256).subject_public_key_info()));
    r.write("pub/rsa.pub.pem", pem("RSA PUBLIC KEY", key(Alg::P256).public_key_raw()));
    r.write("pub/req.csr", pem("CERTIFICATE REQUEST", b"\x30\x03\x02\x01\x00"));
    assert!(r.scan().is_empty());
}

// ---------------------------------------------------------------------------------------------------------------
// Trust bundles
// ---------------------------------------------------------------------------------------------------------------

#[test]
fn a_file_with_twenty_certificates_is_a_trust_bundle_and_skipped() {
    let r = Repo::new();
    r.write("certs/bundle.pem", ca_bundle(20));
    assert!(r.scan().is_empty());
}

#[test]
fn a_file_with_nineteen_certificates_is_reported_in_full() {
    let r = Repo::new();
    r.write("certs/bundle.pem", ca_bundle(19));
    let f = r.scan();
    assert_eq!(f.len(), 19);
    let titles: Vec<String> = f.iter().map(|x| x.title.clone()).collect();
    assert_eq!(titles, (0..19).map(|i| format!("Example Bundle Root {i:02}")).collect::<Vec<_>>());
    assert!(f.iter().all(|x| x.what == "CA certificate, valid to 2040-01-01"));
}

#[test]
fn trust_bundle_skip_keeps_a_private_key_in_the_same_file() {
    let r = Repo::new();
    r.write("certs/bundle-and-key.pem", format!("{}{}", ca_bundle(20), pkcs8_pem(Alg::P256)));
    let f = r.scan();
    assert_eq!(f.len(), 1);
    assert_eq!((f[0].class.clone(), f[0].algorithm.as_str()), (Class::PrivateKey, "ECDSA"));
}

#[test]
fn certificates_in_well_known_trust_store_paths_are_skipped() {
    let r = Repo::new();
    let (cert, _) = self_signed_cert("Store Root", Alg::P256, true, (2038, 1, 1));
    for p in ["etc/ssl/certs/root.pem", "usr/share/ca-certificates/mozilla/root.crt", "etc/pki/ca-trust/source/anchors/root.pem",
              "etc/pki/tls/certs/root.pem", "env/lib/python3.12/site-packages/certifi/cacert.pem", "docker/ca-certificates.crt",
              "etc/ssl/cert.pem", "usr/lib/ssl/certs/root.pem", "usr/local/ssl/certs/root.pem"] {
        r.write(p, &cert);
    }
    r.write("certs/root.pem", &cert);
    r.write("etc/ssl/certs/server.key", pkcs8_pem(Alg::P256));
    let f = r.scan();
    assert_eq!(paths(&certs(&f).into_iter().cloned().collect::<Vec<_>>()), vec!["repo/certs/root.pem"]);
    assert_eq!(paths(&keys(&f).into_iter().cloned().collect::<Vec<_>>()), vec!["repo/etc/ssl/certs/server.key"], "keys are reported wherever they are");
}

/// Regression: the trust-store test used the absolute path, so a checkout that happened to live under a folder such
/// as `.../lib/ssl/` lost every certificate.
#[test]
fn certificates_are_kept_when_the_checkout_lives_under_a_trust_store_like_path() {
    let r = Repo::named("srv/lib/ssl/checkout");
    r.write("server.pem", self_signed_cert("svc.example.com", Alg::P256, false, (2029, 1, 1)).0);
    let f = r.scan();
    assert_eq!(f.len(), 1);
    assert_eq!(f[0].place.path, "checkout/server.pem");
}

// ---------------------------------------------------------------------------------------------------------------
// Private keys
// ---------------------------------------------------------------------------------------------------------------

#[test]
fn pkcs8_private_keys_report_their_algorithm_and_place() {
    let r = Repo::new();
    for (name, alg) in [("a-rsa.key", Alg::Rsa2048), ("b-p256.key", Alg::P256), ("c-p384.key", Alg::P384), ("d-ed25519.key", Alg::Ed25519)] {
        r.write(&format!("keys/{name}"), pkcs8_pem(alg));
    }
    let f = r.scan();
    let got: Vec<(&str, &str, &str)> = f.iter().map(|x| (x.title.as_str(), x.algorithm.as_str(), x.place.path.as_str())).collect();
    assert_eq!(got, vec![
        ("a-rsa.key", "RSA", "repo/keys/a-rsa.key"),
        ("b-p256.key", "ECDSA", "repo/keys/b-p256.key"),
        ("c-p384.key", "ECDSA", "repo/keys/c-p384.key"),
        ("d-ed25519.key", "Ed25519", "repo/keys/d-ed25519.key"),
    ]);
    for x in &f {
        assert_eq!((x.what.as_str(), x.class.clone(), x.extra.clone(), x.internet_facing), ("Private key", Class::PrivateKey, None, false));
        assert_eq!((x.place.kind.as_str(), x.place.how.as_str()), ("Repo", "Private key"));
        assert_eq!(x.key, format!("key:{}", x.place.path));
    }
    for alg in [Alg::Rsa2048, Alg::P256, Alg::P384, Alg::Ed25519] { assert_no_key_material(&f, key(alg).serialized_der()); }
    let locks = decide(f, None);
    assert!(locks.iter().all(|l| l.priority == Prio::Next && rules(l) == vec!["S1"] && l.fix == "Code change"));
}

#[test]
fn traditional_rsa_and_ec_private_keys_are_reported() {
    let r = Repo::new();
    r.write("legacy/server.key", pem(&key_label("RSA"), &traditional_der(Alg::Rsa2048)));
    r.write("legacy/signer.key", pem(&key_label("EC"), &traditional_der(Alg::P256)));
    let encrypted = pem(&key_label("RSA"), &[0x5a; 96]).replacen('\n', "\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,00112233445566778899AABBCCDDEEFF\n\n", 1);
    r.write("legacy/encrypted.key", encrypted);
    let f = r.scan();
    let got: Vec<(&str, &str)> = f.iter().map(|x| (x.title.as_str(), x.algorithm.as_str())).collect();
    assert_eq!(got, vec![("encrypted.key", "RSA"), ("server.key", "RSA"), ("signer.key", "ECDSA")]);
    assert_no_key_material(&f, &traditional_der(Alg::Rsa2048));
}

#[test]
fn openssh_private_keys_report_the_key_type_inside() {
    let r = Repo::new();
    let blob = |kind: &[u8]| [b"openssh-key-v1\0\0\0\0\x04none\0\0\0\x04none".as_slice(), kind, &[0x11; 40]].concat();
    r.write("ssh/a_ed25519", pem(&key_label("OPENSSH"), &blob(b"\0\0\0\x0bssh-ed25519")));
    r.write("ssh/b_rsa", pem(&key_label("OPENSSH"), &blob(b"\0\0\0\x07ssh-rsa")));
    r.write("ssh/c_ecdsa", pem(&key_label("OPENSSH"), &blob(b"\0\0\0\x13ecdsa-sha2-nistp256")));
    r.write("ssh/d_other", pem(&key_label("OPENSSH"), &blob(b"\0\0\0\x0bssh-unknown")));
    let got: Vec<String> = r.scan().iter().map(|x| x.algorithm.clone()).collect();
    assert_eq!(got, vec!["Ed25519", "RSA", "ECDSA", "OpenSSH key"]);
}

#[test]
fn encrypted_pkcs8_and_unknown_keys_are_reported_as_a_generic_key() {
    let r = Repo::new();
    r.write("k/encrypted.pem", pem(&key_label("ENCRYPTED"), &[0x5a; 80]));
    r.write("k/dsa.pem", pem(&key_label("DSA"), &[0x30, 0x03, 0x02, 0x01, 0x00]));
    let f = r.scan();
    assert_eq!(f.iter().map(|x| (x.title.as_str(), x.algorithm.as_str())).collect::<Vec<_>>(), vec![("dsa.pem", "key"), ("encrypted.pem", "key")]);
    assert!(f.iter().all(|x| x.class == Class::PrivateKey));
}

#[test]
fn key_and_certificate_in_one_file_are_two_findings() {
    let r = Repo::new();
    let (cert, _) = self_signed_cert("tls.example.com", Alg::P256, false, (2029, 4, 4));
    r.write("tls/combined.pem", format!("{}{cert}", pkcs8_pem(Alg::P256)));
    let f = r.scan();
    assert_eq!(f.len(), 2);
    assert_eq!(f[0].class, Class::PrivateKey);
    assert_eq!(f[1].title, "tls.example.com");
}

#[test]
fn key_in_a_python_triple_quoted_string_is_reported_once_without_its_material() {
    let r = Repo::new();
    let src = format!("\"\"\"Settings (test fixture).\"\"\"\nfrom cryptography.hazmat.primitives import serialization\n\nSIGNING_KEY = \"\"\"\n{}\"\"\"\n\nkey = serialization.load_pem_private_key(SIGNING_KEY.encode(), password=None)\n", pkcs8_pem(Alg::P256));
    r.write("app/settings.py", src);
    let f = r.scan();
    assert_eq!(f.len(), 1, "one key, one finding: {f:?}");
    assert_eq!((f[0].class.clone(), f[0].algorithm.as_str(), f[0].place.path.as_str()), (Class::PrivateKey, "ECDSA", "repo/app/settings.py"));
    assert_no_key_material(&f, key(Alg::P256).serialized_der());
}

#[test]
fn key_in_a_go_raw_string_is_reported_once() {
    let r = Repo::new();
    let p = pkcs8_pem(Alg::Ed25519);
    r.write("agent/key.go", format!("package agent\n\nvar signingKey = `{}`\n", p.trim_end()));
    let f = r.scan();
    assert_eq!(f.len(), 1);
    assert_eq!((f[0].algorithm.as_str(), f[0].place.path.as_str()), ("Ed25519", "repo/agent/key.go"));
    assert_no_key_material(&f, key(Alg::Ed25519).serialized_der());
}

/// Regression: a PEM body written with `\n` escapes (JS, Go, JSON strings) did not decode and the key was missed.
#[test]
fn key_in_a_single_line_string_with_escaped_newlines_is_found() {
    let r = Repo::new();
    let escaped = pkcs8_pem(Alg::P256).replace('\n', "\\n");
    r.write("web/keys.js", format!("// test fixture\nconst signingKey = \"{escaped}\";\nmodule.exports = {{ signingKey }};\n"));
    r.write("svc/key.go", format!("package svc\n\nconst signingKey = \"{escaped}\"\n"));
    let f = r.scan();
    assert_eq!(paths(&f), vec!["repo/svc/key.go", "repo/web/keys.js"]);
    assert!(f.iter().all(|x| x.class == Class::PrivateKey && x.algorithm == "ECDSA"));
    assert_no_key_material(&f, key(Alg::P256).serialized_der());
}

/// Regression: service-account style JSON keeps the key in one escaped string; it was missed.
#[test]
fn key_in_a_json_credentials_file_is_found_with_plain_or_escaped_slashes() {
    let r = Repo::new();
    let escaped = pkcs8_pem(Alg::Rsa2048).replace('\n', "\\n");
    r.write("secrets/a.json", format!("{{\"name\": \"signer\", \"private_key\": \"{escaped}\", \"owner\": \"ops@example.com\"}}\n"));
    r.write("secrets/b.json", format!("{{\"private_key\":\"{}\"}}", escaped.replace('/', "\\/")));
    let f = r.scan();
    assert_eq!(f.iter().map(|x| (x.place.path.as_str(), x.algorithm.as_str())).collect::<Vec<_>>(),
        vec![("repo/secrets/a.json", "RSA"), ("repo/secrets/b.json", "RSA")]);
    assert_no_key_material(&f, key(Alg::Rsa2048).serialized_der());
}

/// Regression: a key split over concatenated string literals (Python implicit, JS/Go `+`) was missed.
#[test]
fn key_split_over_concatenated_string_literals_is_found() {
    let r = Repo::new();
    let p = pkcs8_pem(Alg::P384);
    let lines: Vec<&str> = p.lines().collect();
    let py = format!("KEY = (\n{})\n", lines.iter().map(|l| format!("    \"{l}\\n\"\n")).collect::<String>());
    let js = format!("const KEY =\n{};\n", lines.iter().map(|l| format!("  \"{l}\\n\"")).collect::<Vec<_>>().join(" +\n"));
    let go = format!("package k\n\nconst key = {}\n", lines.iter().map(|l| format!("\"{l}\\n\"")).collect::<Vec<_>>().join(" +\n\t"));
    r.write("a.py", py);
    r.write("b.js", js);
    r.write("c.go", go);
    let f = r.scan();
    assert_eq!(f.iter().map(|x| (x.place.path.as_str(), x.algorithm.as_str())).collect::<Vec<_>>(),
        vec![("repo/a.py", "ECDSA"), ("repo/b.js", "ECDSA"), ("repo/c.go", "ECDSA")]);
    assert_no_key_material(&f, key(Alg::P384).serialized_der());
}

/// Regression: the code snippet kept with a finding echoed the whole line, key material included.
#[test]
fn a_code_line_that_embeds_a_key_never_echoes_it() {
    let r = Repo::new();
    let escaped = pkcs8_pem(Alg::P256).replace('\n', "\\n");
    let line = format!("const token = jwt.sign(claims, \"{escaped}\", {{ algorithm: 'RS256' }});");
    assert!(line.len() <= 400, "the line must be short enough to be scanned as code");
    r.write("auth/issue.js", format!("{line}\n"));
    let f = r.scan();
    assert_eq!(f.len(), 2, "{f:?}");
    assert_eq!(f[0].class, Class::PrivateKey);
    assert_eq!((f[1].class.clone(), f[1].place.path.as_str()), (Class::CodeToken, "repo/auth/issue.js:1"));
    assert_eq!(f[1].extra.as_deref(), Some(r#"const token = jwt.sign(claims, "[redacted]\n", { algorithm: 'RS256' });"#));
    assert_no_key_material(&f, key(Alg::P256).serialized_der());
}

#[test]
fn a_code_line_with_a_long_base64_blob_never_echoes_it() {
    let blob = STANDARD.encode([0xA7u8; 48]);
    let s = snippet(&format!("  const ct = crypto.publicEncrypt(pub, Buffer.from(\"{blob}\", \"base64\"));  "));
    assert_eq!(s, "const ct = crypto.publicEncrypt(pub, Buffer.from(\"[redacted]\", \"base64\"));");
}

#[test]
fn code_snippets_are_trimmed_and_capped_at_140_characters() {
    let line = format!("\t    k = rsa.generate_private_key(public_exponent=65537, key_size=2048)  # {}", "é".repeat(200));
    let s = snippet(&line);
    assert_eq!(s.chars().count(), 140);
    assert!(s.starts_with("k = rsa.generate_private_key("));
    assert_eq!(snippet("   x = 1   "), "x = 1");
}

// ---------------------------------------------------------------------------------------------------------------
// nginx
// ---------------------------------------------------------------------------------------------------------------

const EDGE_CONF: &str = "# Public API edge (test fixture)
server {
    listen 443 ssl;
    server_name api.example.com www.example.com;
    ssl_protocols TLSv1.2 TLSv1.3;
    ssl_ecdh_curve X25519:prime256v1;
    ssl_certificate /etc/nginx/tls/api.pem;
}
";

#[test]
fn nginx_config_without_a_pq_group_is_an_internet_facing_quick_win() {
    let r = Repo::new();
    r.write("deploy/nginx/edge.conf", EDGE_CONF);
    let f = r.scan();
    assert_eq!(f.len(), 1);
    let x = &f[0];
    assert_eq!(x.key, "ep:api.example.com:443");
    assert_eq!(x.title, "api.example.com");
    assert_eq!(x.what, "TLS server config (nginx)");
    assert_eq!(x.algorithm, "X25519 · prime256v1");
    assert_eq!((x.place.kind.as_str(), x.place.path.as_str(), x.place.how.as_str()), ("Config", "repo/deploy/nginx/edge.conf:6", "nginx config"));
    assert!(x.internet_facing);
    assert_eq!(x.class, Class::TlsConfig { pq: false, tls13: true, line: Some("ssl_ecdh_curve X25519:prime256v1;".into()) });
    assert_eq!(x.extra.as_deref(), Some("ssl_protocols TLSv1.2 TLSv1.3"));
    let l = &decide(f, None)[0];
    assert_eq!((l.priority, l.fix.as_str(), l.action.as_str()), (Prio::Now, "Quick win", "Change to: ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;"));
    assert_eq!(rules(l), vec!["R1", "M1", "F2"]);
}

#[test]
fn nginx_config_with_x25519mlkem768_is_safe() {
    let r = Repo::new();
    r.write("nginx.conf", "server {\n  listen 443 ssl;\n  server_name status.example.com;\n  ssl_protocols TLSv1.3;\n  ssl_ecdh_curve X25519MLKEM768:X25519;\n}\n");
    let f = r.scan();
    assert_eq!(f[0].class, Class::TlsConfig { pq: true, tls13: true, line: Some("ssl_ecdh_curve X25519MLKEM768:X25519;".into()) });
    assert_eq!(f[0].algorithm, "X25519MLKEM768 · X25519");
    let l = &decide(f, None)[0];
    assert_eq!((l.priority, rules(l)), (Prio::Safe, vec!["R9"]));
}

#[test]
fn nginx_config_without_a_curve_directive_uses_openssl_default_groups() {
    let r = Repo::new();
    r.write("sites/app.conf", "server {\n  listen 443 ssl;\n  server_name app.example.com;\n  ssl_certificate /etc/tls/app.pem;\n}\n");
    let f = r.scan();
    assert_eq!(f[0].algorithm, "OpenSSL default groups");
    assert_eq!(f[0].place.path, "repo/sites/app.conf", "no line number without the directive");
    assert_eq!(f[0].class, Class::TlsConfig { pq: false, tls13: true, line: None });
    assert_eq!(f[0].extra, None);
    assert_eq!(decide(f, None)[0].action, "Add: ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;");
}

#[test]
fn a_commented_out_pq_curve_does_not_count() {
    let r = Repo::new();
    r.write("a.conf", "server {\n  server_name a.example.com;\n  # ssl_ecdh_curve X25519MLKEM768:X25519;\n  #ssl_ecdh_curve X25519MLKEM768;\n  ssl_certificate /etc/tls/a.pem;\n}\n");
    let f = r.scan();
    assert_eq!(f[0].class, Class::TlsConfig { pq: false, tls13: true, line: None });
    assert_eq!(f[0].algorithm, "OpenSSL default groups");
}

#[test]
fn an_internal_tls12_only_config_is_raised_to_rotate_now() {
    let r = Repo::new();
    r.write("internal.conf", "server {\n  listen 8443 ssl;\n  server_name _;\n  ssl_protocols TLSv1 TLSv1.1 TLSv1.2;\n  ssl_ecdh_curve prime256v1;\n}\n");
    let f = r.scan();
    let x = &f[0];
    assert_eq!(x.key, format!("cfg:{}", r.abs("internal.conf")));
    assert_eq!(x.title, "internal.conf");
    assert!(!x.internet_facing);
    assert_eq!(x.class, Class::TlsConfig { pq: false, tls13: false, line: Some("ssl_ecdh_curve prime256v1;".into()) });
    let l = &decide(f, None)[0];
    assert_eq!((l.priority, rules(l)), (Prio::Now, vec!["R2", "R10", "F2"]));
}

#[test]
fn wildcard_server_names_are_not_endpoints() {
    let r = Repo::new();
    r.write("wild.conf", "server {\n  server_name *.example.com example.com;\n  ssl_ecdh_curve X25519;\n}\n");
    let f = r.scan();
    assert_eq!((f[0].title.as_str(), f[0].internet_facing), ("wild.conf", false));
    assert!(f[0].key.starts_with("cfg:"));
}

/// Regression: `# server_name`, `# ssl_protocols` and `proxy_ssl_server_name on;` were read as live directives.
#[test]
fn nginx_comments_and_lookalike_directives_are_ignored() {
    let r = Repo::new();
    r.write("edge.conf", "server {
    listen 443 ssl;
    proxy_ssl_server_name on;
    # server_name old.example.com;
    # ssl_protocols TLSv1.3;
    server_name api.example.com;
    ssl_protocols TLSv1.2;   # TLSv1.3 later
    ssl_ecdh_curve X25519;
}
");
    let f = r.scan();
    assert_eq!(f.len(), 1);
    assert_eq!((f[0].title.as_str(), f[0].key.as_str()), ("api.example.com", "ep:api.example.com:443"));
    assert_eq!(f[0].class, Class::TlsConfig { pq: false, tls13: false, line: Some("ssl_ecdh_curve X25519;".into()) });
    assert_eq!(f[0].extra.as_deref(), Some("ssl_protocols TLSv1.2"));
    assert_eq!(f[0].place.path, "repo/edge.conf:8");
}

#[test]
fn one_line_nginx_server_blocks_are_read() {
    let r = Repo::new();
    r.write("one.conf", "server { listen 443 ssl; server_name one.example.com; ssl_ecdh_curve X25519MLKEM768; }\n");
    let f = r.scan();
    assert_eq!(f[0].title, "one.example.com");
    assert_eq!(f[0].class, Class::TlsConfig { pq: true, tls13: true, line: Some("ssl_ecdh_curve X25519MLKEM768;".into()) });
}

/// Regression: any `.conf` containing "ssl_" (postgresql.conf, for one) was reported as an nginx TLS config.
#[test]
fn postgresql_conf_and_conf_files_without_nginx_ssl_directives_are_not_nginx_configs() {
    let r = Repo::new();
    r.write("db/postgresql.conf", "listen_addresses = '*'\nssl = on\nssl_cert_file = 'server.crt'\nssl_ecdh_curve = 'prime256v1'\n#ssl_ciphers = 'HIGH:MEDIUM'\n");
    r.write("app/settings.conf", "workers 4;\nlog_level info;\n");
    r.write("app/notes.conf", "# remember to set ssl_ecdh_curve X25519MLKEM768; later\n");
    r.write("site.txt", "server_name x.example.com; ssl_ecdh_curve X25519;\n");
    assert!(r.scan().is_empty());
}

/// Regression: OpenSSL group names are case-insensitive, and every ML-KEM group (also SecP256r1MLKEM768) is post-quantum.
#[test]
fn pq_curve_names_match_case_insensitively_and_include_every_mlkem_group() {
    for (curve, pq) in [("X25519MLKEM768:X25519", true), ("x25519mlkem768", true), ("SecP256r1MLKEM768:prime256v1", true),
                        ("SecP384r1MLKEM1024", true), ("?X25519MLKEM768:X25519", true), ("X25519:secp384r1", false), ("auto", false)] {
        assert_eq!(curve_is_pq(curve), pq, "{curve}");
    }
    let r = Repo::new();
    r.write("lc.conf", "server {\n  server_name lc.example.com;\n  ssl_ecdh_curve x25519mlkem768:x25519;\n}\n");
    assert!(matches!(r.scan()[0].class, Class::TlsConfig { pq: true, .. }));
}

// ---------------------------------------------------------------------------------------------------------------
// sshd_config
// ---------------------------------------------------------------------------------------------------------------

#[test]
fn sshd_config_without_a_pq_kex_ranks_next() {
    let r = Repo::new();
    r.write("infra/ssh/sshd_config", "Port 22\nKexAlgorithms curve25519-sha256,ecdh-sha2-nistp256\nHostKey /etc/ssh/ssh_host_ed25519_key\n");
    let f = r.scan();
    assert_eq!(f.len(), 1);
    let x = &f[0];
    assert_eq!((x.title.as_str(), x.what.as_str(), x.algorithm.as_str()), ("sshd_config", "SSH server config", "curve25519-sha256,ecdh-sha2-nistp256"));
    assert_eq!(x.key, format!("sshcfg:{}", r.abs("infra/ssh/sshd_config")));
    assert_eq!((x.place.kind.as_str(), x.place.path.as_str(), x.place.how.as_str()), ("Config", "repo/infra/ssh/sshd_config", "sshd_config"));
    assert_eq!(x.class, Class::SshConfig { pq: false });
    let l = &decide(f, None)[0];
    assert_eq!((l.priority, l.fix.as_str(), rules(l)), (Prio::Next, "Upgrade", vec!["R2"]));
}

#[test]
fn sshd_config_offering_mlkem_or_sntrup_is_safe() {
    for kex in ["mlkem768x25519-sha256,curve25519-sha256", "sntrup761x25519-sha512@openssh.com,curve25519-sha256", "curve25519-sha256,sntrup761x25519-sha512"] {
        let r = Repo::new();
        r.write("sshd_config", format!("KexAlgorithms {kex}\n"));
        let f = r.scan();
        assert_eq!((f[0].algorithm.as_str(), f[0].class.clone()), (kex, Class::SshConfig { pq: true }));
        assert_eq!(decide(f, None)[0].priority, Prio::Safe, "{kex}");
    }
}

#[test]
fn sshd_config_without_kex_assumes_the_openssh_default() {
    let r = Repo::new();
    r.write("etc/ssh/sshd_config", "Port 2222\nPasswordAuthentication no\n");
    let f = r.scan();
    assert_eq!((f[0].algorithm.as_str(), f[0].class.clone()), ("OpenSSH default", Class::SshConfig { pq: true }));
}

#[test]
fn sshd_comments_are_ignored_and_the_keyword_is_case_insensitive() {
    let r = Repo::new();
    r.write("sshd_config", "# KexAlgorithms mlkem768x25519-sha256\n#KexAlgorithms sntrup761x25519-sha512\n  kexalgorithms curve25519-sha256\n");
    let f = r.scan();
    assert_eq!((f[0].algorithm.as_str(), f[0].class.clone()), ("curve25519-sha256", Class::SshConfig { pq: false }));
}

#[test]
fn sshd_global_kex_wins_over_a_later_match_block() {
    let r = Repo::new();
    r.write("sshd_config", "KexAlgorithms sntrup761x25519-sha512@openssh.com\n\nMatch User deploy\n    KexAlgorithms curve25519-sha256\n");
    assert_eq!(r.scan()[0].class, Class::SshConfig { pq: true });
    let r = Repo::new();
    r.write("sshd_config", "Port 22\nMatch Address 10.0.0.0/8\n    KexAlgorithms curve25519-sha256\n");
    assert_eq!(r.scan()[0].algorithm, "curve25519-sha256", "an indented line is still read");
}

/// Regression: sshd accepts `Keyword=value`; `KexAlgorithms=curve25519-sha256` was missed and read as the PQ default.
#[test]
fn sshd_kex_written_with_an_equals_sign_is_read() {
    for (line, alg, pq) in [("KexAlgorithms=curve25519-sha256", "curve25519-sha256", false), ("KexAlgorithms = mlkem768x25519-sha256", "mlkem768x25519-sha256", true)] {
        let r = Repo::new();
        r.write("sshd_config", format!("{line}\n"));
        let f = r.scan();
        assert_eq!((f[0].algorithm.as_str(), f[0].class.clone()), (alg, Class::SshConfig { pq }), "{line}");
    }
}

/// Regression: `+` and `^` keep the (post-quantum) default list and `-` only removes from it; all three were read as
/// a plain list.
#[test]
fn sshd_kex_prefixes_follow_openssh_semantics() {
    let cases: &[(Option<&str>, bool)] = &[
        (None, true),
        (Some("curve25519-sha256"), false),
        (Some("curve25519-sha256,diffie-hellman-group14-sha256"), false),
        (Some("mlkem768nistp256-sha256"), true),
        (Some("\"mlkem768x25519-sha256\""), true),
        (Some("+diffie-hellman-group14-sha256"), true),
        (Some("^curve25519-sha256"), true),
        (Some("-diffie-hellman-group14-sha256"), true),
        (Some("-mlkem768x25519-sha256"), true),
        (Some("-mlkem768x25519-sha256,sntrup761x25519-sha512,sntrup761x25519-sha512@openssh.com"), false),
        (Some("-mlkem*,sntrup*"), false),
        (Some("-*"), false),
        (Some("-sntrup761x25519-sha51?,sntrup761x25519-sha512@openssh.com"), true),
    ];
    for (kex, pq) in cases { assert_eq!(ssh_kex_pq(*kex), *pq, "{kex:?}"); }
}

#[test]
fn only_sshd_config_files_are_read_as_server_configs() {
    let r = Repo::new();
    r.write("ssh_config", "KexAlgorithms curve25519-sha256\n");
    r.write("sshd_config.bak", "KexAlgorithms curve25519-sha256\n");
    r.write("hardened-sshd_config", "KexAlgorithms curve25519-sha256\n");
    assert_eq!(r.scan().iter().map(|x| x.title.as_str()).collect::<Vec<_>>(), vec!["hardened-sshd_config"]);
}

#[test]
fn glob_matches_like_sshd_wildcards() {
    assert!(glob(b"*", b""));
    assert!(glob(b"*", b"anything"));
    assert!(glob(b"mlkem*", b"mlkem768x25519-sha256"));
    assert!(glob(b"*@openssh.com", b"sntrup761x25519-sha512@openssh.com"));
    assert!(glob(b"a?c", b"abc"));
    assert!(!glob(b"a?c", b"ac"));
    assert!(!glob(b"mlkem*", b"curve25519-sha256"));
    assert!(!glob(b"abc", b"abcd"));
}

// ---------------------------------------------------------------------------------------------------------------
// RSA and ECC in source code
// ---------------------------------------------------------------------------------------------------------------

const RSA: &str = "RSA";
const EC: &str = "ECDSA / EdDSA";
const ENC: &str = "RSA encryption";
const KX: &str = "ECDH";
const JWT: &str = "JWT RSA/ECDSA";
const SIG: &str = "RSA/ECDSA signature";

#[test]
fn crypto_apis_are_detected_across_languages() {
    let table: &[(&str, &str, &str)] = &[
        // Python: cryptography, pycryptodome, PyJWT
        ("keys.py", "key = rsa.generate_private_key(public_exponent=65537, key_size=3072)", RSA),
        ("keys.py", "key = ec.generate_private_key(ec.SECP384R1())", EC),
        ("keys.py", "sk = Ed25519PrivateKey.generate()", EC),
        ("wrap.py", "ct = pub.encrypt(data, padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None))", ENC),
        ("kx.py", "shared = priv.exchange(ec.ECDH(), peer_public)", KX),
        ("kx.py", "priv = X25519PrivateKey.generate()", KX),
        ("tokens.py", "jwt.encode(claims, key, algorithm=\"ES256\")", JWT),
        ("tokens.py", "jwt.decode(tok, key, algorithms=[\"RS256\"])", JWT),
        ("legacy.py", "key = RSA.generate(2048)", RSA),
        ("legacy.py", "cipher = PKCS1_OAEP.new(key)", ENC),
        // Go: crypto/rsa, crypto/ecdsa, crypto/ed25519, crypto/ecdh, golang-jwt
        ("main.go", "k, err := rsa.GenerateKey(rand.Reader, 2048)", RSA),
        ("main.go", "k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)", EC),
        ("main.go", "pub, priv, err := ed25519.GenerateKey(nil)", EC),
        ("main.go", "ct, err := rsa.EncryptOAEP(sha256.New(), rand.Reader, pub, msg, nil)", ENC),
        ("main.go", "ct, err := rsa.EncryptPKCS1v15(rand.Reader, pub, msg)", ENC),
        ("main.go", "sig, err := rsa.SignPSS(rand.Reader, k, crypto.SHA256, h, nil)", SIG),
        ("main.go", "sig, err := rsa.SignPKCS1v15(rand.Reader, k, crypto.SHA256, h)", SIG),
        ("main.go", "sig, err := ecdsa.SignASN1(rand.Reader, k, h)", SIG),
        ("main.go", "k, err := ecdh.X25519().GenerateKey(rand.Reader)", KX),
        ("auth.go", "t := jwt.NewWithClaims(jwt.SigningMethodES256, claims)", JWT),
        // Java and Kotlin
        ("Keys.java", "KeyPairGenerator g = KeyPairGenerator.getInstance(\"RSA\");", RSA),
        ("Keys.java", "KeyPairGenerator g = KeyPairGenerator.getInstance(\"EC\");", EC),
        ("Sig.java", "Signature s = Signature.getInstance(\"SHA256withECDSA\");", SIG),
        ("Enc.java", "Cipher c = Cipher.getInstance(\"RSA/ECB/OAEPWithSHA-256AndMGF1Padding\");", ENC),
        ("Kx.java", "KeyAgreement ka = KeyAgreement.getInstance(\"X25519\");", KX),
        ("Jwt.java", "Algorithm alg = Algorithm.ECDSA384(pub, priv);", JWT),
        ("Jwt.kt", "val alg = SignatureAlgorithm.RS512", JWT),
        // Node / TypeScript
        ("keys.js", "crypto.generateKeyPair('rsa', { modulusLength: 4096 }, cb);", RSA),
        ("keys.mjs", "const { privateKey } = generateKeyPairSync(\"ec\", { namedCurve: \"P-256\" });", EC),
        ("enc.ts", "const ct = crypto.publicEncrypt(pub, buf);", ENC),
        ("enc.ts", "const ct = crypto.privateDecrypt({ key, padding: crypto.constants.RSA_PKCS1_OAEP_PADDING }, buf);", ENC),
        ("kx.ts", "const alice = crypto.createECDH('prime256v1');", KX),
        ("kx.ts", "const secret = crypto.diffieHellman({ privateKey, publicKey });", KX),
        ("auth.tsx", "jwt.sign(claims, key, { algorithm: 'PS512' })", JWT),
        // .NET, Ruby, PHP, Scala, Swift
        ("Keys.cs", "using var rsa = RSA.Create(3072);", RSA),
        ("Keys.cs", "using var p = new RSACryptoServiceProvider(2048);", RSA),
        ("Keys.cs", "using var ec = ECDsa.Create(ECCurve.NamedCurves.nistP256);", EC),
        ("Kx.cs", "using var dh = ECDiffieHellman.Create();", KX),
        ("keys.rb", "key = OpenSSL::PKey::RSA.generate(2048)", RSA),
        ("enc.php", "openssl_public_encrypt($data, $out, $pub, OPENSSL_PKCS1_OAEP_PADDING);", ENC),
        ("Keys.scala", "val g = KeyPairGenerator.getInstance(\"RSA\")", RSA),
    ];
    let r = Repo::new();
    for (i, (file, line, _)) in table.iter().enumerate() {
        r.write(&format!("src/{i:02}_{file}"), format!("// header\n{line}\n"));
    }
    let f = r.scan();
    assert_eq!(code(&f).len(), f.len(), "only code findings");
    assert_eq!(f.len(), table.len(), "exactly one finding per line: {:#?}", f.iter().map(|x| (&x.place.path, &x.algorithm)).collect::<Vec<_>>());
    for (i, (file, line, alg)) in table.iter().enumerate() {
        let at = format!("repo/src/{i:02}_{file}:2");
        let x = f.iter().find(|x| x.place.path == at).unwrap_or_else(|| panic!("not detected: {line}"));
        assert_eq!(x.algorithm, *alg, "{line}");
        let class = match *alg { RSA | EC | SIG => Class::CodeSignature, ENC => Class::CodeEncryption, KX => Class::CodeKeyExchange, _ => Class::CodeToken };
        assert_eq!(x.class, class, "{line}");
        assert_eq!(x.extra.as_deref(), Some(*line));
        assert_eq!(x.title, format!("{i:02}_{file}"));
    }
}

#[test]
fn a_code_finding_records_its_fields_and_verdict() {
    let r = Repo::new();
    r.write("app/keys.py", "import os\n    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)   \n");
    let f = r.scan();
    assert_eq!(f.len(), 1);
    let x = &f[0];
    assert_eq!(x.key, format!("code:{}:RSA", r.abs("app/keys.py")));
    assert_eq!((x.title.as_str(), x.what.as_str()), ("keys.py", "Creates RSA keys"));
    assert_eq!((x.place.kind.as_str(), x.place.path.as_str(), x.place.how.as_str()), ("Code", "repo/app/keys.py:2", "Source code"));
    assert_eq!(x.extra.as_deref(), Some("key = rsa.generate_private_key(public_exponent=65537, key_size=2048)"));
    let l = &decide(f, None)[0];
    assert_eq!((l.priority, rules(l), l.fix.as_str()), (Prio::Later, vec!["R6"], "Planned"));
}

#[test]
fn rsa_encryption_and_key_agreement_in_code_rank_next_under_the_assumed_data_lifetime() {
    let r = Repo::new();
    r.write("a.go", "ct, _ := rsa.EncryptOAEP(h, rand.Reader, pub, msg, nil)\n");
    r.write("b.go", "k, _ := ecdh.P256().GenerateKey(rand.Reader)\n");
    r.write("c.js", "jwt.sign(c, k, { algorithm: 'ES256' })\n");
    let locks = decide(r.scan(), None);
    let by = |a: &str| locks.iter().find(|l| l.algorithm == a).unwrap();
    assert_eq!((by(ENC).priority, rules(by(ENC))), (Prio::Next, vec!["R5", "M1"]));
    assert_eq!((by(KX).priority, rules(by(KX))), (Prio::Next, vec!["R5", "M1"]));
    assert_eq!((by(JWT).priority, rules(by(JWT))), (Prio::Later, vec!["R7"]));
}

#[test]
fn prose_comments_and_lookalike_names_are_not_code_findings() {
    let r = Repo::new();
    r.write("notes.py", "\
# We moved away from RSA keys last year; see the rsa migration notes.
rsa_key_path = \"/etc/app/rsa.pem\"
digest = hashlib.sha256(data).hexdigest()
token = jwt.encode(claims, secret, algorithm=\"HS256\")
ecdsa_enabled = False
print(\"call generate_private_key elsewhere\")
");
    r.write("util.go", "// Uses RSA under the hood.\nvar rsaBits = 2048\nh := sha256.Sum256(msg)\n");
    r.write("Dsa.java", "KeyPairGenerator g = KeyPairGenerator.getInstance(\"DSA\");\nSignature s = Signature.getInstance(\"SHA256withDSA\");\n");
    r.write("hmac.js", "jwt.sign(p, s, { algorithm: 'HS512' });\nconst ecdhNote = 'ECDH is discussed in the docs';\n");
    assert!(r.scan().is_empty(), "{:?}", r.scan());
}

#[test]
fn code_patterns_apply_only_to_source_files() {
    let r = Repo::new();
    let line = "k, err := rsa.GenerateKey(rand.Reader, 2048)\n";
    for f in ["README.md", "notes.txt", "main.c", "build.gradle", "main.go"] { r.write(f, line); }
    assert_eq!(paths(&r.scan()), vec!["repo/main.go:1"]);
}

#[test]
fn lines_longer_than_400_bytes_are_not_scanned_as_code() {
    let call = "k, err := rsa.GenerateKey(rand.Reader, 2048) // ";
    let at = |n: usize| format!("{call}{}", "x".repeat(n - call.len()));
    let r = Repo::new();
    r.write("a.go", format!("{}\n", at(400)));
    r.write("b.go", format!("{}\n", at(401)));
    assert_eq!(paths(&r.scan()), vec!["repo/a.go:1"]);
}

#[test]
fn repeated_calls_merge_into_one_lock_with_a_place_per_line() {
    let r = Repo::new();
    r.write("gen.go", "package gen\n\nfunc A() { rsa.GenerateKey(rand.Reader, 2048) }\n\n\n\nfunc B() { rsa.GenerateKey(rand.Reader, 4096) }\n");
    let f = r.scan();
    assert_eq!(paths(&f), vec!["repo/gen.go:3", "repo/gen.go:7"]);
    let locks = decide(f, None);
    assert_eq!(locks.len(), 1);
    assert_eq!(locks[0].places.iter().map(|p| p.path.as_str()).collect::<Vec<_>>(), vec!["repo/gen.go:3", "repo/gen.go:7"]);
}

#[test]
fn two_apis_on_one_line_are_two_findings_in_pattern_order() {
    let r = Repo::new();
    r.write("x.go", "k, _ := rsa.GenerateKey(r, 2048); sig, _ := rsa.SignPKCS1v15(r, k, h, d)\n");
    let f = r.scan();
    assert_eq!(f.iter().map(|x| x.algorithm.as_str()).collect::<Vec<_>>(), vec![RSA, SIG]);
    assert!(f.iter().all(|x| x.place.path == "repo/x.go:1"));
}

// ---------------------------------------------------------------------------------------------------------------
// Database connection strings
// ---------------------------------------------------------------------------------------------------------------

fn conn(url: &str) -> Option<(String, String, bool)> {
    let v = db_conns(url);
    assert!(v.len() <= 1, "{url}: {v:?}");
    v.into_iter().next().map(|(k, s, t, _)| (k, s, t))
}

fn tls_of(url: &str) -> bool { conn(url).unwrap_or_else(|| panic!("no connection found in {url}")).2 }

#[test]
fn postgres_tls_follows_sslmode() {
    for (q, tls) in [("", false), ("?sslmode=disable", false), ("?sslmode=allow", false), ("?sslmode=prefer", false),
                     ("?sslmode=require", true), ("?sslmode=verify-ca", true), ("?sslmode=verify-full", true),
                     ("?SSLMODE=REQUIRE", true), ("?application_name=api&sslmode=verify-full&connect_timeout=5", true),
                     ("?sslmode=require&sslmode=disable", false)] {
        assert_eq!(tls_of(&format!("postgres://app:pw@db.example.com:5432/orders{q}")), tls, "{q}");
    }
}

/// Regression: pgjdbc, node-postgres and asyncpg spell TLS as `ssl=true` / `ssl=require`; those were flagged.
#[test]
fn postgres_ssl_parameter_counts_as_tls() {
    assert!(tls_of("jdbc:postgresql://db.example.com:5432/app?ssl=true"));
    assert!(tls_of("postgresql+asyncpg://u:p@db.example.com/app?ssl=require"));
    assert!(!tls_of("jdbc:postgresql://db.example.com:5432/app?ssl=false"));
}

#[test]
fn mysql_tls_follows_its_ssl_mode_and_tls_options() {
    for (q, tls) in [("", false), ("?ssl-mode=REQUIRED", true), ("?ssl-mode=VERIFY_IDENTITY", true), ("?ssl-mode=DISABLED", false),
                     ("?ssl-mode=PREFERRED", false), ("?tls=true", true), ("?tls=skip-verify", true), ("?tls=custom-ca", true),
                     ("?tls=false", false), ("?tls=preferred", false), ("?sslmode=require", true)] {
        assert_eq!(tls_of(&format!("mysql://app:pw@mysql.example.com:3306/shop{q}")), tls, "{q}");
    }
    assert_eq!(conn("mariadb://maria.example.com/shop"), Some(("MySQL".into(), "mariadb://maria.example.com".into(), false)));
}

/// Regression: mysqlclient's `ssl_mode=` and Connector/J's `sslMode=VERIFY_CA` were not recognised.
#[test]
fn mysql_ssl_mode_spellings_from_other_drivers_count_as_tls() {
    assert!(tls_of("mysql+mysqldb://u:p@mysql.example.com/shop?ssl_mode=REQUIRED"));
    assert!(tls_of("jdbc:mysql://mysql.example.com:3306/shop?sslMode=VERIFY_CA"));
    assert!(tls_of("jdbc:mysql://mysql.example.com:3306/shop?useSSL=true&requireSSL=true"));
    assert!(!tls_of("jdbc:mysql://mysql.example.com:3306/shop?useSSL=false"));
}

#[test]
fn redis_needs_the_rediss_scheme_for_tls() {
    assert_eq!(conn("redis://cache.example.com:6379/0"), Some(("Redis".into(), "redis://cache.example.com:6379".into(), false)));
    assert_eq!(conn("rediss://cache.example.com:6380/0"), Some(("Redis".into(), "rediss://cache.example.com:6380".into(), true)));
    assert!(!tls_of("redis://cache.example.com?ssl=true"), "redis:// never negotiates TLS");
}

#[test]
fn mongodb_tls_follows_srv_and_its_tls_options() {
    for (url, tls) in [("mongodb://m.example.com:27017/app", false), ("mongodb://m.example.com/app?tls=true", true),
                       ("mongodb://m.example.com/app?ssl=true", true), ("mongodb+srv://u:p@cluster0.example.net/app", true),
                       ("mongodb://m.example.com/app?tls=false", false)] {
        assert_eq!(tls_of(url), tls, "{url}");
    }
    assert_eq!(conn("mongodb+srv://u:p@cluster0.example.net/app").unwrap().1, "mongodb+srv://cluster0.example.net");
}

/// Regression: `mongodb+srv` with `tls=false` (or `ssl=false`) turns TLS off but was reported as TLS.
#[test]
fn mongodb_srv_with_tls_turned_off_is_flagged() {
    assert!(!tls_of("mongodb+srv://u:p@cluster0.example.net/app?retryWrites=true&tls=false"));
    assert!(!tls_of("mongodb+srv://u:p@cluster0.example.net/app?ssl=false"));
}

/// Regression: SQLAlchemy style `scheme+driver://` URLs were not recognised at all.
#[test]
fn driver_qualified_schemes_are_recognised() {
    assert_eq!(conn("postgresql+psycopg2://u:p@db.example.com:5432/app"), Some(("PostgreSQL".into(), "postgresql+psycopg2://db.example.com:5432".into(), false)));
    assert_eq!(conn("mysql+pymysql://u:p@mysql.example.com/app"), Some(("MySQL".into(), "mysql+pymysql://mysql.example.com".into(), false)));
    assert_eq!(conn("redis+sentinel://sentinel.example.com:26379/mymaster").map(|c| c.0), Some("Redis".into()));
}

#[test]
fn credentials_are_stripped_and_ports_kept_as_written() {
    let cases = [
        ("postgres://app:s3cr3t@db.example.com:6432/orders?sslmode=disable", "postgres://db.example.com:6432"),
        ("postgresql://db.example.com/orders", "postgresql://db.example.com"),
        ("mysql://root:p%40ss@mysql.example.com/app", "mysql://mysql.example.com"),
        ("redis://:only-a-password@cache.example.com:6380/0", "redis://cache.example.com:6380"),
        ("mongodb://u:p@m1.example.com:27017,m2.example.com:27018/app?replicaSet=rs0", "mongodb://m1.example.com:27017,m2.example.com:27018"),
        ("postgres://user:p@ss@word@db.example.com/app", "postgres://db.example.com"),
        ("postgres://db.example.com/app?user=admin&password=hunter2", "postgres://db.example.com"),
        ("postgres://reader@db.example.com:5432", "postgres://db.example.com:5432"),
        ("postgres://u:p@10.0.3.7:5432/app", "postgres://10.0.3.7:5432"),
        ("postgres://u:p@[2001:db8::7]:5432/app", "postgres://[2001:db8::7]:5432"),
    ];
    for (url, shown) in cases {
        let (_, s, _) = conn(url).unwrap_or_else(|| panic!("missed {url}"));
        assert_eq!(s, shown, "{url}");
    }
}

#[test]
fn local_and_placeholder_hosts_are_ignored() {
    for url in ["postgres://u:p@localhost:5432/dev", "postgres://u:p@LOCALHOST/dev", "postgres://127.0.0.1/dev", "redis://127.1.2.3:6379",
                "mysql://0.0.0.0:3306/x", "postgres://u:p@${DB_HOST}:5432/app", "postgres://u:p@{{ .Values.db.host }}/app",
                "postgres://u:p@host:5432/db", "mongodb://hostname/db", "postgres://", "postgres:///var/run/postgresql/app"] {
        assert_eq!(db_conns(url), vec![], "{url}");
    }
}

/// Regression: the IPv6 loopback `[::1]` was not recognised as local.
#[test]
fn ipv6_loopback_is_local() {
    assert_eq!(db_conns("postgres://u:p@[::1]:5432/dev"), vec![]);
}

/// Regression: a password with a character that ends the match (quote, space, `<`) left `user:pass` in the host slot,
/// and it was shown as the host.
#[test]
fn a_half_parsed_userinfo_is_never_shown_as_the_host() {
    for url in ["DATABASE_URL=postgres://admin:pa\"ss@db.example.com/app", "url: postgres://admin:pass word@db.example.com/app",
                "postgres://admin:hunter2", "mysql://admin:p<w>d@db.example.com/x", "postgres://%2Fvar%2Frun%2Fpostgresql/app"] {
        let v = db_conns(url);
        assert!(v.iter().all(|(_, s, _, _)| !s.contains("admin") && !s.contains("pa") && !s.contains("hunter")), "{url}: {v:?}");
        assert_eq!(v, vec![], "{url}");
    }
}

#[test]
fn connection_strings_keep_their_line_numbers() {
    let t = "a = 1\nPRIMARY=postgres://p.example.com/app\n\nREPLICA=postgres://r.example.com/app CACHE=redis://c.example.com\n";
    let got: Vec<(String, usize)> = db_conns(t).into_iter().map(|(_, s, _, l)| (s, l)).collect();
    assert_eq!(got, vec![("postgres://p.example.com".into(), 2), ("postgres://r.example.com".into(), 4), ("redis://c.example.com".into(), 4)]);
}

#[test]
fn trailing_punctuation_is_not_part_of_the_host() {
    assert_eq!(conn("see postgres://db.example.com:5432).").unwrap().1, "postgres://db.example.com:5432");
    assert_eq!(conn("hosts: postgres://db.example.com, mysql").unwrap().1, "postgres://db.example.com");
}

#[test]
fn a_connection_string_without_tls_becomes_a_finding_with_no_credentials() {
    let r = Repo::new();
    r.write(".env", "DATABASE_URL=postgres://app:Sup3rSecretPw@orders.example.com:5432/orders?sslmode=prefer\nCACHE_URL=rediss://:CachePw77@cache.example.com:6380\n");
    let f = r.scan();
    assert_eq!(f.len(), 1);
    let x = &f[0];
    assert_eq!(x.key, format!("dbconn:{}:postgres://orders.example.com:5432", r.abs(".env")));
    assert_eq!((x.title.as_str(), x.what.as_str(), x.algorithm.as_str()), ("postgres://orders.example.com:5432", "PostgreSQL connection string without TLS", "no TLS required"));
    assert_eq!((x.place.kind.as_str(), x.place.path.as_str(), x.place.how.as_str()), ("Config", "repo/.env:1", "Connection string"));
    assert_eq!((x.class.clone(), x.extra.clone(), x.internet_facing), (Class::DbConn { kind: "PostgreSQL".into() }, None, false));
    let all = format!("{f:?}");
    for secret in ["Sup3rSecretPw", "CachePw77", "app:"] { assert!(!all.contains(secret), "{secret} leaked"); }
    let l = &decide(f, None)[0];
    assert_eq!((l.priority, rules(l), l.action.as_str()), (Prio::Next, vec!["D3"], "Add sslmode=verify-full to the connection string"));
}

#[test]
fn each_database_kind_gets_its_own_fix() {
    let r = Repo::new();
    r.write("config.yaml", "pg: postgres://pg.example.com/a\nmy: mysql://my.example.com/a\nrd: redis://rd.example.com\nmg: mongodb://mg.example.com/a\n");
    let locks = decide(r.scan(), None);
    let action = |t: &str| locks.iter().find(|l| l.title == t).unwrap().action.clone();
    assert_eq!(action("postgres://pg.example.com"), "Add sslmode=verify-full to the connection string");
    assert_eq!(action("mysql://my.example.com"), "Add ssl-mode=VERIFY_IDENTITY (or tls=true)");
    assert_eq!(action("redis://rd.example.com"), "Use rediss:// (TLS) instead of redis://");
    assert_eq!(action("mongodb://mg.example.com"), "Add tls=true to the connection string");
}

#[test]
fn connection_strings_are_read_from_code_and_config_files_only() {
    let r = Repo::new();
    let line = "url = \"postgres://db.example.com:5432/app\"\n";
    let read = ["a.yaml", "b.yml", "c.json", "d.toml", "e.ini", "f.properties", "g.conf", "h.env", "i.cfg", "j.tf", "k.py", "l.go", ".env.production"];
    for f in read { r.write(f, line); }
    for f in ["README.md", "notes.txt", "run.sh", "Makefile"] { r.write(f, line); }
    let mut got: Vec<String> = r.scan().iter().map(|x| x.place.path.trim_start_matches("repo/").trim_end_matches(":1").to_string()).collect();
    got.sort();
    let mut want: Vec<String> = read.iter().map(|s| s.to_string()).collect();
    want.sort();
    assert_eq!(got, want);
}

// ---------------------------------------------------------------------------------------------------------------
// Container image references
// ---------------------------------------------------------------------------------------------------------------

/// Regression: later `FROM <stage>` lines named build stages, which were reported (and pulled) as images.
#[test]
fn dockerfile_from_lines_name_images_but_not_build_stages_args_or_scratch() {
    let r = Repo::new();
    r.write("Dockerfile", "\
# syntax=docker/dockerfile:1
ARG BASE=python:3.12-slim
FROM --platform=$BUILDPLATFORM golang:1.22-alpine AS build
RUN go build ./...
FROM build AS test
FROM ${BASE} AS runtime
from gcr.io/distroless/static-debian12:nonroot
# FROM ubuntu:22.04
FROM scratch
COPY --from=build /out /app
FROM Runtime
FROM --platform=linux/amd64 postgres:16 as db
");
    assert_eq!(r.images(), vec!["golang:1.22-alpine", "gcr.io/distroless/static-debian12:nonroot", "postgres:16"]);
}

#[test]
fn a_stage_name_only_shadows_images_after_it_is_defined() {
    let r = Repo::new();
    r.write("Dockerfile", "FROM node:20 AS node\nFROM node\nFROM alpine AS base\n");
    r.write("api/Dockerfile", "FROM node\n");
    assert_eq!(r.images(), vec!["node:20", "alpine", "node"]);
}

#[test]
fn dockerfile_variants_are_read_by_name() {
    let r = Repo::new();
    r.write("Dockerfile.prod", "FROM nginx:1.27\n");
    r.write("api.dockerfile", "FROM node:22-slim\n");
    r.write("dockerfile", "FROM alpine:3.20\n");
    r.write("Dockerfile.txt.bak", "FROM debian:12\n");
    r.write("notes.md", "FROM ubuntu:24.04\n");
    let mut got = r.images();
    got.sort();
    assert_eq!(got, vec!["alpine:3.20", "debian:12", "nginx:1.27", "node:22-slim"]);
}

#[test]
fn compose_and_kubernetes_image_fields_are_collected_once_in_path_order() {
    let r = Repo::new();
    r.write("docker-compose.yml", "\
services:
  db:
    image: postgres:16-alpine
  cache:
    image: \"redis:7.2\"
  api:
    build: .
    image: 'registry.example.com:5000/team/api:1.4.2'
");
    r.write("deploy.yaml", "\
spec:
  template:
    spec:
      containers:
        - name: web
          image: nginx:1.27   # pinned
        - image: ghcr.io/example/worker:2.0
      initContainers:
        - name: migrate
          image: postgres:16-alpine
          imagePullPolicy: Always
");
    assert_eq!(r.images(), vec!["nginx:1.27", "ghcr.io/example/worker:2.0", "postgres:16-alpine", "redis:7.2", "registry.example.com:5000/team/api:1.4.2"]);
}

/// Regression: a Helm-style `image:` map (repository/tag on the next lines) was read as the image "repository:".
#[test]
fn helm_values_image_maps_and_templates_are_not_misread() {
    let r = Repo::new();
    r.write("chart/values.yaml", "\
image:
  repository: bitnami/redis
  tag: 7.2.5
sidecar:
  image: \"{{ .Values.global.registry }}/proxy:1.0\"
other:
  image: ${IMAGE}
  # image: commented/out:1
");
    assert_eq!(r.images(), Vec::<String>::new());
}

#[test]
fn referenced_images_skip_dependency_folders_but_not_a_root_with_such_a_name() {
    let r = Repo::named("vendor");
    r.write("node_modules/pkg/Dockerfile", "FROM node:18\n");
    r.write(".git/Dockerfile", "FROM git:1\n");
    r.write("third/vendor/Dockerfile", "FROM vendored:1\n");
    r.write("Dockerfile", "FROM python:3.12\n");
    assert_eq!(r.images(), vec!["python:3.12"]);
}

#[test]
fn database_images_are_recognised_by_their_last_path_segment() {
    let pg = Some("PostgreSQL");
    let cases: &[(&str, Option<&str>)] = &[
        ("postgres", pg), ("postgres:16-alpine", pg), ("docker.io/library/postgres@sha256:0123abcd", pg), ("timescale/timescaledb-ha:pg16", pg),
        ("pgvector/pgvector:pg16", pg), ("registry.example.com:5000/postgres:16", pg),
        ("mysql:8.4", Some("MySQL")), ("mariadb:11", Some("MySQL")), ("percona/percona-server:8.0", Some("MySQL")),
        ("REDIS:7", Some("Redis")), ("valkey/valkey:8", Some("Redis")), ("eqalpha/keydb", Some("Redis")),
        ("mongo:7", Some("MongoDB")), ("bitnami/mongodb:7.0", Some("MongoDB")),
        ("docker.elastic.co/elasticsearch/elasticsearch:8.15.0", Some("Elasticsearch")), ("opensearchproject/opensearch:2", Some("Elasticsearch")),
        ("cassandra:5", Some("Cassandra")), ("scylladb/scylla:6", Some("Cassandra")), ("clickhouse/clickhouse-server:24.8", Some("ClickHouse")),
        ("nginx:1.27", None), ("", None), ("example/app-postgres:1", None), ("postgres-proxy.example.com/app:1", None),
    ];
    for (img, want) in cases { assert_eq!(db_kind_of_image(img), *want, "{img}"); }
}

// ---------------------------------------------------------------------------------------------------------------
// Walking the tree
// ---------------------------------------------------------------------------------------------------------------

#[test]
fn dependency_build_and_vcs_folders_are_not_scanned() {
    let r = Repo::new();
    let k = pkcs8_pem(Alg::P256);
    for d in SKIP_DIRS { r.write(&format!("{d}/k.pem"), &k); }
    r.write("pkg/a/node_modules/dep/k.pem", &k);
    r.write("svc/__pycache__/k.pem", &k);
    r.write("src/k.pem", &k);
    assert_eq!(paths(&r.scan()), vec!["repo/src/k.pem"]);
    assert_eq!(r.files(), 1);
}

/// Regression: the skip list also applied to the root, so scanning a checkout called `build` (or `target`, `dist`,
/// `vendor`...) found nothing.
#[test]
fn a_root_named_like_a_skipped_folder_is_still_scanned() {
    for name in ["build", "target", "dist", "vendor"] {
        let r = Repo::named(name);
        r.write("src/k.pem", pkcs8_pem(Alg::P256));
        r.write("build/k.pem", pkcs8_pem(Alg::P256));
        assert_eq!(paths(&r.scan()), vec![format!("{name}/src/k.pem")], "{name}");
        assert_eq!(r.files(), 1);
    }
}

#[test]
fn skip_names_apply_to_folders_not_files() {
    let r = Repo::new();
    for f in ["build", "target", "vendor"] { r.write(f, pkcs8_pem(Alg::P256)); }
    assert_eq!(paths(&r.scan()), vec!["repo/build", "repo/target", "repo/vendor"]);
}

#[test]
fn binary_and_non_utf8_files_are_scanned_without_panicking() {
    let r = Repo::new();
    let mut blob = vec![0xff, 0xfe, 0x00, 0xc3, 0x28, 0x80];
    blob.extend(pkcs8_pem(Alg::Ed25519).as_bytes());
    blob.extend([0xe2, 0x82, 0x00, 0xf0, 0x9f]);
    r.write("bin/app.dat", &blob);
    r.write("bin/noise.bin", (0..=255u8).cycle().take(64 * 1024).collect::<Vec<_>>());
    r.write("src/latin1.py", b"# caf\xe9\nk = rsa.generate_private_key(public_exponent=65537, key_size=2048)\n");
    let f = r.scan();
    assert_eq!(f.iter().map(|x| (x.place.path.as_str(), x.algorithm.as_str())).collect::<Vec<_>>(), vec![("repo/bin/app.dat", "Ed25519"), ("repo/src/latin1.py:2", "RSA")]);
    assert_eq!(r.files(), 3);
}

#[test]
fn files_over_two_million_bytes_are_skipped() {
    let r = Repo::new();
    let k = pkcs8_pem(Alg::P256);
    let padded = |n: usize| { let mut v = k.clone().into_bytes(); v.resize(n, b'\n'); v };
    r.write("a-at-limit.pem", padded(2_000_000));
    r.write("b-over-limit.pem", padded(2_000_001));
    assert_eq!(paths(&r.scan()), vec!["repo/a-at-limit.pem"]);
    assert_eq!(r.files(), 1, "a skipped file is not counted");
}

#[cfg(unix)]
#[test]
fn symlink_loops_terminate_and_links_are_not_followed() {
    use std::os::unix::fs::symlink;
    let r = Repo::new();
    r.write("a/k.pem", pkcs8_pem(Alg::P256));
    symlink(&r.root, r.root.join("a/loop")).unwrap();
    symlink(".", r.root.join("a/self")).unwrap();
    symlink(r.root.join("a/k.pem"), r.root.join("linked.pem")).unwrap();
    symlink(r.root.join("missing"), r.root.join("dangling.pem")).unwrap();
    let root = r.root.clone();
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || { let _ = tx.send((scan_dir(&root, "Repo"), referenced_images(&root))); });
    let ((f, n), imgs) = rx.recv_timeout(std::time::Duration::from_secs(5)).expect("scan did not finish: symlink loop?");
    assert_eq!(paths(&f), vec!["repo/a/k.pem"]);
    assert_eq!(n, 1);
    assert!(imgs.is_empty());
}

#[test]
fn an_empty_or_missing_repository_has_no_findings() {
    let r = Repo::new();
    assert_eq!(r.scan().len(), 0);
    assert_eq!(r.files(), 0);
    let gone = r.root.join("does-not-exist");
    let (f, n) = scan_dir(&gone, "Repo");
    assert!(f.is_empty());
    assert_eq!(n, 0);
    assert!(referenced_images(&gone).is_empty());
}

#[test]
fn a_single_file_root_is_scanned() {
    let r = Repo::new();
    let p = r.write("only.pem", pkcs8_pem(Alg::P256));
    let (f, n) = scan_dir(&p, "Repo");
    assert_eq!((paths(&f), n), (vec!["only.pem".to_string()], 1));
}

/// Regression: the walk followed the directory order the file system returns, which differs between machines.
#[test]
fn findings_come_out_in_path_order() {
    let r = Repo::new();
    let k = pkcs8_pem(Alg::P256);
    let names = ["q", "c", "x", "a", "m", "f", "z", "b", "k", "e", "y", "d", "w", "g", "p", "h", "o", "i", "n", "j"];
    for n in names { r.write(&format!("{n}.pem"), &k); }
    r.write("l/inner.pem", &k);
    let mut want: Vec<String> = names.iter().map(|n| format!("repo/{n}.pem")).collect();
    want.push("repo/l/inner.pem".into());
    want.sort();
    assert_eq!(paths(&r.scan()), want);
}

#[test]
fn scanning_the_same_tree_twice_gives_identical_output() {
    let r = Repo::new();
    r.write("nginx/edge.conf", EDGE_CONF);
    r.write("keys/k.pem", pkcs8_pem(Alg::P256));
    r.write("app/db.py", "DB = \"postgres://db.example.com/app\"\nk = rsa.generate_private_key(public_exponent=65537, key_size=2048)\n");
    r.write("sshd_config", "KexAlgorithms curve25519-sha256\n");
    let a = format!("{:?}", scan_dir(&r.root, "Repo"));
    let b = format!("{:?}", scan_dir(&r.root, "Repo"));
    assert_eq!(a, b);
}

#[test]
fn the_place_kind_comes_from_the_caller_for_keys_and_certificates_only() {
    let r = Repo::new();
    r.write("k.pem", pkcs8_pem(Alg::P256));
    r.write("sshd_config", "KexAlgorithms curve25519-sha256\n");
    r.write("x.go", "rsa.GenerateKey(r, 2048)\n");
    let (f, _) = scan_dir(&r.root, "Image");
    let kinds: Vec<(&str, &str)> = f.iter().map(|x| (x.place.path.as_str(), x.place.kind.as_str())).collect();
    assert_eq!(kinds, vec![("repo/k.pem", "Image"), ("repo/sshd_config", "Config"), ("repo/x.go:1", "Code")]);
}

// ---------------------------------------------------------------------------------------------------------------
// PEM parsing
// ---------------------------------------------------------------------------------------------------------------

#[test]
fn pem_blocks_skip_header_lines_and_undecodable_bodies() {
    let text = format!("{}junk\n-----BEGIN X-----\n@@@\n-----END X-----\n{}", pem("ONE", b"first"), pem("TWO", b"second"));
    assert_eq!(pem_blocks(&text), vec![("ONE".to_string(), b"first".to_vec()), ("TWO".to_string(), b"second".to_vec())]);
    let with_headers = pem("RSA X", b"payload").replacen('\n', "\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-256-CBC,00\n\n", 1);
    assert_eq!(pem_blocks(&with_headers), vec![("RSA X".to_string(), b"payload".to_vec())]);
}

// ---------------------------------------------------------------------------------------------------------------
// Properties
// ---------------------------------------------------------------------------------------------------------------

/// Text made of the tokens the parsers look for, glued with arbitrary printable noise.
fn scanner_text() -> impl Strategy<Value = String> {
    let tok = prop_oneof![
        Just("-----BEGIN CERTIFICATE-----".to_string()), Just("-----END CERTIFICATE-----".to_string()),
        Just(format!("-----BEGIN {}-----", key_label("RSA"))), Just(format!("-----END {}-----", key_label("RSA"))),
        Just("MIIB".to_string()), Just("Proc-Type: 4".to_string()), Just("\\n".to_string()), Just("\" + \"".to_string()),
        Just("postgres://".to_string()), Just("mongodb+srv://".to_string()), Just("rediss://".to_string()), Just("u:p@".to_string()),
        Just("[::1]".to_string()), Just("?sslmode=".to_string()), Just("&tls=".to_string()),
        Just("ssl_ecdh_curve ".to_string()), Just("server_name ".to_string()), Just("ssl_protocols ".to_string()),
        Just("KexAlgorithms ".to_string()), Just("-mlkem*".to_string()), Just("FROM ".to_string()), Just(" AS ".to_string()),
        Just("image: ".to_string()), Just("rsa.GenerateKey(".to_string()), Just("algorithm: 'RS256'".to_string()),
        Just("\n".to_string()), Just(";".to_string()), Just("#".to_string()), Just("{".to_string()), Just("é".to_string()),
        "[ -~]{0,12}",
    ];
    proptest::collection::vec(tok, 0..60).prop_map(|v| v.concat())
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 48, .. ProptestConfig::default() })]

    #[test]
    fn the_scanner_never_panics_on_arbitrary_file_contents(
        bytes in proptest::collection::vec(any::<u8>(), 0..1024),
        text in scanner_text(),
        name in prop::sample::select(vec!["x.pem", "x.crt", "x.der", "nginx.conf", "x.py", "x.go", ".env", "x.yaml", "Dockerfile", "sshd_config", "x.bin"]),
    ) {
        let r = Repo::new();
        r.write(&format!("a/{name}"), &bytes);
        r.write(&format!("b/{name}"), &text);
        let (_, n) = scan_dir(&r.root, "Repo");
        prop_assert_eq!(n, 2);
        let _ = referenced_images(&r.root);
    }
}

proptest! {
    #[test]
    fn parsers_never_panic_on_arbitrary_text(text in scanner_text(), raw in "\\PC{0,200}") {
        for t in [&text, &raw] {
            let _ = pem_blocks(t);
            let _ = db_conns(t);
            let _ = snippet(t);
            let _ = ssh_kex_pq(Some(t));
            let _ = curve_is_pq(t);
        }
    }

    #[test]
    fn pem_bodies_round_trip_however_they_are_embedded(
        label in "[A-Z]{1,10}( [A-Z]{1,8}){0,2}",
        data in proptest::collection::vec(any::<u8>(), 0..400),
        width in 4usize..80,
        style in 0u8..4,
    ) {
        let b64 = STANDARD.encode(&data);
        let lines: Vec<&str> = b64.as_bytes().chunks(width).map(|c| std::str::from_utf8(c).unwrap()).collect();
        let begin = format!("-----BEGIN {label}-----");
        let end = format!("-----END {label}-----");
        let text = match style {
            0 => format!("{begin}\n{}\n{end}\n", lines.join("\n")),
            1 => format!("x = \"{begin}\\n{}\\n{end}\\n\"", lines.join("\\n")),
            2 => format!("k = (\"{begin}\\n\"\n{}\"{end}\\n\")", lines.iter().map(|l| format!("  \"{l}\\n\"\n")).collect::<String>()),
            _ => format!("k := \"{begin}\\n\" +\n{}\"{end}\"", lines.iter().map(|l| format!("\t\"{l}\\n\" +\n")).collect::<String>()),
        };
        prop_assert_eq!(pem_blocks(&text), vec![(label.clone(), data.clone())]);
    }

    #[test]
    fn connection_strings_never_keep_credentials(
        scheme in prop::sample::select(vec!["postgres", "postgresql", "postgresql+psycopg2", "mysql", "mariadb", "redis", "rediss", "mongodb", "mongodb+srv"]),
        user in "U[a-z0-9]{0,6}",
        pass in "Pw[A-Za-z0-9!#$%^&*()_~@:/?=+,;\\[\\]-]{0,16}",
        host in "[a-z]{1,10}\\.(internal|example\\.com|example\\.org)",
        port in proptest::option::of(1u16..65535),
        query in "(\\?[a-z]{1,8}=[a-z0-9]{1,8}){0,1}",
        quote in prop::sample::select(vec!["", "\"", "'", "`"]),
    ) {
        let port = port.map(|p| format!(":{p}")).unwrap_or_default();
        let line = format!("URL={quote}{scheme}://{user}:{pass}@{host}{port}/db{query}{quote}");
        let v = db_conns(&line);
        prop_assert_eq!(v.len(), 1, "{}", line);
        let (_, shown, _, ln) = &v[0];
        prop_assert!(!shown.contains("Pw") && !shown.contains('U'), "credentials kept: {} from {}", shown, line);
        prop_assert_eq!(shown, &format!("{scheme}://{host}{port}"));
        prop_assert_eq!(*ln, 1);
    }

    #[test]
    fn snippets_never_carry_long_base64_runs(
        prefix in "[ -~]{0,60}",
        data in proptest::collection::vec(any::<u8>(), 30..200),
        suffix in "[ -~]{0,60}",
    ) {
        let run = STANDARD.encode(&data);
        let s = snippet(&format!("{prefix}{run}{suffix}"));
        prop_assert!(s.chars().count() <= 140);
        prop_assert!(!s.contains(&run[..40]), "snippet kept key-like material: {}", s);
        prop_assert!(!Regex::new("[A-Za-z0-9+/=]{40,}").unwrap().is_match(&s), "a 40+ character base64 run survived: {}", s);
    }

    #[test]
    fn a_plain_kex_list_is_post_quantum_exactly_when_it_names_a_pq_method(
        classic in proptest::collection::vec(prop::sample::select(vec!["curve25519-sha256", "curve25519-sha256@libssh.org", "ecdh-sha2-nistp256",
            "ecdh-sha2-nistp384", "diffie-hellman-group14-sha256", "diffie-hellman-group16-sha512"]), 1..5),
        pq in proptest::option::of(prop::sample::select(crate::ssh::PQ_KEX.to_vec())),
        at in 0usize..5,
    ) {
        let mut list: Vec<&str> = classic.clone();
        if let Some(p) = pq { list.insert(at.min(list.len()), p); }
        let kex = list.join(",");
        prop_assert_eq!(ssh_kex_pq(Some(&kex)), pq.is_some());
        let (append, prepend, remove) = (format!("+{kex}"), format!("^{kex}"), format!("-{}", classic.join(",")));
        prop_assert!(ssh_kex_pq(Some(&append)));
        prop_assert!(ssh_kex_pq(Some(&prepend)));
        prop_assert!(ssh_kex_pq(Some(&remove)), "removing only classic methods keeps the PQ default");
    }

    #[test]
    fn glob_star_matches_everything_and_literals_match_themselves(s in "[a-z0-9@.-]{0,30}") {
        prop_assert!(glob(b"*", s.as_bytes()));
        prop_assert!(glob(s.as_bytes(), s.as_bytes()));
        let star_suffix = format!("{}*", &s[..s.len() / 2]);
        prop_assert!(glob(star_suffix.as_bytes(), s.as_bytes()));
    }
}
