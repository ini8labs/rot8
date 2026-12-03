//! Tests for `engines` (a child module of it, so private items are reachable via `super::`).
//! cbomkit-theia is never run: its CycloneDX CBOM output is crafted here and fed to the mapping.
use super::*;
use proptest::prelude::*;
use serde_json::{json, Value};

const IMAGE: &str = "registry.example.com/shop/web:1.4";
const NOT_READ: &str = "found nothing: the image was not read (check the name, platform or registry access)";

fn new_run() -> EngineRun {
    EngineRun { name: "cbomkit-theia".into(), status: "ok".into(), ..Default::default() }
}

fn bom(components: Vec<Value>) -> Value {
    json!({"bomFormat": "CycloneDX", "specVersion": "1.6", "metadata": {"tools": []}, "components": components})
}

fn map(kind: &str, target: &str, bom: &Value) -> (Vec<Finding>, EngineRun) {
    let mut run = new_run();
    let found = map_cbom(kind, target, bom, &mut run);
    (found, run)
}

fn cert(r: &str, loc: &str, subject: &str, issuer: &str, until: &str, key_ref: &str) -> Value {
    json!({"type": "cryptographic-asset", "bom-ref": r, "name": subject,
        "cryptoProperties": {"assetType": "certificate", "certificateProperties": {
            "subjectName": subject, "issuerName": issuer, "notValidAfter": until, "subjectPublicKeyRef": key_ref}},
        "evidence": {"occurrences": [{"location": loc, "line": 1}]}})
}

fn material(r: &str, loc: &str, name: &str, ty: &str) -> Value {
    json!({"type": "cryptographic-asset", "bom-ref": r, "name": name,
        "cryptoProperties": {"assetType": "related-crypto-material", "relatedCryptoMaterialProperties": {"type": ty}},
        "evidence": {"occurrences": [{"location": loc}]}})
}

fn algorithm(r: &str, name: &str, loc: &str) -> Value {
    json!({"type": "cryptographic-asset", "bom-ref": r, "name": name,
        "cryptoProperties": {"assetType": "algorithm", "algorithmProperties": {"primitive": "hash"}},
        "evidence": {"occurrences": [{"location": loc}]}})
}

fn ca_bundle(n: usize, loc: &str) -> Vec<Value> {
    (0..n).map(|i| cert(&format!("ca-{i}"), loc, &format!("CN=Example Root {i}"), &format!("CN=Example Root {i}"), "2035-01-01T00:00:00Z", "")).collect()
}

// ---------------------------------------------------------------- certificates and keys

#[test]
fn a_repository_cbom_maps_certificates_and_keys_to_findings() {
    let b = bom(vec![
        material("pub-1", "./deploy/tls/server.crt", "RSA-2048", "public-key"),
        cert("cert-1", "./deploy/tls/server.crt", "CN=api.example.com", "CN=Example Internal CA", "2027-03-01T12:00:00Z", "pub-1"),
        material("pk-1", "./deploy/tls/server.key", "RSA-2048", "private-key"),
        material("sk-1", "config/jwt.secret", "AES-256", "secret-key"),
        algorithm("alg-1", "SHA-256", "src/hash.py"),
        material("pk-2", "app/__pycache__/keys.cpython-312.pyc", "RSA-2048", "private-key"),
    ]);
    let (found, run) = map("dir", "/home/dev/projects/shop-api/", &b);
    assert_eq!((run.status.as_str(), run.items, run.left_out, run.note.as_str()), ("ok", 6, 0, ""));
    assert_eq!(found.len(), 3, "{found:#?}");

    let c = &found[0];
    assert_eq!(c.key, "cert:CN=api.example.com|2027-03-01");
    assert_eq!(c.title, "CN=api.example.com");
    assert_eq!(c.what, "Certificate, valid to 2027-03-01");
    assert_eq!(c.algorithm, "RSA-2048", "the algorithm comes from the referenced public key");
    assert_eq!((c.place.kind.as_str(), c.place.path.as_str(), c.place.how.as_str()), ("Repo", "shop-api/deploy/tls/server.crt", "cbomkit-theia"));
    assert_eq!(c.class, Class::Certificate { is_ca: false, year: 2027, quantum_safe: false });
    assert_eq!(c.extra.as_deref(), Some("Issuer: CN=Example Internal CA"));
    assert!(!c.internet_facing);

    let k = &found[1];
    assert_eq!((k.key.as_str(), k.title.as_str(), k.what.as_str(), k.algorithm.as_str()), ("key:shop-api/deploy/tls/server.key", "server.key", "Private key", "RSA-2048"));
    assert_eq!(k.place.path, "shop-api/deploy/tls/server.key");
    assert_eq!((k.class.clone(), k.extra.clone()), (Class::PrivateKey, None));

    let s = &found[2];
    assert_eq!((s.key.as_str(), s.title.as_str(), s.what.as_str(), s.algorithm.as_str()), ("key:shop-api/config/jwt.secret", "jwt.secret", "Secret key", "AES-256"));
}

#[test]
fn a_self_signed_certificate_is_a_ca_certificate() {
    let b = bom(vec![
        cert("c1", "certs/root.pem", "CN=Example Dev Root", "CN=Example Dev Root", "2034-12-31T23:59:59Z", ""),
        cert("c2", "certs/blank.pem", "", "", "2030-01-01T00:00:00Z", ""),
    ]);
    let (found, _) = map("dir", "repo", &b);
    assert_eq!(found[0].what, "CA certificate, valid to 2034-12-31");
    assert_eq!(found[0].class, Class::Certificate { is_ca: true, year: 2034, quantum_safe: false });
    assert_eq!(found[0].algorithm, "unknown key", "no key reference");
    assert_eq!(found[1].class, Class::Certificate { is_ca: false, year: 2030, quantum_safe: false }, "an empty subject is not a CA");
}

#[test]
fn certificates_with_missing_fields_still_map() {
    let b = bom(vec![json!({"bom-ref": "c", "cryptoProperties": {"assetType": "certificate"}})]);
    let (found, run) = map("dir", "/srv/app", &b);
    assert_eq!(found.len(), 1);
    let c = &found[0];
    assert_eq!((c.key.as_str(), c.title.as_str(), c.what.as_str(), c.algorithm.as_str()), ("cert:|", "", "Certificate, valid to ", "unknown key"));
    assert_eq!(c.class, Class::Certificate { is_ca: false, year: 0, quantum_safe: false });
    assert_eq!(c.place.path, "app/");
    assert_eq!(run.items, 1);
}

#[test]
fn folder_places_start_with_the_folder_name() {
    let b = bom(vec![material("k", "./keys/id_rsa", "RSA-4096", "private-key")]);
    for target in ["/home/dev/shop-api", "/home/dev/shop-api/", "shop-api", "./shop-api"] {
        let (found, _) = map("dir", target, &b);
        assert_eq!(found[0].place.path, "shop-api/keys/id_rsa", "{target}");
        assert_eq!(found[0].key, "key:shop-api/keys/id_rsa");
    }
}

#[test]
fn image_keys_are_keyed_by_image_and_file_and_default_keys_are_called_out() {
    let b = bom(vec![
        material("k1", "/etc/ssl/private/ssl-cert-snakeoil.key", "RSA-2048", "private-key"),
        json!({"bom-ref": "k2", "cryptoProperties": {"assetType": "related-crypto-material", "relatedCryptoMaterialProperties": {"type": "private-key"}},
            "evidence": {"occurrences": [{"location": "/app/certs/tls.key"}]}}),
    ]);
    let (found, run) = map("image", IMAGE, &b);
    assert_eq!(run.status, "ok");
    assert_eq!(found.len(), 2);
    let s = &found[0];
    assert_eq!(s.key, format!("key:{IMAGE}:ssl-cert-snakeoil.key"));
    assert_eq!(s.title, "ssl-cert-snakeoil.key");
    assert_eq!(s.what, "Default key from the image's OS package: the same key in every container");
    assert_eq!((s.place.kind.as_str(), s.place.path.as_str()), ("Image", format!("{IMAGE} · /etc/ssl/private/ssl-cert-snakeoil.key").as_str()));
    let t = &found[1];
    assert_eq!((t.key.as_str(), t.what.as_str(), t.algorithm.as_str()), (format!("key:{IMAGE}:tls.key").as_str(), "Private key", "key"), "a key without a name");
}

#[test]
fn algorithms_public_keys_and_other_assets_only_count_as_items() {
    let b = bom(vec![
        algorithm("a1", "SHA-256", "src/a.go"),
        algorithm("a2", "RSA-2048", "src/b.go"),
        material("p1", "src/c.go", "EC-P256", "public-key"),
        material("t1", "src/d.go", "token", "token"),
        json!({"bom-ref": "proto", "cryptoProperties": {"assetType": "protocol", "protocolProperties": {"type": "tls"}}}),
        json!({"bom-ref": "lib", "type": "library", "name": "openssl"}),
    ]);
    let (found, run) = map("dir", "repo", &b);
    assert!(found.is_empty(), "{found:#?}");
    assert_eq!((run.items, run.status.as_str()), (6, "ok"));
}

#[test]
fn compiled_python_files_are_not_keys() {
    let b = bom(vec![material("k", "lib/__pycache__/crypto.cpython-311.pyc", "RSA-2048", "private-key"), material("s", "lib/a.pyc", "AES", "secret-key")]);
    assert!(map("dir", "repo", &b).0.is_empty());
}

// ---------------------------------------------------------------- what is left out

#[test]
fn trust_store_certificates_are_left_out_and_counted_once_per_subject() {
    let mut comps = vec![
        cert("t1", "/etc/ssl/certs/ca-certificates.crt", "CN=Example Root A", "CN=Example Root A", "2038-01-01T00:00:00Z", ""),
        cert("t2", "/etc/ssl/certs/ca-certificates.crt", "CN=Example Root B", "CN=Example Root B", "2038-01-01T00:00:00Z", ""),
        cert("t3", "/etc/pki/tls/certs/ca-bundle.crt", "CN=Example Root A", "CN=Example Root A", "2038-01-01T00:00:00Z", ""),
        cert("t4", "/usr/share/ca-certificates/mozilla/Example_Root_C.crt", "CN=Example Root C", "CN=Example Root C", "2040-01-01T00:00:00Z", ""),
    ];
    comps.push(cert("own", "/app/certs/server.crt", "CN=shop.example.com", "CN=Example Issuing CA", "2027-06-30T00:00:00Z", ""));
    let (found, run) = map("image", IMAGE, &bom(comps));
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].title, "CN=shop.example.com");
    assert_eq!(found[0].place.path, format!("{IMAGE} · /app/certs/server.crt"));
    assert_eq!(run.left_out, 3);
    assert_eq!(run.note, format!("3 public root CAs from the operating system's trust store were left out of {IMAGE}: the OS vendor updates them."));
    assert_eq!(run.items, 5);
}

#[test]
fn twenty_certificates_in_one_file_are_a_bundle_but_nineteen_are_not() {
    let (found, run) = map("dir", "repo", &bom(ca_bundle(20, "vendor/cacert-bundle.pem")));
    assert!(found.is_empty());
    assert_eq!(run.left_out, 20);
    let (found, run) = map("dir", "repo", &bom(ca_bundle(19, "vendor/cacert-bundle.pem")));
    assert_eq!(found.len(), 19);
    assert_eq!((run.left_out, run.note.as_str()), (0, ""));
    let mut spread = ca_bundle(10, "vendor/a.pem");
    spread.extend(ca_bundle(10, "vendor/b.pem").into_iter().map(|mut c| { c["bom-ref"] = json!(format!("b-{}", c["bom-ref"].as_str().unwrap())); c }));
    assert_eq!(map("dir", "repo", &bom(spread)).0.len(), 20, "the count is per file, not per scan");
}

#[test]
fn trust_store_paths_are_recognised_on_any_os_path_style() {
    for p in ["/etc/ssl/certs/ca-certificates.crt", "/etc/ssl/certs/Example_Root.pem", "/etc/ssl1.1/certs/x.pem", "/etc/ssl/cert.pem", "/etc/ssl1.1/cert.pem",
        "/usr/share/ca-certificates/mozilla/X.crt", "/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem", "/etc/pki/tls/certs/ca-bundle.crt",
        "/opt/app/ca-certificates.crt", "/usr/lib/python3/dist-packages/certifi/cacert.pem", "/etc/ca-certificates/extracted/x.pem",
        "/usr/lib/ssl/certs/x.pem", "/usr/local/ssl/certs/x.pem", "C:\\msys64\\usr\\share\\ca-certificates\\x.crt"] {
        assert!(is_trust_store(p), "{p}");
    }
    for p in ["", "/app/certs/server.crt", "deploy/tls/ca.pem", "/home/dev/project/certs/ca.crt", "/etc/nginx/ssl/site.crt", "/etc/ssl/private/site.key"] {
        assert!(!is_trust_store(p), "{p}");
    }
}

// ---------------------------------------------------------------- empty and failed runs

#[test]
fn an_image_with_no_components_was_not_read() {
    for b in [bom(vec![]), json!({"components": null}), json!({}), Value::Null, json!([1, 2])] {
        let (found, run) = map("image", IMAGE, &b);
        assert!(found.is_empty());
        assert_eq!((run.status.as_str(), run.items), (NOT_READ, 0), "{b}");
    }
}

#[test]
fn an_empty_repository_result_is_a_clean_run() {
    let (found, run) = map("dir", "/home/dev/empty-repo", &bom(vec![]));
    assert!(found.is_empty());
    assert_eq!((run.status.as_str(), run.items, run.left_out), ("ok", 0, 0));
}

#[test]
fn a_failed_run_reports_the_last_line_of_its_errors() {
    assert_eq!(failure(b"info: starting\nwarn: slow registry\nerror: cannot open image\n"), "failed: error: cannot open image");
    assert_eq!(failure(b"single line, no newline"), "failed: single line, no newline");
    assert_eq!(failure(b""), "failed: ");
    // regression: output ending in blank lines gave "failed: " with the reason lost
    assert_eq!(failure(b"Error: unauthorized: authentication required\n\n   \n"), "failed: Error: unauthorized: authentication required");
    assert_eq!(failure(b"Error: boom\r\n\r\n"), "failed: Error: boom");
    let long = "x".repeat(300);
    assert_eq!(failure(long.as_bytes()), format!("failed: {}", "x".repeat(120)));
    assert_eq!(failure("é".repeat(200).as_bytes()), format!("failed: {}", "é".repeat(120)), "cut by characters, not bytes");
    assert_eq!(failure(b"bad \xff\xfe bytes"), "failed: bad \u{fffd}\u{fffd} bytes");
}

#[test]
fn the_command_line_skips_dependency_and_build_folders_for_code_only() {
    assert_eq!(args("image", "nginx:1.27"), ["image", "nginx:1.27"]);
    let a = args("dir", "/home/dev/shop-api");
    assert_eq!(a[..3], ["dir", "/home/dev/shop-api", "--ignore"]);
    assert_eq!(a.len(), 4);
    let ignored: Vec<&str> = a[3].split(',').collect();
    for p in ["__pycache__/", "**/__pycache__/", "*.pyc", "node_modules/", "**/node_modules/", ".git/", ".venv/", "venv/", "target/", "dist/", "build/"] {
        assert!(ignored.contains(&p), "{p} is ignored");
    }
    assert_eq!(ignored.len(), 11);
}

// ---------------------------------------------------------------- finding the tool

#[test]
fn the_tool_is_found_in_the_first_directory_that_has_it() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = |n: &str| { let d = tmp.path().join(n); std::fs::create_dir_all(&d).unwrap(); d };
    let (empty, folder, first, second) = (dir("empty"), dir("folder"), dir("first"), dir("second"));
    std::fs::create_dir_all(folder.join("cbomkit-theia")).unwrap();
    std::fs::write(first.join("cbomkit-theia"), "#!/bin/sh\n").unwrap();
    std::fs::write(second.join("cbomkit-theia"), "#!/bin/sh\n").unwrap();
    let missing = tmp.path().join("does-not-exist");
    let dirs = vec![missing.clone(), empty.clone(), folder.clone(), first.clone(), second.clone()];
    assert_eq!(find_in("cbomkit-theia", &dirs), Some(first.join("cbomkit-theia")), "a folder with the tool's name is not the tool");
    assert_eq!(find_in("cbomkit-theia", &[second.clone(), first.clone()]), Some(second.join("cbomkit-theia")), "order decides");
    assert_eq!(find_in("cbomkit-theia", &[missing, empty, folder]), None);
    assert_eq!(find_in("cbomkit-theia", &[]), None);
    assert_eq!(find_in("other-tool", &dirs), None);
}

// ---------------------------------------------------------------- robustness

fn any_component() -> impl Strategy<Value = Value> {
    let s = |v: &str| Just(v.to_string());
    let asset = prop_oneof![s("certificate"), s("related-crypto-material"), s("algorithm"), s("protocol"), s(""), "\\PC{0,8}"];
    let ty = prop_oneof![s("private-key"), s("secret-key"), s("public-key"), "\\PC{0,8}"];
    let loc = prop_oneof![Just("/etc/ssl/certs/x.pem".to_string()), Just("a.pyc".to_string()), Just(String::new()), "\\PC{0,30}"];
    (asset, ty, loc, "\\PC{0,20}", "\\PC{0,20}", "\\PC{0,24}", 0u8..4).prop_map(|(asset, ty, loc, subject, issuer, until, r)| json!({
        "bom-ref": format!("r{r}"), "name": subject,
        "cryptoProperties": {"assetType": asset, "relatedCryptoMaterialProperties": {"type": ty},
            "certificateProperties": {"subjectName": subject, "issuerName": issuer, "notValidAfter": until, "subjectPublicKeyRef": format!("r{}", (r + 1) % 4)}},
        "evidence": {"occurrences": [{"location": loc}]}}))
}

proptest! {
    #[test]
    fn mapping_never_panics_and_accounts_for_every_component(
        comps in proptest::collection::vec(any_component(), 0..30),
        kind in prop_oneof![Just("dir"), Just("image")],
        target in "\\PC{0,20}",
    ) {
        let n = comps.len();
        let (found, run) = map(kind, &target, &bom(comps));
        prop_assert_eq!(run.items, n);
        prop_assert!(found.len() <= n);
        prop_assert!(run.left_out <= n);
        for f in &found {
            prop_assert_eq!(f.place.how.as_str(), "cbomkit-theia");
            prop_assert!(!f.internet_facing);
            prop_assert!(f.key.starts_with("cert:") || f.key.starts_with("key:"));
        }
        if kind == "image" && n == 0 { prop_assert_eq!(run.status.as_str(), NOT_READ); } else { prop_assert_eq!(run.status.as_str(), "ok"); }
    }

    #[test]
    fn failure_never_panics_and_stays_short(bytes in proptest::collection::vec(any::<u8>(), 0..400)) {
        let s = failure(&bytes);
        prop_assert!(s.starts_with("failed: "));
        prop_assert!(s.chars().count() <= "failed: ".len() + 120);
        prop_assert!(!s.contains('\n'));
    }
}
