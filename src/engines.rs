//! Open-source engines Rot8 runs and merges, when they are installed:
//!  - cbomkit-theia (PQCA/IBM, Apache-2.0): certificates, keys and crypto configs in folders and
//!    container images; its CycloneDX CBOM is mapped into Rot8 findings.
//!
//! Engines are optional: if one is missing, Rot8 says so in the report and keeps its own checks.
use crate::model::{Class, EngineRun, Finding, Place};
use std::collections::HashMap;
use std::path::PathBuf;
use std::time::{Duration, Instant};

/// Public root CAs shipped by the operating system or a language runtime. They are the OS vendor's to
/// update, not the team's to rotate, so they are counted and left out of the locks.
pub fn is_trust_store(path: &str) -> bool {
    const P: &[&str] = &["/etc/ssl/certs/", "/etc/ssl1.1/certs/", "/usr/share/ca-certificates/", "/etc/pki/ca-trust/", "/etc/pki/tls/certs/",
        "/etc/ssl/cert.pem", "/etc/ssl1.1/cert.pem", "ca-certificates.crt", "/certifi/cacert.pem", "/etc/ca-certificates/", "/lib/ssl/",
        "/usr/lib/ssl/", "/usr/local/ssl/certs/"];
    let p = path.replace('\\', "/");
    P.iter().any(|x| p.contains(x))
}

pub fn find(bin: &str) -> Option<PathBuf> {
    let mut dirs: Vec<PathBuf> = std::env::var_os("PATH").map(|p| std::env::split_paths(&p).collect()).unwrap_or_default();
    if let Some(h) = std::env::var_os("HOME") { dirs.push(PathBuf::from(h).join("go/bin")); }
    find_in(bin, &dirs)
}

/// The first `dir/bin` that is a file, trying `dirs` in order.
fn find_in(bin: &str, dirs: &[PathBuf]) -> Option<PathBuf> {
    dirs.iter().map(|d| d.join(bin)).find(|p| p.is_file())
}

/// Folders a code scan skips: caches, dependencies, version control and build output.
const IGNORE: &str = "__pycache__/,**/__pycache__/,*.pyc,node_modules/,**/node_modules/,.git/,.venv/,venv/,target/,dist/,build/";

/// The cbomkit-theia command line for `dir <path>` (with the ignore list) or `image <name>`.
fn args<'a>(kind: &'a str, target: &'a str) -> Vec<&'a str> {
    if kind == "dir" { vec![kind, target, "--ignore", IGNORE] } else { vec![kind, target] }
}

/// A failed run's status: the last non-blank line of its error output, at most 120 characters.
fn failure(stderr: &[u8]) -> String {
    let err = String::from_utf8_lossy(stderr);
    format!("failed: {}", err.lines().rev().find(|l| !l.trim().is_empty()).unwrap_or("").chars().take(120).collect::<String>())
}

/// Runs `cbomkit-theia dir <path>` or `cbomkit-theia image <name>` and maps the CBOM.
pub async fn theia(kind: &str, target: &str) -> (Vec<Finding>, EngineRun) {
    let t = Instant::now();
    let what = if kind == "image" { "Image" } else { "Code" };
    let mut run = EngineRun { name: "cbomkit-theia".into(), what: what.into(), status: "ok".into(), items: 0, secs: 0.0, note: String::new(), target: target.into(), ..Default::default() };
    let Some(bin) = find("cbomkit-theia") else {
        run.status = "not installed (go install github.com/cbomkit/cbomkit-theia@latest)".into();
        return (vec![], run);
    };
    let out = tokio::time::timeout(Duration::from_secs(900), tokio::process::Command::new(bin).args(args(kind, target)).kill_on_drop(true).output()).await;
    run.secs = t.elapsed().as_secs_f32();
    let bom: serde_json::Value = match out {
        Ok(Ok(o)) if o.status.success() => serde_json::from_slice(&o.stdout).unwrap_or_default(),
        Ok(Ok(o)) => { run.status = failure(&o.stderr); return (vec![], run); }
        Ok(Err(e)) => { run.status = format!("failed: {e}"); return (vec![], run); }
        Err(_) => { run.status = "timed out after 15 minutes".into(); return (vec![], run); }
    };
    let out = map_cbom(kind, target, &bom, &mut run);
    (out, run)
}

/// Maps a cbomkit-theia CycloneDX CBOM into findings: certificates (except public root CAs from a
/// trust store or a bundle of 20 or more at one place, which are counted in `run.left_out`) and
/// private or secret keys. Algorithms and other assets only count towards `run.items`. An image
/// with no components at all was not read, which `run.status` says.
fn map_cbom(kind: &str, target: &str, bom: &serde_json::Value, run: &mut EngineRun) -> Vec<Finding> {
    let comps = bom.get("components").and_then(|c| c.as_array()).cloned().unwrap_or_default();
    run.items = comps.len();
    if kind == "image" && comps.is_empty() {
        run.status = "found nothing: the image was not read (check the name, platform or registry access)".into();
        return vec![];
    }
    let by_ref: HashMap<String, &serde_json::Value> = comps.iter().filter_map(|c| Some((c.get("bom-ref")?.as_str()?.to_string(), c))).collect();
    let loc = |c: &serde_json::Value| c.pointer("/evidence/occurrences/0/location").and_then(|l| l.as_str()).unwrap_or("").to_string();
    let place = |c: &serde_json::Value| {
        let l = loc(c);
        Place { kind: if kind == "image" { "Image".into() } else { "Repo".into() },
                path: if kind == "image" { format!("{target} · {l}") } else { format!("{}/{}", target.trim_end_matches('/').rsplit('/').next().unwrap_or(target), l.trim_start_matches("./")) },
                how: "cbomkit-theia".into() }
    };
    let mut out = vec![];
    let mut skipped = std::collections::BTreeSet::new();
    let mut per_loc: HashMap<String, usize> = HashMap::new();
    for c in &comps {
        if c.pointer("/cryptoProperties/assetType").and_then(|a| a.as_str()) == Some("certificate") { *per_loc.entry(loc(c)).or_default() += 1; }
    }
    let bundle = |c: &serde_json::Value| per_loc.get(&loc(c)).copied().unwrap_or(0) >= 20;
    for c in &comps {
        let at = c.pointer("/cryptoProperties/assetType").and_then(|a| a.as_str()).unwrap_or("");
        match at {
            "certificate" if is_trust_store(&loc(c)) || bundle(c) => {
                if let Some(s) = c.pointer("/cryptoProperties/certificateProperties/subjectName").and_then(|v| v.as_str()) { skipped.insert(s.to_string()); }
            }
            "certificate" => {
                let cp = c.pointer("/cryptoProperties/certificateProperties");
                let s = |k: &str| cp.and_then(|p| p.get(k)).and_then(|v| v.as_str()).unwrap_or("").to_string();
                let (subject, issuer, until) = (s("subjectName"), s("issuerName"), s("notValidAfter"));
                let date: String = until.chars().take(10).collect();
                let year: i32 = date.get(..4).and_then(|y| y.parse().ok()).unwrap_or(0);
                let key = by_ref.get(&s("subjectPublicKeyRef")).and_then(|k| k.get("name")).and_then(|n| n.as_str()).unwrap_or("unknown key").to_string();
                let ca = !subject.is_empty() && subject == issuer;
                out.push(Finding {
                    key: format!("cert:{subject}|{date}"), title: subject.clone(),
                    what: if ca { format!("CA certificate, valid to {date}") } else { format!("Certificate, valid to {date}") },
                    algorithm: key, place: place(c), internet_facing: false,
                    class: Class::Certificate { is_ca: ca, year, quantum_safe: false }, extra: Some(format!("Issuer: {issuer}")),
                });
            }
            "related-crypto-material" => {
                let ty = c.pointer("/cryptoProperties/relatedCryptoMaterialProperties/type").and_then(|v| v.as_str()).unwrap_or("");
                if (ty == "private-key" || ty == "secret-key") && !loc(c).ends_with(".pyc") {
                    let l = loc(c);
                    let file = l.rsplit('/').next().unwrap_or(&l).to_string();
                    let snakeoil = file.contains("snakeoil");
                    out.push(Finding {
                        key: if kind == "image" { format!("key:{target}:{file}") } else { format!("key:{}", place(c).path) }, title: l.rsplit('/').next().unwrap_or(&l).to_string(),
                        what: if snakeoil { "Default key from the image's OS package: the same key in every container".into() } else if ty == "private-key" { "Private key".into() } else { "Secret key".into() },
                        algorithm: c.get("name").and_then(|n| n.as_str()).unwrap_or("key").to_string(), place: place(c), internet_facing: false,
                        class: Class::PrivateKey, extra: None,
                    });
                }
            }
            _ => {}
        }
    }
    run.left_out = skipped.len();
    if !skipped.is_empty() {
        run.note = format!("{} public root CAs from the operating system's trust store were left out of {target}: the OS vendor updates them.", skipped.len());
    }
    out
}

#[cfg(test)]
#[path = "tests/engines.rs"]
mod suite;
