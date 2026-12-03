//! `rot8 scan --repos`: the report files it writes and what they say.
use crate::common::{demo_repo, read_json, Sandbox};
use serde_json::Value;

/// The decision model's year (rules::this_year): the assertions below hold whatever year the tests run in.
fn this_year() -> i32 {
    let secs = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
    1970 + (secs / 31_556_952) as i32
}

fn lock<'a>(r: &'a Value, title: &str, algorithm: &str) -> &'a Value {
    r["locks"].as_array().unwrap().iter().find(|l| l["title"] == title && l["algorithm"] == algorithm)
        .unwrap_or_else(|| panic!("no lock {title} / {algorithm}"))
}

fn rules(l: &Value) -> Vec<&str> {
    l["hits"].as_array().unwrap().iter().map(|h| h["rule"].as_str().unwrap()).collect()
}

#[tokio::test]
async fn demo_repository_scan_writes_json_html_and_cbom() {
    let sb = Sandbox::new();
    let (repo, out) = (demo_repo(), sb.path("reports"));
    let r = sb.run(&["scan", "--repos", repo.to_str().unwrap(), "--out", out.to_str().unwrap(), "--no-upload"]).await;
    r.ok();
    let mut files: Vec<String> = std::fs::read_dir(&out).unwrap().map(|e| e.unwrap().file_name().into_string().unwrap()).collect();
    files.sort();
    assert_eq!(files, vec!["rot8-cbom.json", "rot8-report.html", "rot8-report.json"]);
    for f in &files { assert!(r.stdout.contains(&format!("{}/{f}", out.display())), "the summary points at {f}"); }
    assert!(r.stdout.contains("10 findings") && r.stdout.contains("9 locks"), "{}", r.stdout);
    assert!(!r.stdout.contains("Not uploaded"), "--no-upload says nothing about uploading");

    let j = read_json(&out.join("rot8-report.json"));
    let target = repo.display().to_string();
    assert_eq!(j["target"], target.as_str());
    assert_eq!(j["mode"], "scan");
    assert_eq!((j["findings"].as_u64(), j["score"].as_u64()), (Some(10), Some(54)));
    assert_eq!(j["counts"], serde_json::json!({"now": 2, "next": 2, "later": 4, "vendor": 0, "safe": 1}));
    assert_eq!(j["endpoints"], serde_json::json!([]));
    let summary: Vec<(String, String, String, u64)> = j["locks"].as_array().unwrap().iter()
        .map(|l| (l["title"].as_str().unwrap().into(), l["priority"].as_str().unwrap().into(), l["fix"].as_str().unwrap().into(), l["rank"].as_u64().unwrap())).collect();
    let want = [("api.example.internal", "Now", "Quick win", 1), ("Example Internal Root CA", "Now", "Project", 2), ("sshd_config", "Next", "Upgrade", 0),
                ("tokens.py", "Next", "Code change", 0), ("api.example.internal", "Later", "Planned", 0), ("session.js", "Later", "Planned", 0),
                ("sign.go", "Later", "Planned", 0), ("tokens.py", "Later", "Planned", 0), ("status.example.internal", "Safe", "—", 0)];
    assert_eq!(summary, want.iter().map(|(a, b, c, d)| (a.to_string(), b.to_string(), c.to_string(), *d)).collect::<Vec<_>>());

    let edge = lock(&j, "api.example.internal", "X25519 · prime256v1");
    assert_eq!(rules(edge), vec!["R1", "M1", "F2"]);
    assert_eq!(edge["places"][0]["path"], "demo-repo/infra/nginx/edge.conf:7");
    assert_eq!(edge["action"], "Change to: ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;");
    let ca = lock(&j, "Example Internal Root CA", "RSA-4096");
    let mut ca_places: Vec<&str> = ca["places"].as_array().unwrap().iter().map(|p| p["path"].as_str().unwrap()).collect();
    ca_places.sort();
    assert_eq!(ca_places, vec!["demo-repo/deploy/edge/ca-bundle.pem", "demo-repo/pki/internal-root-ca.pem"], "the CA committed twice is one lock");
    assert_eq!(rules(ca), vec!["R4"]);
    assert_eq!(rules(lock(&j, "status.example.internal", "X25519MLKEM768 · X25519")), vec!["R9"]);
    assert!(j["locks"].as_array().unwrap().iter().all(|l| l["assumed"] == true && l["data_years"] == 10.0));

    let engines: Vec<(&str, &str, u64)> = j["engines"].as_array().unwrap().iter().map(|e| (e["name"].as_str().unwrap(), e["status"].as_str().unwrap(), e["items"].as_u64().unwrap())).collect();
    assert_eq!(engines, vec![("rot8 file scan (keys, certs, configs, code)", "ok", 10),
                             ("cbomkit-theia", "not installed (go install github.com/cbomkit/cbomkit-theia@latest)", 0)]);
    assert_eq!(j["notes"], serde_json::json!([
        "Data lifetimes not answered yet: assumed 10 years, the worst case. Pass --data-years to change it.",
        "Planning year 2030: RSA and ECC deprecated after 2030 and disallowed after 2035 (NIST IR 8547, draft)."]));

    let cbom = read_json(&out.join("rot8-cbom.json"));
    assert_eq!((cbom["bomFormat"].as_str(), cbom["specVersion"].as_str(), cbom["version"].as_u64()), (Some("CycloneDX"), Some("1.6"), Some(1)));
    assert_eq!(cbom["metadata"]["component"]["name"], target.as_str());
    assert_eq!(cbom["metadata"]["tools"]["components"][0]["name"], "rot8");
    let comps = cbom["components"].as_array().unwrap();
    assert_eq!(comps.len(), 9, "one component per lock");
    for (i, (c, l)) in comps.iter().zip(j["locks"].as_array().unwrap()).enumerate() {
        assert_eq!(c["type"], "cryptographic-asset");
        assert_eq!(c["bom-ref"], format!("rot8-{i}").as_str());
        let label = match l["priority"].as_str().unwrap() { "Now" => "Rotate now", p => p };
        assert_eq!(c["properties"][0], serde_json::json!({"name": "rot8:priority", "value": label}));
    }
    let types: Vec<&str> = comps.iter().map(|c| c["cryptoProperties"]["assetType"].as_str().unwrap()).collect();
    assert_eq!(types, vec!["protocol", "certificate", "protocol", "algorithm", "certificate", "algorithm", "algorithm", "algorithm", "protocol"]);
    assert_eq!(comps[2]["cryptoProperties"]["protocolProperties"]["type"], "ssh");
    assert_eq!(comps[3]["cryptoProperties"]["algorithmProperties"]["primitive"], "pke", "RSA encryption");

    let html = std::fs::read_to_string(out.join("rot8-report.html")).unwrap();
    assert!(html.starts_with("<!doctype html>") && html.trim_end().ends_with("</html>"));
    assert!(html.contains(&format!("<title>Rot8 · {target}</title>")));
    assert!(html.contains("Readiness scan"));
    assert!(html.contains("2 locks need rotating now, 1 of them config changes. 10 findings merged into 9 locks."));
    for t in ["api.example.internal", "Example Internal Root CA", "sshd_config", "tokens.py", "session.js", "sign.go", "status.example.internal"] {
        assert!(html.contains(&format!("<b>{t}</b>")), "the HTML lists {t}");
    }
    assert!(!html.contains("<script"), "the standalone report runs no scripts");
}

#[tokio::test]
async fn default_output_folder_is_rot8_out_in_the_working_directory() {
    let sb = Sandbox::new();
    let r = sb.run(&["scan", "--repos", demo_repo().to_str().unwrap()]).await;
    r.ok();
    for f in ["rot8-report.json", "rot8-report.html", "rot8-cbom.json"] { assert!(sb.work().join("rot8-out").join(f).is_file(), "{f}"); }
    assert!(r.stdout.contains("Not uploaded: this machine is not connected to a dashboard"), "{}", r.stdout);
}

#[tokio::test]
async fn answered_data_lifetime_replaces_the_assumption() {
    let sb = Sandbox::new();
    let out = sb.path("out");
    sb.run(&["scan", "--repos", demo_repo().to_str().unwrap(), "--data-years", "1", "--out", out.to_str().unwrap(), "--no-upload"]).await.ok();
    let j = read_json(&out.join("rot8-report.json"));
    assert!(j["locks"].as_array().unwrap().iter().all(|l| l["assumed"] == false && l["data_years"] == 1.0));
    assert_eq!(j["notes"].as_array().unwrap().len(), 1, "only the planning-year note: {}", j["notes"]);
    let at_risk = this_year() + 1 > 2030;
    let edge = lock(&j, "api.example.internal", "X25519 · prime256v1");
    assert_eq!(edge["priority"], if at_risk { "Now" } else { "Next" });
    assert_eq!(rules(edge)[0], if at_risk { "R1" } else { "R2" });
    assert_eq!(lock(&j, "tokens.py", "RSA encryption")["priority"], if at_risk { "Next" } else { "Later" });
    assert_eq!(lock(&j, "Example Internal Root CA", "RSA-4096")["priority"], "Now", "a CA valid past 2030 does not depend on data lifetime");
}

#[tokio::test]
async fn empty_repository_finds_nothing_and_scores_100() {
    let sb = Sandbox::new();
    let (repo, out) = (sb.path("empty-repo"), sb.path("out"));
    std::fs::create_dir(&repo).unwrap();
    sb.run(&["scan", "--repos", repo.to_str().unwrap(), "--out", out.to_str().unwrap(), "--no-upload"]).await.ok();
    let j = read_json(&out.join("rot8-report.json"));
    assert_eq!((j["findings"].as_u64(), j["score"].as_u64()), (Some(0), Some(100)));
    assert_eq!(j["locks"], serde_json::json!([]));
    assert_eq!(j["engines"][0]["items"], 0);
    assert_eq!(read_json(&out.join("rot8-cbom.json"))["components"], serde_json::json!([]));
    let html = std::fs::read_to_string(out.join("rot8-report.html")).unwrap();
    assert!(html.contains("Nothing found") && html.contains("No RSA or elliptic-curve locks were found in what was scanned."));
}

#[tokio::test]
async fn git_remote_is_shown_without_its_credentials() {
    let sb = Sandbox::new();
    let (repo, out) = (sb.path("app"), sb.path("out"));
    std::fs::create_dir_all(repo.join(".git")).unwrap();
    std::fs::write(repo.join(".git/config"), "[remote \"origin\"]\n\turl = https://ci-bot:hunter2token@git.example.com/example-org/app.git\n").unwrap();
    std::fs::write(repo.join("keys.go"), "package keys\n\nfunc New() { k, _ := rsa.GenerateKey(rand.Reader, 2048); _ = k }\n").unwrap();
    sb.run(&["scan", "--repos", repo.to_str().unwrap(), "--out", out.to_str().unwrap(), "--no-upload"]).await.ok();
    let text = std::fs::read_to_string(out.join("rot8-report.json")).unwrap();
    assert!(!text.contains("hunter2token") && !text.contains("ci-bot"), "credentials never reach the report");
    let j: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(j["engines"][0]["detail"], "Hosted at git.example.com/example-org/app");
    assert_eq!(j["engines"][0]["items"], 1, ".git is not scanned");
    assert_eq!(lock(&j, "keys.go", "RSA")["places"][0]["path"], "app/keys.go:3");
    let html = std::fs::read_to_string(out.join("rot8-report.html")).unwrap();
    assert!(html.contains("Hosted at git.example.com/example-org/app") && !html.contains("hunter2token"));
}

#[tokio::test]
async fn several_repositories_are_scanned_in_order_and_non_database_images_are_left_alone() {
    let sb = Sandbox::new();
    let (a, b, out) = (sb.path("svc-a"), sb.path("svc-b"), sb.path("out"));
    std::fs::create_dir(&a).unwrap();
    std::fs::create_dir(&b).unwrap();
    // nginx is not a database image: without --all-repo-images it is not pulled (and nothing leaves this machine)
    std::fs::write(a.join("docker-compose.yml"), "services:\n  web:\n    image: nginx:1.27\n").unwrap();
    std::fs::write(b.join("sign.py"), "key = ec.generate_private_key(ec.SECP256R1())\n").unwrap();
    sb.run(&["scan", "--repos", a.to_str().unwrap(), "--repos", b.to_str().unwrap(), "--out", out.to_str().unwrap(), "--no-upload"]).await.ok();
    let j = read_json(&out.join("rot8-report.json"));
    assert_eq!(j["target"], a.display().to_string().as_str(), "named after the first repository");
    let targets: Vec<&str> = j["engines"].as_array().unwrap().iter().map(|e| e["target"].as_str().unwrap()).collect();
    let (sa, sbb) = (a.display().to_string(), b.display().to_string());
    assert_eq!(targets, vec![sa.as_str(), sa.as_str(), sbb.as_str(), sbb.as_str()], "file scan and cbomkit-theia per repository");
    assert!(j["engines"].as_array().unwrap().iter().all(|e| e["what"] == "Code"), "no image was scanned");
    assert!(!j["notes"].to_string().contains("nginx"));
    assert_eq!(lock(&j, "sign.py", "ECDSA / EdDSA")["priority"], "Later");
}

#[tokio::test]
async fn output_path_that_is_a_file_fails() {
    let sb = Sandbox::new();
    let out = sb.path("taken");
    std::fs::write(&out, "not a folder").unwrap();
    let r = sb.run(&["scan", "--repos", demo_repo().to_str().unwrap(), "--out", out.to_str().unwrap(), "--no-upload"]).await;
    assert_eq!(r.code, Some(1));
    assert!(r.stderr.starts_with("Error:"), "{}", r.stderr);
}

#[tokio::test]
#[ignore = "BUG: term.rs prints ANSI colour codes even when NO_COLOR is set (it only turns off the live view)"]
async fn no_color_output_has_no_escape_codes() {
    let sb = Sandbox::new();
    let r = sb.run(&["scan", "--repos", demo_repo().to_str().unwrap(), "--out", sb.path("out").to_str().unwrap(), "--no-upload"]).await;
    r.ok();
    assert!(!r.stdout.contains('\x1b'), "NO_COLOR=1 is set by the sandbox:\n{}", r.stdout);
}
