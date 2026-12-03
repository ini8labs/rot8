//! Reads a container image straight from its registry (no Docker needed) and answers one question:
//! can the TLS library in this image offer hybrid post-quantum key exchange (X25519MLKEM768)?
//! It reads the package database (Alpine apk, Debian/Ubuntu dpkg, distroless status.d), the OS
//! release and the image's environment (Node bundles its own OpenSSL).
use std::collections::BTreeMap;
use std::io::Read;
use std::time::Duration;

#[derive(Debug, Default, Clone)]
pub struct ImageInfo {
    pub image: String,
    pub os: String,
    pub tls: Vec<(String, String)>,
    pub env: Vec<String>,
    /// Some(true) = can offer hybrid PQ key exchange, Some(false) = cannot, None = not determined
    pub capable: Option<bool>,
    pub summary: String,
    /// The library the verdict is about, e.g. "openssl 3.0.16-1~deb12u1"
    pub lib: String,
    pub error: Option<String>,
    pub bytes: u64,
}

/// Splits `name:tag` into the name and the tag; a colon before the last `/` belongs to a registry port.
fn split_tag(name: &str) -> (&str, Option<&str>) {
    match name.rfind(':') {
        Some(i) if !name[i..].contains('/') => (&name[..i], Some(&name[i + 1..])),
        _ => (name, None),
    }
}

/// An image reference as (registry, repository, tag or digest), the way Docker reads it: no registry
/// means Docker Hub, and a one-part Docker Hub name is an official image under `library/`. With both a
/// tag and a digest (`name:tag@sha256:…`) the digest decides.
fn parse_ref(r: &str) -> (String, String, String) {
    let (name, reference) = match r.split_once('@') {
        Some((n, d)) => (split_tag(n).0, d.to_string()),
        None => { let (n, t) = split_tag(r); (n, t.unwrap_or("latest").to_string()) }
    };
    let hub = |repo: &str| if repo.contains('/') { repo.to_string() } else { format!("library/{repo}") };
    let first = name.split('/').next().unwrap_or("");
    if name.contains('/') && (first.contains('.') || first.contains(':') || first == "localhost") {
        let (reg, repo) = name.split_once('/').unwrap();
        // docker.io is a name for Docker Hub, whose registry API is served by registry-1.docker.io
        if matches!(reg, "docker.io" | "index.docker.io" | "registry-1.docker.io") {
            return ("registry-1.docker.io".into(), hub(repo), reference);
        }
        (reg.to_string(), repo.to_string(), reference)
    } else {
        ("registry-1.docker.io".into(), hub(name), reference)
    }
}

/// Where to get a pull token, from a registry's challenge `Bearer realm="…",service="…",scope="…"`: the
/// realm URL with service and scope as query parameters. None without a Bearer challenge and a URL realm.
fn token_url(challenge: &str) -> Option<reqwest::Url> {
    let h = challenge.trim();
    if !h.get(..7).is_some_and(|s| s.eq_ignore_ascii_case("bearer ")) { return None; }
    let field = |k: &str| h.split(&format!("{k}=\"")).nth(1).and_then(|s| s.split('"').next()).map(String::from);
    let realm = field("realm")?;
    let mut q = vec![];
    if let Some(s) = field("service") { q.push(("service", s)); }
    if let Some(s) = field("scope") { q.push(("scope", s)); }
    reqwest::Url::parse_with_params(&realm, &q).ok()
}

/// The token in a registry's token answer (`token`, or OAuth-style `access_token`).
fn token_of(v: &serde_json::Value) -> Option<String> {
    v.get("token").or_else(|| v.get("access_token")).and_then(|t| t.as_str()).map(String::from)
}

/// The manifest digest to read from an image index: linux/amd64 if listed, else the first entry.
fn pick_manifest(list: &[serde_json::Value]) -> Option<String> {
    let pick = list.iter().find(|x| x.pointer("/platform/os").and_then(|v| v.as_str()) == Some("linux") && x.pointer("/platform/architecture").and_then(|v| v.as_str()) == Some("amd64"))
        .or_else(|| list.first())?;
    Some(pick.get("digest").and_then(|v| v.as_str()).unwrap_or("").to_string())
}

/// The environment (`KEY=value` lines) in an image config blob.
fn env_of(cfg: &serde_json::Value) -> Vec<String> {
    cfg.pointer("/config/Env").and_then(|e| e.as_array()).map(|a| a.iter().filter_map(|x| x.as_str().map(String::from)).collect()).unwrap_or_default()
}

struct Reg {
    c: reqwest::Client,
    base: String,
    token: Option<String>,
}

impl Reg {
    async fn get(&mut self, path: &str, accept: &str) -> anyhow::Result<reqwest::Response> {
        let url = format!("{}{}", self.base, path);
        for _ in 0..2 {
            let mut req = self.c.get(&url).header("accept", accept);
            if let Some(t) = &self.token { req = req.bearer_auth(t); }
            let res = req.send().await?;
            if res.status() == 401 && self.token.is_none() {
                let h = res.headers().get("www-authenticate").and_then(|v| v.to_str().ok()).unwrap_or("");
                let url = token_url(h).ok_or_else(|| anyhow::anyhow!("registry asked for login"))?;
                let v: serde_json::Value = self.c.get(url).send().await?.json().await?;
                self.token = token_of(&v);
                anyhow::ensure!(self.token.is_some(), "no registry token (private image?)");
                continue;
            }
            anyhow::ensure!(res.status().is_success(), "registry answered {}", res.status());
            return Ok(res);
        }
        anyhow::bail!("registry refused access (private image?)")
    }
}

const WANT: &[&str] = &["lib/apk/db/installed", "var/lib/dpkg/status", "etc/os-release", "usr/lib/os-release"];

fn version_of(v: &str) -> (u32, u32) {
    let core = v.split(':').next_back().unwrap_or(v);
    let mut it = core.split(|c: char| !c.is_ascii_digit()).filter(|s| !s.is_empty()).map(|s| s.parse::<u32>().unwrap_or(0));
    (it.next().unwrap_or(0), it.next().unwrap_or(0))
}

/// An OpenSSL package (Alpine, Debian, Ubuntu names). `libcrypto++` is Crypto++, a different library.
fn is_openssl(p: &str) -> bool {
    p.starts_with("libssl") || p == "openssl" || (p.starts_with("libcrypto") && !p.starts_with("libcrypto++"))
}

/// The TLS libraries installed, as (package, version), sorted, from the package databases read.
fn packages(files: &BTreeMap<String, String>) -> Vec<(String, String)> {
    let mut out = vec![];
    let mut push = |p: &str, v: &str| {
        let p = p.trim();
        if is_openssl(p) || p.starts_with("libgnutls") || p.starts_with("libwolfssl") {
            out.push((p.to_string(), v.trim().to_string()));
        }
    };
    if let Some(apk) = files.get("lib/apk/db/installed") {
        for rec in apk.split("\n\n") {
            let get = |k: &str| rec.lines().find_map(|l| l.strip_prefix(k)).unwrap_or("");
            push(get("P:"), get("V:"));
        }
    }
    for (path, text) in files {
        if path == "var/lib/dpkg/status" || path.starts_with("var/lib/dpkg/status.d/") {
            for rec in text.split("\n\n") {
                let get = |k: &str| rec.lines().find_map(|l| l.strip_prefix(k)).unwrap_or("");
                // "Status: want flag state": the files are gone when the state is not-installed or config-files
                if matches!(get("Status: ").split_whitespace().nth(2), Some("not-installed" | "config-files")) { continue; }
                push(get("Package: "), get("Version: "));
            }
        }
    }
    out.sort();
    out.dedup();
    out
}

fn verdict(info: &mut ImageInfo) {
    let ossl: Vec<&(String, String)> = info.tls.iter().filter(|(p, _)| is_openssl(p)).collect();
    let node = info.env.iter().find_map(|e| e.strip_prefix("NODE_VERSION=")).map(String::from);
    if let Some((p, v)) = ossl.iter().max_by_key(|(_, v)| version_of(v)) {
        let (ma, mi) = version_of(v);
        info.lib = format!("{p} {v}");
        info.capable = Some(ma > 3 || (ma == 3 && mi >= 5));
        info.summary = if info.capable == Some(true) {
            format!("{p} {v}: OpenSSL 3.5 or later, can offer X25519MLKEM768")
        } else {
            format!("{p} {v}: OpenSSL {ma}.{mi} cannot offer hybrid post-quantum key exchange (needs 3.5 or later)")
        };
    } else if let Some((p, v)) = info.tls.first() {
        info.summary = format!("{p} {v}: not OpenSSL; check its post-quantum support");
    } else {
        info.summary = "No system TLS library: programs bring their own (Go 1.24 and later offer X25519MLKEM768 by default)".into();
    }
    if let Some(n) = node {
        let major: u32 = n.trim_start_matches('v').split('.').next().and_then(|m| m.parse().ok()).unwrap_or(0);
        if (17..=20).contains(&major) {
            info.capable = Some(false);
            info.lib = format!("Node {n} (bundled OpenSSL 3.0)");
            // Node 17 to 20 are all past end of life (Node 20 since 30 April 2026)
            info.summary = format!("Node {n} bundles OpenSSL 3.0, which cannot offer hybrid post-quantum key exchange; Node {major} is also past end of life");
        } else {
            info.summary = format!("Node {n} bundles its own OpenSSL: check with `node -p process.versions.openssl`. {}", info.summary);
        }
    }
}

pub async fn inspect(image: &str) -> ImageInfo {
    inspect_via(image, "https", reqwest::Client::builder()).await
}

/// `inspect` with the registry reached over `scheme` with a client from `client` (tests run a
/// plain-HTTP registry on loopback and turn proxies off).
async fn inspect_via(image: &str, scheme: &str, client: reqwest::ClientBuilder) -> ImageInfo {
    let mut info = ImageInfo { image: image.into(), ..Default::default() };
    // an image that was not read gets no verdict: no summary, no library, capable stays None
    match inspect_inner(&mut info, scheme, client).await {
        Ok(()) => verdict(&mut info),
        Err(e) => info.error = Some(e.to_string()),
    }
    info
}

async fn inspect_inner(info: &mut ImageInfo, scheme: &str, client: reqwest::ClientBuilder) -> anyhow::Result<()> {
    let image = info.image.clone();
    let (reg, repo, reference) = parse_ref(&image);
    let mut r = Reg { c: client.timeout(Duration::from_secs(600)).build()?, base: format!("{scheme}://{reg}/v2/{repo}"), token: None };
    let accept = "application/vnd.oci.image.index.v1+json, application/vnd.docker.distribution.manifest.list.v2+json, application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.v2+json";
    let mut m: serde_json::Value = r.get(&format!("/manifests/{reference}"), accept).await?.json().await?;
    if let Some(list) = m.get("manifests").and_then(|x| x.as_array()).cloned() {
        let d = pick_manifest(&list).ok_or_else(|| anyhow::anyhow!("empty image index"))?;
        m = r.get(&format!("/manifests/{d}"), accept).await?.json().await?;
    }
    if let Some(cd) = m.pointer("/config/digest").and_then(|v| v.as_str()) {
        let cfg: serde_json::Value = r.get(&format!("/blobs/{cd}"), "*/*").await?.json().await?;
        info.env = env_of(&cfg);
    }
    let layers = m.get("layers").and_then(|l| l.as_array()).cloned().unwrap_or_default();
    anyhow::ensure!(!layers.is_empty(), "no layers in the manifest");
    let mut files: BTreeMap<String, String> = BTreeMap::new();
    let total = layers.len();
    for (i, l) in layers.into_iter().enumerate() {
        crate::progress::emit(serde_json::json!({"t": "now", "text": format!("Reading {image}"), "sub": format!("Layer {} of {total} · {:.0} MB so far", i + 1, info.bytes as f64 / 1e6)}));
        let d = l.get("digest").and_then(|v| v.as_str()).unwrap_or("").to_string();
        let mt = l.get("mediaType").and_then(|v| v.as_str()).unwrap_or("");
        if mt.contains("zstd") { continue; }
        let body = r.get(&format!("/blobs/{d}"), "*/*").await?.bytes().await?;
        info.bytes += body.len() as u64;
        let found = tokio::task::spawn_blocking(move || scan_layer(&body)).await?;
        for (p, s) in found { files.insert(p, s); }
    }
    info.os = os_name(&files);
    info.tls = packages(&files);
    Ok(())
}

/// The package databases and os-release files in one gzip-compressed tar layer, as (path, text).
/// Empty files (symlinks, whiteout markers) are skipped; a damaged layer gives what was read before the damage.
fn scan_layer(body: &[u8]) -> Vec<(String, String)> {
    let mut out = vec![];
    let mut ar = tar::Archive::new(flate2::read::GzDecoder::new(body));
    let Ok(entries) = ar.entries() else { return out };
    for e in entries.flatten() {
        let mut e = e;
        let p = e.path().map(|p| p.to_string_lossy().trim_start_matches("./").trim_start_matches('/').to_string()).unwrap_or_default();
        if WANT.contains(&p.as_str()) || p.starts_with("var/lib/dpkg/status.d/") {
            let mut s = String::new();
            if e.read_to_string(&mut s).is_ok() && !s.is_empty() { out.push((p, s)); }
        }
    }
    out
}

/// PRETTY_NAME from etc/os-release, else usr/lib/os-release ("" if neither has one).
fn os_name(files: &BTreeMap<String, String>) -> String {
    files.get("etc/os-release").or_else(|| files.get("usr/lib/os-release"))
        .and_then(|t| t.lines().find_map(|l| l.strip_prefix("PRETTY_NAME=")).map(|s| s.trim_matches('"').to_string())).unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_image_references() {
        assert_eq!(parse_ref("nginx:1.27"), ("registry-1.docker.io".into(), "library/nginx".into(), "1.27".into()));
        assert_eq!(parse_ref("gcr.io/distroless/static-debian12:nonroot"), ("gcr.io".into(), "distroless/static-debian12".into(), "nonroot".into()));
        assert_eq!(parse_ref("bitnami/redis"), ("registry-1.docker.io".into(), "bitnami/redis".into(), "latest".into()));
    }

    #[test]
    fn judges_openssl_versions() {
        let mut i = ImageInfo { tls: vec![("libssl3".into(), "3.0.15-1~deb12u1".into())], ..Default::default() };
        verdict(&mut i);
        assert_eq!(i.capable, Some(false));
        let mut j = ImageInfo { tls: vec![("libssl3".into(), "3.5.1-r0".into())], ..Default::default() };
        verdict(&mut j);
        assert_eq!(j.capable, Some(true));
        let mut n = ImageInfo { tls: vec![("libssl3".into(), "3.5.1-r0".into())], env: vec!["NODE_VERSION=18.20.4".into()], ..Default::default() };
        verdict(&mut n);
        assert_eq!(n.capable, Some(false));
    }
}

#[cfg(test)]
#[path = "tests/imageinfo.rs"]
mod suite;
