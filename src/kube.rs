//! In-cluster discovery for the Kubernetes agent (`rot8 scan --kubernetes`): with the pod's own
//! service account it lists pods (to learn which images run) and services (to find TLS endpoints
//! and databases). Read-only: it never reads secrets or changes anything.
use std::time::Duration;

#[derive(Clone, Debug, PartialEq)]
pub struct Service {
    pub host: String,
    pub port: u16,
    /// Some("PostgreSQL" | "MySQL" | "Redis" | "MongoDB") for databases; None for TLS (HTTPS, gRPC) ports
    pub db: Option<&'static str>,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Found {
    pub images: Vec<String>,
    pub services: Vec<Service>,
    pub namespaces: usize,
}

const SA: &str = "/var/run/secrets/kubernetes.io/serviceaccount";

pub fn db_kind(port: u16, name: &str) -> Option<&'static str> {
    let n = name.to_lowercase();
    match port {
        5432 => Some("PostgreSQL"), 3306 => Some("MySQL"), 6379 | 6380 => Some("Redis"), 27017 => Some("MongoDB"),
        _ if n.contains("postgres") => Some("PostgreSQL"),
        _ if n.contains("mysql") || n.contains("maria") => Some("MySQL"),
        _ if n.contains("redis") => Some("Redis"),
        _ if n.contains("mongo") => Some("MongoDB"),
        _ => None,
    }
}

fn tls_port(port: u16, name: &str) -> bool {
    let n = name.to_lowercase();
    matches!(port, 443 | 8443 | 9443 | 6443) || n.contains("https") || n.contains("tls") || n.contains("grpcs")
}

pub async fn discover() -> anyhow::Result<Found> {
    let host = std::env::var("KUBERNETES_SERVICE_HOST").map_err(|_| anyhow::anyhow!("not running inside Kubernetes (KUBERNETES_SERVICE_HOST is not set)"))?;
    let port = std::env::var("KUBERNETES_SERVICE_PORT").unwrap_or_else(|_| "443".into());
    let token = std::fs::read_to_string(format!("{SA}/token"))?;
    let ca = reqwest::Certificate::from_pem(&std::fs::read(format!("{SA}/ca.crt"))?)?;
    let c = reqwest::Client::builder().add_root_certificate(ca).timeout(Duration::from_secs(30)).build()?;
    let base = api_base(&host, &port);
    let get = |path: &str| c.get(format!("{base}{path}")).bearer_auth(token.trim()).send();

    let pods: serde_json::Value = get("/api/v1/pods?limit=2000").await?.error_for_status()?.json().await?;
    let svcs: serde_json::Value = get("/api/v1/services?limit=2000").await?.error_for_status()?.json().await?;
    Ok(parse(&pods, &svcs))
}

/// The API server's base URL; an IPv6 address goes in brackets.
fn api_base(host: &str, port: &str) -> String {
    if host.contains(':') { format!("https://[{host}]:{port}") } else { format!("https://{host}:{port}") }
}

/// What the cluster runs, from the pod and service lists the API returned: every image (containers,
/// then init containers, first seen first, no duplicates), how many namespaces have pods, and the
/// service ports that look like TLS or a database. ExternalName services point outside and are skipped.
fn parse(pods: &serde_json::Value, svcs: &serde_json::Value) -> Found {
    let mut images: Vec<String> = vec![];
    let mut nss = std::collections::BTreeSet::new();
    for p in pods["items"].as_array().cloned().unwrap_or_default() {
        if let Some(ns) = p.pointer("/metadata/namespace").and_then(|n| n.as_str()) { nss.insert(ns.to_string()); }
        for key in ["containers", "initContainers"] {
            for ctr in p.pointer(&format!("/spec/{key}")).and_then(|x| x.as_array()).cloned().unwrap_or_default() {
                if let Some(i) = ctr.get("image").and_then(|i| i.as_str()) && !images.contains(&i.to_string()) { images.push(i.to_string()); }
            }
        }
    }
    let mut services = vec![];
    for s in svcs["items"].as_array().cloned().unwrap_or_default() {
        let (name, ns) = (s.pointer("/metadata/name").and_then(|x| x.as_str()).unwrap_or(""), s.pointer("/metadata/namespace").and_then(|x| x.as_str()).unwrap_or(""));
        // without a name and namespace there is no host to check (it would be "..svc")
        if name.is_empty() || ns.is_empty() || s.pointer("/spec/type").and_then(|x| x.as_str()) == Some("ExternalName") { continue; }
        for p in s.pointer("/spec/ports").and_then(|x| x.as_array()).cloned().unwrap_or_default() {
            // a port that is missing, 0 or above 65535 is not one we can check (and must not wrap around)
            let Some(port) = p.get("port").and_then(|x| x.as_u64()).and_then(|x| u16::try_from(x).ok()).filter(|&x| x != 0) else { continue };
            let pname = format!("{} {} {}", p.get("name").and_then(|x| x.as_str()).unwrap_or(""), p.get("appProtocol").and_then(|x| x.as_str()).unwrap_or(""), name);
            let db = db_kind(port, &pname);
            if db.is_some() || tls_port(port, &pname) {
                services.push(Service { host: format!("{name}.{ns}.svc"), port, db });
            }
        }
    }
    Found { images, services, namespaces: nss.len() }
}

#[cfg(test)]
#[path = "tests/kube.rs"]
mod suite;
