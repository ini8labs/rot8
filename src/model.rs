//! Shared types: what a probe or a file scan finds, and the ranked locks the report shows.
use serde::{Deserialize, Serialize};

#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub enum Prio {
    Now,
    Next,
    Later,
    Vendor,
    Safe,
}

impl Prio {
    pub fn label(&self) -> &'static str {
        match self {
            Prio::Now => "Rotate now",
            Prio::Next => "Next",
            Prio::Later => "Later",
            Prio::Vendor => "Vendor",
            Prio::Safe => "Safe",
        }
    }
    pub fn up(self) -> Prio {
        match self {
            Prio::Later => Prio::Next,
            Prio::Next => Prio::Now,
            p => p,
        }
    }
}

/// Where a lock was seen. kind: Outside | Code | Config | Key | Cert
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Place {
    pub kind: String,
    pub path: String,
    pub how: String,
}

/// One rule of the decision model that fired for a lock.
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Hit {
    pub rule: String,
    pub title: String,
    pub detail: String,
    pub effect: String,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
pub struct CertInfo {
    pub subject: String,
    pub issuer: String,
    pub key: String,
    pub sig: String,
    pub not_after: String,
    pub not_after_year: i32,
    pub is_ca: bool,
    pub sha256: String,
    pub quantum_safe: bool,
    pub sans: Vec<String>,
}

/// Result of probing one public endpoint (TLS on 443 or SSH on 22).
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Endpoint {
    pub host: String,
    pub port: u16,
    pub protocol: String,
    pub kx: String,
    pub pq: bool,
    pub suite: String,
    pub cert: Option<CertInfo>,
    pub error: Option<String>,
    pub ms: u64,
    pub ip: String,
    pub provider: Option<String>,
    pub managed: bool,
    pub found_by: Vec<String>,
    /// Database kind when this endpoint is a database ("PostgreSQL", "MySQL", "Redis", "MongoDB")
    #[serde(default)]
    pub db: String,
    /// The database answered but does not offer TLS at all
    #[serde(default)]
    pub plaintext: bool,
}

impl Endpoint {
    pub fn new(host: &str, port: u16, protocol: &str) -> Self {
        Endpoint { host: host.into(), port, protocol: protocol.into(), kx: String::new(), pq: false, suite: String::new(), cert: None, error: None,
                   ms: 0, ip: String::new(), provider: None, managed: false, found_by: vec![], db: String::new(), plaintext: false }
    }
}

/// A raw finding before merging. `key` decides which findings are the same lock.
#[derive(Clone, Debug)]
pub struct Finding {
    pub key: String,
    pub title: String,
    pub what: String,
    pub algorithm: String,
    pub place: Place,
    pub internet_facing: bool,
    pub class: Class,
    pub extra: Option<String>,
}

/// What kind of lock this is; the decision model branches on it.
#[derive(Clone, Debug, PartialEq)]
pub enum Class {
    TlsEndpoint { protocol: String, pq: bool, legacy: bool, managed: Option<String> },
    VendorService { provider: String },
    ImageTls { capable: bool, summary: String },
    DbEndpoint { kind: String, tls: bool, pq: bool },
    DbConn { kind: String },
    SshEndpoint { pq: bool },
    TlsConfig { pq: bool, tls13: bool, line: Option<String> },
    SshConfig { pq: bool },
    Certificate { is_ca: bool, year: i32, quantum_safe: bool },
    PrivateKey,
    CodeKeyExchange,
    CodeEncryption,
    CodeSignature,
    CodeToken,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Lock {
    pub id: String,
    pub rank: usize,
    pub title: String,
    pub what: String,
    pub algorithm: String,
    pub places: Vec<Place>,
    pub internet_facing: bool,
    pub data_years: f32,
    pub assumed: bool,
    pub priority: Prio,
    pub fix: String,
    pub action: String,
    pub hits: Vec<Hit>,
    pub extra: Option<String>,
}

#[derive(Serialize, Deserialize, Debug, Default, Clone)]
pub struct Counts {
    pub now: usize,
    pub next: usize,
    pub later: usize,
    pub vendor: usize,
    pub safe: usize,
}

#[derive(Serialize, Deserialize, Debug, Clone, Default)]
pub struct EngineRun {
    pub name: String,
    pub what: String,
    pub status: String,
    pub items: usize,
    pub secs: f32,
    #[serde(default)]
    pub note: String,
    /// What this run looked at: a domain, a repository path or an image name
    #[serde(default)]
    pub target: String,
    /// Public root CAs left out of this target
    #[serde(default)]
    pub left_out: usize,
    /// One line of what the run concluded (for images: the TLS library verdict)
    #[serde(default)]
    pub detail: String,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct Report {
    pub target: String,
    pub when: String,
    pub mode: String,
    pub endpoints: Vec<Endpoint>,
    pub locks: Vec<Lock>,
    pub findings: usize,
    pub score: u32,
    pub counts: Counts,
    pub engines: Vec<EngineRun>,
    pub notes: Vec<String>,
}

#[cfg(test)]
#[path = "tests/model.rs"]
mod suite;
