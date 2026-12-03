//! Shared helpers for the end-to-end tests: the real `rot8` binary in a sandbox, loopback TLS servers,
//! a `rot8 serve` child process and a seeded dashboard database. Nothing here leaves 127.0.0.1.
#![allow(dead_code)]
use serde_json::Value;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};

pub const BIN: &str = env!("CARGO_BIN_EXE_rot8");
/// A guard against hangs only: every run here takes well under a few seconds.
pub const DEADLINE: Duration = Duration::from_secs(30);

pub fn demo_repo() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("examples").join("demo-repo")
}

pub fn install_crypto() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
}

/// An empty home, config folder, working directory and PATH for each child: a test never reads or writes
/// the developer's ~/.config/rot8, never picks up ROT8_URL/ROT8_KEY, and never finds optional engines.
pub struct Sandbox {
    pub dir: tempfile::TempDir,
}

pub struct Run {
    pub code: Option<i32>,
    pub stdout: String,
    pub stderr: String,
}

impl Run {
    pub fn ok(&self) -> &Self {
        assert_eq!(self.code, Some(0), "rot8 failed\n--- stdout\n{}\n--- stderr\n{}", self.stdout, self.stderr);
        self
    }
}

impl Sandbox {
    pub fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        for d in ["home", "config", "work", "bin"] { std::fs::create_dir(dir.path().join(d)).unwrap(); }
        Sandbox { dir }
    }
    pub fn path(&self, p: &str) -> PathBuf { self.dir.path().join(p) }
    pub fn work(&self) -> PathBuf { self.path("work") }
    /// Where `rot8 connect` saves the connection ($XDG_CONFIG_HOME/rot8/config.json).
    pub fn config_file(&self) -> PathBuf { self.path("config").join("rot8").join("config.json") }

    pub fn cmd<S: AsRef<std::ffi::OsStr>>(&self, args: &[S]) -> tokio::process::Command {
        let mut c = tokio::process::Command::new(BIN);
        c.args(args).env_clear()
            .env("HOME", self.path("home")).env("XDG_CONFIG_HOME", self.path("config")).env("PATH", self.path("bin")).env("NO_COLOR", "1")
            .current_dir(self.work()).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped()).kill_on_drop(true);
        c
    }

    pub async fn run<S: AsRef<std::ffi::OsStr>>(&self, args: &[S]) -> Run {
        self.run_cmd(self.cmd(args), None).await
    }

    /// Runs with extra environment variables and, optionally, text typed on stdin.
    pub async fn run_cmd(&self, mut c: tokio::process::Command, stdin: Option<&str>) -> Run {
        if stdin.is_some() { c.stdin(Stdio::piped()); }
        let mut child = c.spawn().expect("rot8 starts");
        if let Some(text) = stdin {
            let mut i = child.stdin.take().unwrap();
            i.write_all(text.as_bytes()).await.unwrap();
            drop(i);
        }
        let o = tokio::time::timeout(DEADLINE, child.wait_with_output()).await.expect("rot8 finished in time").unwrap();
        Run { code: o.status.code(), stdout: String::from_utf8_lossy(&o.stdout).into_owned(), stderr: String::from_utf8_lossy(&o.stderr).into_owned() }
    }
}

pub fn read_json(p: &Path) -> Value {
    serde_json::from_slice(&std::fs::read(p).unwrap_or_else(|e| panic!("{}: {e}", p.display()))).unwrap()
}

/// A port on 127.0.0.1 that nothing listens on (right now).
pub fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
}

// ------------------------------------------------------------------ loopback TLS servers

/// What a fake database says before TLS: nothing (Redis, MongoDB), or the PostgreSQL SSLRequest answer.
#[derive(Clone, Copy, PartialEq)]
pub enum Pre { None, PostgresYes, PostgresNo }

pub const SSL_REQUEST: [u8; 8] = [0, 0, 0, 8, 0x04, 0xd2, 0x16, 0x2f];

pub struct TlsServer {
    pub port: u16,
    /// PostgreSQL SSLRequests received with exactly the right bytes
    pub ssl_requests: Arc<AtomicUsize>,
    task: tokio::task::JoinHandle<()>,
}

impl TlsServer {
    pub fn ssl_requests(&self) -> usize { self.ssl_requests.load(Ordering::SeqCst) }
}

impl Drop for TlsServer {
    fn drop(&mut self) { self.task.abort(); }
}

/// A TLS server on 127.0.0.1 with a fresh self-signed ECDSA P-256 certificate for `names`, offering only
/// `groups` and `versions`. Every connection is handshaken and then closed.
pub async fn tls_server(groups: Vec<&'static dyn rustls::crypto::SupportedKxGroup>, versions: &[&'static rustls::SupportedProtocolVersion], names: &[&str], pre: Pre) -> TlsServer {
    use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
    let ck = rcgen::generate_simple_self_signed(names.iter().map(|s| s.to_string()).collect::<Vec<_>>()).unwrap();
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(ck.signing_key.serialize_der()));
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    provider.kx_groups = groups;
    let cfg = rustls::ServerConfig::builder_with_provider(Arc::new(provider)).with_protocol_versions(versions).unwrap()
        .with_no_client_auth().with_single_cert(vec![ck.cert.der().clone()], key).unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(cfg));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let ssl_requests = Arc::new(AtomicUsize::new(0));
    let seen = ssl_requests.clone();
    let task = tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = listener.accept().await else { continue };
            let (acceptor, seen) = (acceptor.clone(), seen.clone());
            tokio::spawn(async move {
                if pre != Pre::None {
                    let mut b = [0u8; 8];
                    if s.read_exact(&mut b).await.is_err() || b != SSL_REQUEST { return; }
                    seen.fetch_add(1, Ordering::SeqCst);
                    if pre == Pre::PostgresNo { let _ = s.write_all(b"N").await; return; }
                    if s.write_all(b"S").await.is_err() { return; }
                }
                if let Ok(mut tls) = acceptor.accept(s).await { let _ = tls.shutdown().await; }
            });
        }
    });
    TlsServer { port, ssl_requests, task }
}

// ------------------------------------------------------------------ `rot8 serve` as a child process

pub struct Served {
    pub base: String,
    pub port: u16,
    pub db: PathBuf,
    child: tokio::process::Child,
}

impl Drop for Served {
    fn drop(&mut self) { let _ = self.child.start_kill(); }
}

/// Starts `rot8 serve` on a free port with its database in the sandbox. Ready when it has printed its
/// address (it binds first) and the port takes a connection. A port taken in between is retried.
pub async fn serve(sb: &Sandbox) -> Served {
    serve_with(sb, &[]).await
}

pub async fn serve_with(sb: &Sandbox, env: &[(&str, &str)]) -> Served {
    let db = sb.path("dashboard.db");
    let mut last = String::new();
    for _ in 0..3 {
        let port = free_port();
        let mut c = sb.cmd(&["serve", "--port", &port.to_string(), "--data", db.to_str().unwrap()]);
        c.env("ROT8_BASE_URL", format!("http://127.0.0.1:{port}"));
        for (k, v) in env { c.env(k, v); }
        let mut child = c.spawn().expect("rot8 serve starts");
        let mut lines = BufReader::new(child.stdout.take().unwrap()).lines();
        let ready = tokio::time::timeout(DEADLINE, async {
            while let Ok(Some(l)) = lines.next_line().await { if l.contains("Rot8 website and dashboard on") { return true; } }
            false
        }).await.expect("rot8 serve answered in time");
        if ready {
            // keep reading its output so a later print never meets a closed pipe
            tokio::spawn(async move { while let Ok(Some(_)) = lines.next_line().await {} });
            tokio::time::timeout(DEADLINE, async {
                while tokio::net::TcpStream::connect(("127.0.0.1", port)).await.is_err() { tokio::task::yield_now().await; }
            }).await.expect("the port takes connections");
            return Served { base: format!("http://127.0.0.1:{port}"), port, db, child };
        }
        let mut err = String::new();
        if let Some(mut e) = child.stderr.take() { let _ = e.read_to_string(&mut err).await; }
        last = err;
        if !last.contains("in use") { break; }
    }
    panic!("rot8 serve did not start: {last}");
}

/// A user with a session, a workspace with a legacy upload key and an agent key, written straight into
/// the dashboard's SQLite file (the schema of dash.rs and auth.rs).
pub struct Seeded {
    pub ws: i64,
    pub name: String,
    pub view: String,
    pub legacy_key: String,
    pub agent_key: String,
    pub cookie: String,
}

fn rnd() -> String { hex::encode(rand::random::<[u8; 16]>()) }

pub fn sha256_hex(s: &str) -> String {
    use sha2::Digest;
    hex::encode(sha2::Sha256::digest(s.as_bytes()))
}

pub fn now() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() as i64
}

pub fn open_db(db: &Path) -> rusqlite::Connection {
    let c = rusqlite::Connection::open(db).unwrap();
    c.busy_timeout(Duration::from_secs(5)).unwrap();
    c
}

pub fn seed(db: &Path, email: &str, ws_name: &str) -> Seeded {
    let c = open_db(db);
    c.execute("INSERT INTO users (email, name, created) VALUES (?1, '', ?2)", rusqlite::params![email, now()]).unwrap();
    let uid = c.last_insert_rowid();
    let (legacy_key, agent_key, view, token) = (format!("r8k_{}", rnd()), format!("r8k_{}", rnd()), rnd(), rnd());
    // the server stores a workspace's upload key only as its SHA-256, like agent keys and sessions
    c.execute("INSERT INTO workspaces (name, upload_key, view, created) VALUES (?1, ?2, ?3, '4 December 2026, 09:00 UTC')", rusqlite::params![ws_name, sha256_hex(&legacy_key), view]).unwrap();
    let ws = c.last_insert_rowid();
    c.execute("INSERT INTO members (ws, user_id, role) VALUES (?1, ?2, 'owner')", rusqlite::params![ws, uid]).unwrap();
    c.execute("INSERT INTO keys (key_hash, ws, label, created) VALUES (?1, ?2, 'e2e agent', ?3)", rusqlite::params![sha256_hex(&agent_key), ws, now()]).unwrap();
    c.execute("INSERT INTO sessions (token_hash, user_id, expires) VALUES (?1, ?2, ?3)", rusqlite::params![sha256_hex(&token), uid, now() + 3600]).unwrap();
    Seeded { ws, name: ws_name.into(), view, legacy_key, agent_key, cookie: format!("rot8_session={token}") }
}

/// (target, mode, locks, json) of every stored scan of a workspace, oldest first.
pub fn scans(db: &Path, ws: i64) -> Vec<(String, String, i64, Value)> {
    let c = open_db(db);
    let mut st = c.prepare("SELECT target, mode, locks, json FROM scans WHERE ws = ?1 ORDER BY id").unwrap();
    st.query_map([ws], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get::<_, String>(3)?))).unwrap()
        .map(|r| { let (t, m, l, j) = r.unwrap(); (t, m, l, serde_json::from_str(&j).unwrap()) }).collect()
}

pub fn http() -> reqwest::Client {
    install_crypto();
    reqwest::Client::builder().redirect(reqwest::redirect::Policy::none()).timeout(Duration::from_secs(10)).build().unwrap()
}
