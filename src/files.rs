//! Inside view, native part: walks repositories or unpacked image folders and finds keys,
//! certificates, TLS/SSH server configs and RSA/ECC use in source code.
use crate::model::{Class, Finding, Place};
use base64::Engine;
use regex::Regex;
use std::path::Path;
use std::sync::LazyLock;
use walkdir::WalkDir;

const SKIP_DIRS: &[&str] = &[".git", "node_modules", "target", "vendor", "dist", "build", ".venv", "venv", "__pycache__", ".next", ".terraform"];
const CODE_EXT: &[&str] = &["py", "go", "java", "kt", "js", "mjs", "ts", "tsx", "rb", "cs", "rs", "php", "swift", "scala"];

fn rx(s: &str) -> Regex { Regex::new(s).unwrap() }

static PATTERNS: LazyLock<Vec<Pat>> = LazyLock::new(patterns);
static PEM: LazyLock<Regex> = LazyLock::new(|| rx(r"-----BEGIN ([A-Z0-9 ]+)-----([\s\S]*?)-----END ([A-Z0-9 ]+)-----"));
/// Where a PEM body that sits in a source string is split into several literals: `"...\n" + "..."`, `"..." "..."`.
static STRING_SEAM: LazyLock<Regex> = LazyLock::new(|| rx(r#"["'`]\s*\+?\s*["'`]"#));
/// A PEM block, or a run of base64 long enough to be key material, inside a line of code.
static SECRETISH: LazyLock<Regex> = LazyLock::new(|| rx(r"-----BEGIN [A-Z0-9 ]+-----.*?(?:-----END [A-Z0-9 ]+-----|$)|[A-Za-z0-9+/=]{40,}"));
static DB_URL: LazyLock<Regex> = LazyLock::new(|| rx(r#"\b(postgres(?:ql)?|mysql|mariadb|mongodb|rediss?)(\+[A-Za-z0-9_]+)?://([^\s'"`<>]+)"#));
static DB_HOST: LazyLock<Regex> = LazyLock::new(|| rx(r"^(?:[A-Za-z0-9._-]+|\[[0-9A-Fa-f:.]+\])(?::[0-9]{1,5})?$"));
static DOCKER_FROM: LazyLock<Regex> = LazyLock::new(|| rx(r"(?im)^[ \t]*FROM[ \t]+(?:--platform=\S+[ \t]+)?(\S+)(?:[ \t]+AS[ \t]+(\S+))?"));
static YAML_IMAGE: LazyLock<Regex> = LazyLock::new(|| rx(r#"(?m)^[ \t]*-?[ \t]*image:[ \t]*["']?([^"'\s]+)"#));
static NGX_SSL_DIRECTIVE: LazyLock<Regex> = LazyLock::new(|| rx(r"(?m)(?:^|[\s;{])ssl_[a-z0-9_]+[ \t]+[^;=\n]*;"));
static NGX_SERVER: LazyLock<Regex> = LazyLock::new(|| rx(r"(?m)(?:^|[\s;{])server_name\s+([^;]+);"));
static NGX_PROTOS: LazyLock<Regex> = LazyLock::new(|| rx(r"(?m)(?:^|[\s;{])ssl_protocols\s+([^;]+);"));
static NGX_CURVE: LazyLock<Regex> = LazyLock::new(|| rx(r"(?:^|[\s;{])ssl_ecdh_curve\s+([^;]+);"));
static SSH_KEX: LazyLock<Regex> = LazyLock::new(|| rx(r"(?mi)^\s*KexAlgorithms(?:[ \t]*=[ \t]*|[ \t]+)(\S+)"));

struct Pat {
    re: Regex,
    class: Class,
    algorithm: &'static str,
    title: &'static str,
}

fn patterns() -> Vec<Pat> {
    let p = |re: &str, class: Class, algorithm: &'static str, title: &'static str| Pat { re: Regex::new(re).unwrap(), class, algorithm, title };
    vec![
        p(r#"padding\.OAEP|PKCS1_OAEP|RSA/ECB/OAEP|RSA_PKCS1_OAEP_PADDING|rsa\.EncryptOAEP|EncryptPKCS1v15|publicEncrypt\("#, Class::CodeEncryption, "RSA encryption", "Encrypts data with RSA"),
        p(r#"ec\.ECDH\(|X25519PrivateKey|ecdh\.(P256|P384|X25519)\(|KeyAgreement\.getInstance\("(ECDH|X25519|XDH)|createECDH\(|crypto\.diffieHellman|ECDiffieHellman"#, Class::CodeKeyExchange, "ECDH", "Key agreement with elliptic curves"),
        p(r#"algorithms?\s*[=:]\s*\[?\s*['"](RS|ES|PS)(256|384|512)['"]|SigningMethod(RS|ES|PS)(256|384|512)|Algorithm\.(RSA|ECDSA)(256|384|512)|SignatureAlgorithm\.(RS|ES|PS)(256|384|512)"#, Class::CodeToken, "JWT RSA/ECDSA", "Signs tokens with RSA or ECDSA"),
        p(r#"rsa\.GenerateKey|rsa\.generate_private_key|RSA\.generate\(|KeyPairGenerator\.getInstance\("RSA"|generateKeyPair(Sync)?\(\s*['"]rsa|RSACryptoServiceProvider|RSA\.Create\("#, Class::CodeSignature, "RSA", "Creates RSA keys"),
        p(r#"ecdsa\.GenerateKey|ec\.generate_private_key|KeyPairGenerator\.getInstance\("EC"|generateKeyPair(Sync)?\(\s*['"]ec|ECDsa\.Create\(|ed25519\.GenerateKey|Ed25519PrivateKey"#, Class::CodeSignature, "ECDSA / EdDSA", "Creates elliptic-curve signing keys"),
        p(r#"Signature\.getInstance\("SHA(256|384|512)with(RSA|ECDSA)"|rsa\.SignPKCS1v15|rsa\.SignPSS|ecdsa\.Sign(ASN1)?\("#, Class::CodeSignature, "RSA/ECDSA signature", "Signs with RSA or ECDSA"),
    ]
}

fn place(kind: &str, root: &Path, file: &Path, line: Option<usize>, how: &str) -> Place {
    let rel = file.strip_prefix(root.parent().unwrap_or(root)).unwrap_or(file).display().to_string();
    Place { kind: kind.into(), path: match line { Some(l) => format!("{rel}:{l}"), None => rel }, how: how.into() }
}

/// Every file under `root` in a stable order (sorted by name in each folder), leaving out dependency, build and VCS
/// folders below the root. The root itself is always walked, whatever it is called.
fn walk(root: &Path) -> impl Iterator<Item = walkdir::DirEntry> {
    WalkDir::new(root).sort_by_file_name().into_iter()
        .filter_entry(|e| e.depth() == 0 || !(e.file_type().is_dir() && SKIP_DIRS.contains(&e.file_name().to_string_lossy().as_ref())))
        .flatten()
}

/// PEM blocks in a file. A block may sit in a source string: escaped newlines (`\n`, JSON `\/`) and the seams between
/// concatenated literals are undone before the body is decoded. Header lines (`Proc-Type: ...`) are skipped.
fn pem_blocks(text: &str) -> Vec<(String, Vec<u8>)> {
    PEM.captures_iter(text).filter_map(|c| {
        let body = c[2].replace("\\r", "").replace("\\n", "\n").replace("\\/", "/");
        let body = STRING_SEAM.replace_all(&body, "\n");
        let b64: String = body.lines().filter(|l| !l.contains(':')).flat_map(|l| l.split_whitespace()).collect();
        base64::engine::general_purpose::STANDARD.decode(b64).ok().map(|d| (c[1].to_string(), d))
    }).collect()
}

fn key_kind(label: &str, der: &[u8]) -> String {
    let has = |oid: &[u8]| der.windows(oid.len()).any(|w| w == oid);
    match label {
        "RSA PRIVATE KEY" => "RSA".into(),
        "EC PRIVATE KEY" => "ECDSA".into(),
        "OPENSSH PRIVATE KEY" => {
            let s = String::from_utf8_lossy(der);
            if s.contains("ssh-ed25519") { "Ed25519".into() } else if s.contains("ssh-rsa") { "RSA".into() } else if s.contains("ecdsa") { "ECDSA".into() } else { "OpenSSH key".into() }
        }
        _ => {
            if has(&[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01]) { "RSA".into() }
            else if has(&[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01]) { "ECDSA".into() }
            else if has(&[0x2b, 0x65, 0x70]) { "Ed25519".into() }
            else { "key".into() }
        }
    }
}

/// The line of code shown with a finding: trimmed, at most 140 characters, and with PEM blocks and long base64 runs
/// (key material, tokens) replaced so a finding never carries a secret.
fn snippet(line: &str) -> String {
    SECRETISH.replace_all(line.trim(), "[redacted]").chars().take(140).collect()
}

/// Whether a connection string requires TLS, from its scheme (`base` plus an optional `+driver`) and its query string.
fn conn_requires_tls(base: &str, driver: &str, query: &str) -> bool {
    let params: Vec<(String, String)> = query.split(['&', ';']).filter_map(|kv| kv.split_once('='))
        .map(|(k, v)| (k.trim().to_ascii_lowercase(), v.trim().to_ascii_lowercase())).collect();
    let get = |names: &[&str]| params.iter().rev().find(|(k, _)| names.contains(&k.as_str())).map(|(_, v)| v.as_str());
    match base {
        // libpq sslmode; pgjdbc, node-postgres and asyncpg also take ssl=
        "postgres" | "postgresql" => matches!(get(&["sslmode"]), Some("require" | "verify-ca" | "verify-full" | "no-verify"))
            || matches!(get(&["ssl"]), Some("true" | "1" | "require" | "verify-ca" | "verify-full")),
        // mysql client ssl-mode, mysqlclient ssl_mode, Connector/J sslMode, Go driver tls=true|skip-verify|<config name>
        "mysql" | "mariadb" => matches!(get(&["ssl-mode", "ssl_mode", "sslmode"]), Some(v) if v.starts_with("require") || v.starts_with("verify"))
            || matches!(get(&["tls"]), Some(v) if !matches!(v, "false" | "0" | "preferred" | ""))
            || get(&["requiressl"]) == Some("true"),
        "rediss" => true,
        "redis" => false,
        // MongoDB: an explicit tls/ssl option wins; otherwise mongodb+srv defaults to TLS
        _ => match get(&["tls", "ssl"]) { Some(v) => v == "true", None => driver == "+srv" },
    }
}

/// Database connection strings: scheme://user:pass@host:port/db?params. Credentials are never kept: only
/// `scheme://host[:port]` leaves this function, and a string whose host part is not a plain host list is dropped.
fn db_conns(text: &str) -> Vec<(String, String, bool, usize)> {
    let mut out = vec![];
    for (ln, l) in text.lines().enumerate() {
        for c in DB_URL.captures_iter(l) {
            let base = c[1].to_lowercase();
            let driver = c.get(2).map(|m| m.as_str().to_lowercase()).unwrap_or_default();
            let rest = &c[3];
            let hostpart = rest.rsplit_once('@').map(|(_, h)| h).unwrap_or(rest);
            let host = hostpart.split(['/', '?']).next().unwrap_or("").trim_end_matches(['.', ',', ';', ')']);
            let first = host.split(',').next().unwrap_or("");
            let h = match first.strip_prefix('[') { Some(v6) => v6.split(']').next().unwrap_or(""), None => first.split(':').next().unwrap_or("") }.to_lowercase();
            if h.is_empty() || h == "localhost" || h.starts_with("127.") || h == "0.0.0.0" || h == "::1" || h.contains('$') || h.contains('{') || h == "host" || h == "hostname" { continue; }
            if !host.split(',').all(|x| DB_HOST.is_match(x)) { continue; }
            let query = hostpart.split_once('?').map(|(_, q)| q).unwrap_or("");
            let kind = match base.as_str() { "postgres" | "postgresql" => "PostgreSQL", "mysql" | "mariadb" => "MySQL", "redis" | "rediss" => "Redis", _ => "MongoDB" };
            out.push((kind.to_string(), format!("{base}{driver}://{host}"), conn_requires_tls(&base, &driver, query), ln + 1));
        }
    }
    out
}

/// nginx config with `#` comments blanked out (line count kept, so line numbers still match the file).
fn strip_hash_comments(text: &str) -> String {
    text.lines().map(|l| l.split('#').next().unwrap_or("")).collect::<Vec<_>>().join("\n")
}

/// Whether an `ssl_ecdh_curve` value offers a post-quantum group (X25519MLKEM768, SecP256r1MLKEM768, ...).
/// OpenSSL group names are not case-sensitive.
fn curve_is_pq(curve: &str) -> bool { curve.to_ascii_uppercase().contains("MLKEM") }

/// sshd `-list` entries may use `*` and `?` wildcards.
fn glob(pat: &[u8], s: &[u8]) -> bool {
    match (pat.first(), s.first()) {
        (None, None) => true,
        (Some(b'*'), _) => glob(&pat[1..], s) || (!s.is_empty() && glob(pat, &s[1..])),
        (Some(b'?'), Some(_)) => glob(&pat[1..], &s[1..]),
        (Some(a), Some(b)) if a == b => glob(&pat[1..], &s[1..]),
        _ => false,
    }
}

/// Whether an sshd `KexAlgorithms` value leaves a post-quantum key exchange on. No value means the OpenSSH default,
/// which offers one; `+list` and `^list` add to that default, so it stays on; `-list` removes from it, so it stays on
/// unless every default post-quantum method is removed. A plain list is on only if it names one.
fn ssh_kex_pq(kex: Option<&str>) -> bool {
    const DEFAULT_PQ: &[&str] = &["mlkem768x25519-sha256", "sntrup761x25519-sha512", "sntrup761x25519-sha512@openssh.com"];
    let Some(k) = kex.map(|k| k.trim_matches('"')) else { return true };
    match k.as_bytes().first() {
        Some(b'+' | b'^') => true,
        Some(b'-') => DEFAULT_PQ.iter().any(|d| !k[1..].split(',').any(|r| glob(r.as_bytes(), d.as_bytes()))),
        _ => crate::ssh::PQ_KEX.iter().any(|p| k.contains(p)),
    }
}

/// Container images a repository uses: Dockerfile FROM lines, compose and Kubernetes `image:` fields.
/// Build stages named with `AS` are not images, and neither are templated or `${ARG}` references.
pub fn referenced_images(root: &Path) -> Vec<String> {
    let mut out: Vec<String> = vec![];
    for e in walk(root) {
        if !e.file_type().is_file() { continue; }
        let name = e.file_name().to_string_lossy().to_lowercase();
        let is_docker = name.starts_with("dockerfile") || name.ends_with(".dockerfile");
        let is_yaml = name.ends_with(".yaml") || name.ends_with(".yml");
        if !(is_docker || is_yaml) { continue; }
        let Ok(t) = std::fs::read_to_string(e.path()) else { continue };
        let re = if is_docker { &*DOCKER_FROM } else { &*YAML_IMAGE };
        let mut stages: Vec<String> = vec![];
        for c in re.captures_iter(&t) {
            let i = c[1].to_string();
            let is_stage = stages.contains(&i.to_lowercase());
            if let Some(alias) = c.get(2) { stages.push(alias.as_str().to_lowercase()); }
            if is_stage || i.contains('$') || i.contains('{') || i.eq_ignore_ascii_case("scratch") || !i.chars().next().map(|c| c.is_ascii_alphanumeric()).unwrap_or(false) { continue; }
            if !out.contains(&i) { out.push(i); }
        }
    }
    out
}

/// Database images among them (PostgreSQL, MySQL/MariaDB, Redis/Valkey, MongoDB…).
pub fn db_kind_of_image(image: &str) -> Option<&'static str> {
    let n = image.rsplit('/').next().unwrap_or(image).split([':', '@']).next().unwrap_or("").to_lowercase();
    match n.as_str() {
        x if x.starts_with("postgres") || x.starts_with("timescale") || x.starts_with("pgvector") => Some("PostgreSQL"),
        x if x.starts_with("mysql") || x.starts_with("mariadb") || x.starts_with("percona") => Some("MySQL"),
        x if x.starts_with("redis") || x.starts_with("valkey") || x.starts_with("keydb") => Some("Redis"),
        x if x.starts_with("mongo") => Some("MongoDB"),
        x if x.starts_with("elasticsearch") || x.starts_with("opensearch") => Some("Elasticsearch"),
        x if x.starts_with("cassandra") || x.starts_with("scylla") => Some("Cassandra"),
        x if x.starts_with("clickhouse") => Some("ClickHouse"),
        _ => None,
    }
}

pub fn scan_dir(root: &Path, kind: &str) -> (Vec<Finding>, usize) {
    let mut out = vec![];
    let mut files = 0;
    for e in walk(root) {
        if !e.file_type().is_file() { continue; }
        let path = e.path();
        let Ok(meta) = e.metadata() else { continue };
        if meta.len() > 2_000_000 { continue; }
        let name = e.file_name().to_string_lossy().to_lowercase();
        let ext = path.extension().map(|x| x.to_string_lossy().to_lowercase()).unwrap_or_default();
        let Ok(bytes) = std::fs::read(path) else { continue };
        files += 1;
        let text = String::from_utf8_lossy(&bytes);

        // keys and certificates (PEM, plus DER .crt/.cer/.der)
        let mut blocks = if text.contains("-----BEGIN ") { pem_blocks(&text) } else { vec![] };
        if blocks.iter().filter(|(l, _)| l == "CERTIFICATE").count() >= 20 { blocks.retain(|(l, _)| l != "CERTIFICATE"); }
        if blocks.is_empty() && ["der", "cer", "crt"].contains(&ext.as_str()) && bytes.first() == Some(&0x30) { blocks.push(("CERTIFICATE".into(), bytes.clone())); }
        // trust-store locations are judged inside the scanned tree, not by where the tree happens to live
        let in_tree = format!("/{}", path.strip_prefix(root).unwrap_or(path).display());
        for (label, der) in blocks {
            if label == "CERTIFICATE" {
                let ci = crate::tls::cert_info(&der);
                if ci.key == "unreadable" || crate::engines::is_trust_store(&in_tree) { continue; }
                out.push(Finding {
                    key: format!("cert:{}|{}", ci.subject, ci.not_after), title: if ci.subject.is_empty() { name.clone() } else { ci.subject.clone() },
                    what: if ci.is_ca { format!("CA certificate, valid to {}", ci.not_after) } else { format!("Certificate, valid to {}", ci.not_after) },
                    algorithm: ci.key.clone(), place: place(kind, root, path, None, "Certificate file"), internet_facing: false,
                    class: Class::Certificate { is_ca: ci.is_ca, year: ci.not_after_year, quantum_safe: ci.quantum_safe }, extra: Some(format!("Issuer: {}", ci.issuer)),
                });
            } else if label.contains("PRIVATE KEY") {
                let k = key_kind(&label, &der);
                out.push(Finding {
                    key: format!("key:{}", place(kind, root, path, None, "").path), title: name.clone(), what: "Private key".into(), algorithm: k,
                    place: place(kind, root, path, None, "Private key"), internet_facing: false, class: Class::PrivateKey, extra: None,
                });
            }
        }

        // nginx TLS config: needs at least one nginx-style `ssl_* value;` directive (not `ssl_x = y` as in postgresql.conf)
        let conf = if ext == "conf" || name == "nginx.conf" { strip_hash_comments(&text) } else { String::new() };
        if NGX_SSL_DIRECTIVE.is_match(&conf) {
            let server = NGX_SERVER.captures(&conf).map(|c| c[1].split_whitespace().next().unwrap_or("").to_string());
            let protos = NGX_PROTOS.captures(&conf).map(|c| c[1].trim().to_string());
            let (line_no, curve_val) = conf.lines().enumerate().find_map(|(i, l)| NGX_CURVE.captures(l).map(|c| (i + 1, c[1].trim().to_string()))).unzip();
            let pq = curve_val.as_deref().map(curve_is_pq).unwrap_or(false);
            let tls13 = protos.as_deref().map(|p| p.contains("TLSv1.3")).unwrap_or(true);
            let host = server.filter(|s| !s.is_empty() && s != "_" && !s.contains('*'));
            out.push(Finding {
                key: host.as_ref().map(|h| format!("ep:{h}:443")).unwrap_or_else(|| format!("cfg:{}", path.display())),
                title: host.clone().unwrap_or_else(|| name.clone()), what: "TLS server config (nginx)".into(),
                algorithm: curve_val.clone().map(|c| c.replace(':', " · ")).unwrap_or_else(|| "OpenSSL default groups".into()),
                place: place("Config", root, path, line_no, "nginx config"), internet_facing: host.is_some(),
                class: Class::TlsConfig { pq, tls13, line: curve_val.map(|c| format!("ssl_ecdh_curve {c};")) }, extra: protos.map(|p| format!("ssl_protocols {p}")),
            });
        }

        // sshd_config
        if name.ends_with("sshd_config") {
            let kex = SSH_KEX.captures(&text).map(|c| c[1].to_string());
            out.push(Finding {
                key: format!("sshcfg:{}", path.display()), title: name.clone(), what: "SSH server config".into(),
                algorithm: kex.clone().unwrap_or_else(|| "OpenSSH default".into()), place: place("Config", root, path, None, "sshd_config"),
                internet_facing: false, class: Class::SshConfig { pq: ssh_kex_pq(kex.as_deref()) }, extra: None,
            });
        }

        // database connection strings in code, config and env files
        if (CODE_EXT.contains(&ext.as_str()) || ["yaml", "yml", "json", "toml", "ini", "properties", "conf", "env", "cfg", "tf"].contains(&ext.as_str()) || name.starts_with(".env"))
            && text.contains("://") {
                for (dbk, shown, tls, ln) in db_conns(&text) {
                    if tls { continue; }
                    out.push(Finding {
                        key: format!("dbconn:{}:{shown}", path.display()), title: shown.clone(), what: format!("{dbk} connection string without TLS"),
                        algorithm: "no TLS required".into(), place: place("Config", root, path, Some(ln), "Connection string"), internet_facing: false,
                        class: Class::DbConn { kind: dbk }, extra: None,
                    });
                }
            }

        // source code
        if CODE_EXT.contains(&ext.as_str()) {
            for (i, l) in text.lines().enumerate() {
                if l.len() > 400 { continue; }
                for p in PATTERNS.iter() {
                    if p.re.is_match(l) {
                        out.push(Finding {
                            key: format!("code:{}:{}", path.display(), p.algorithm), title: path.file_name().unwrap().to_string_lossy().to_string(),
                            what: p.title.into(), algorithm: p.algorithm.into(), place: place("Code", root, path, Some(i + 1), "Source code"),
                            internet_facing: false, class: p.class.clone(), extra: Some(snippet(l)),
                        });
                    }
                }
            }
        }
    }
    (out, files)
}

#[cfg(test)]
mod tests {
    #[test]
    fn finds_database_connections_without_tls() {
        let t = "A=postgres://u:p@orders.internal:5432/o?sslmode=disable\nB=postgres://u:p@r.internal/x?sslmode=verify-full\nC=redis://cache.internal:6379\nD=rediss://cache.internal:6380\nE=postgres://localhost/dev";
        let v = super::db_conns(t);
        let no_tls: Vec<_> = v.iter().filter(|x| !x.2).map(|x| x.1.clone()).collect();
        assert_eq!(no_tls, vec!["postgres://orders.internal:5432".to_string(), "redis://cache.internal:6379".to_string()]);
        assert!(v.iter().all(|x| !x.1.contains("u:p")), "credentials are never kept");
    }

    #[test]
    fn recognises_database_images() {
        assert_eq!(super::db_kind_of_image("postgres:16"), Some("PostgreSQL"));
        assert_eq!(super::db_kind_of_image("bitnami/redis:7.2"), Some("Redis"));
        assert_eq!(super::db_kind_of_image("nginx:1.27"), None);
    }
}

#[cfg(test)]
#[path = "tests/files.rs"]
mod suite;
