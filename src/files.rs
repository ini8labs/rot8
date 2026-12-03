//! Inside view, native part: walks repositories or unpacked image folders and finds keys,
//! certificates, TLS/SSH server configs and RSA/ECC use in source code.
use crate::model::{Class, Finding, Place};
use base64::Engine;
use regex::Regex;
use std::path::Path;
use walkdir::WalkDir;

const SKIP_DIRS: &[&str] = &[".git", "node_modules", "target", "vendor", "dist", "build", ".venv", "venv", "__pycache__", ".next", ".terraform"];
const CODE_EXT: &[&str] = &["py", "go", "java", "kt", "js", "mjs", "ts", "tsx", "rb", "cs", "rs", "php", "swift", "scala"];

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

fn pem_blocks(text: &str) -> Vec<(String, Vec<u8>)> {
    let re = Regex::new(r"-----BEGIN ([A-Z0-9 ]+)-----([\s\S]*?)-----END ([A-Z0-9 ]+)-----").unwrap();
    re.captures_iter(text).filter_map(|c| {
        let b64: String = c[2].lines().filter(|l| !l.contains(':')).collect::<Vec<_>>().join("").split_whitespace().collect();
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

/// Database connection strings: scheme://user:pass@host:port/db?params. Credentials are never kept.
fn db_conns(text: &str) -> Vec<(String, String, bool, usize)> {
    let re = Regex::new(r#"\b(postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|rediss?)://([^\s'"`<>]+)"#).unwrap();
    let mut out = vec![];
    for (ln, l) in text.lines().enumerate() {
        for c in re.captures_iter(l) {
            let scheme = c[1].to_lowercase();
            let rest = c[2].to_string();
            let hostpart = rest.rsplit_once('@').map(|(_, h)| h.to_string()).unwrap_or(rest.clone());
            let host = hostpart.split(['/', '?']).next().unwrap_or("").to_string();
            let h = host.split(':').next().unwrap_or("").to_lowercase();
            if h.is_empty() || h == "localhost" || h.starts_with("127.") || h == "0.0.0.0" || h.contains('$') || h.contains('{') || h == "host" || h == "hostname" { continue; }
            let q = rest.to_lowercase();
            let (kind, tls) = match scheme.as_str() {
                "postgres" | "postgresql" => ("PostgreSQL", q.contains("sslmode=require") || q.contains("sslmode=verify")),
                "mysql" | "mariadb" => ("MySQL", q.contains("ssl-mode=required") || q.contains("ssl-mode=verify") || q.contains("tls=true") || q.contains("sslmode=require")),
                "rediss" => ("Redis", true),
                "redis" => ("Redis", false),
                _ => ("MongoDB", scheme.contains("+srv") || q.contains("tls=true") || q.contains("ssl=true")),
            };
            out.push((kind.to_string(), format!("{scheme}://{host}"), tls, ln + 1));
        }
    }
    out
}

/// Container images a repository uses: Dockerfile FROM lines, compose and Kubernetes `image:` fields.
pub fn referenced_images(root: &Path) -> Vec<String> {
    let from = Regex::new(r"(?im)^\s*FROM\s+(?:--platform=\S+\s+)?([^\s]+)").unwrap();
    let image = Regex::new(r#"(?m)^\s*-?\s*image:\s*["']?([^"'\s]+)"#).unwrap();
    let mut out: Vec<String> = vec![];
    let walker = WalkDir::new(root).into_iter().filter_entry(|e| !(e.file_type().is_dir() && SKIP_DIRS.contains(&e.file_name().to_string_lossy().as_ref())));
    for e in walker.flatten() {
        if !e.file_type().is_file() { continue; }
        let name = e.file_name().to_string_lossy().to_lowercase();
        let is_docker = name.starts_with("dockerfile") || name.ends_with(".dockerfile");
        let is_yaml = name.ends_with(".yaml") || name.ends_with(".yml");
        if !(is_docker || is_yaml) { continue; }
        let Ok(t) = std::fs::read_to_string(e.path()) else { continue };
        let re = if is_docker { &from } else { &image };
        for c in re.captures_iter(&t) {
            let i = c[1].to_string();
            if i.contains('$') || i.contains('{') || i.eq_ignore_ascii_case("scratch") || i.contains(" as ") || !i.chars().next().map(|c| c.is_ascii_alphanumeric()).unwrap_or(false) { continue; }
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
    let pats = patterns();
    let mut out = vec![];
    let mut files = 0;
    let walker = WalkDir::new(root).into_iter().filter_entry(|e| !(e.file_type().is_dir() && SKIP_DIRS.contains(&e.file_name().to_string_lossy().as_ref())));
    for e in walker.flatten() {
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
        for (label, der) in blocks {
            if label == "CERTIFICATE" {
                let ci = crate::tls::cert_info(&der);
                if ci.key == "unreadable" || crate::engines::is_trust_store(&path.display().to_string()) { continue; }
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

        // nginx TLS config
        if (ext == "conf" || name == "nginx.conf") && text.contains("ssl_") {
            let server = Regex::new(r"server_name\s+([^;]+);").unwrap().captures(&text).map(|c| c[1].split_whitespace().next().unwrap_or("").to_string());
            let protos = Regex::new(r"ssl_protocols\s+([^;]+);").unwrap().captures(&text).map(|c| c[1].to_string());
            let curve = Regex::new(r"(?m)^\s*ssl_ecdh_curve\s+([^;]+);").unwrap();
            let (line_no, curve_val) = text.lines().enumerate().find_map(|(i, l)| curve.captures(l).map(|c| (i + 1, c[1].trim().to_string()))).unzip();
            let pq = curve_val.as_deref().map(|c| c.contains("X25519MLKEM768")).unwrap_or(false);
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
        if name == "sshd_config" || name.ends_with("sshd_config") {
            let kex = Regex::new(r"(?mi)^\s*KexAlgorithms\s+(\S+)").unwrap().captures(&text).map(|c| c[1].to_string());
            let pq = kex.as_deref().map(|k| crate::ssh::PQ_KEX.iter().any(|p| k.contains(p))).unwrap_or(false);
            out.push(Finding {
                key: format!("sshcfg:{}", path.display()), title: name.clone(), what: "SSH server config".into(),
                algorithm: kex.clone().unwrap_or_else(|| "OpenSSH default".into()), place: place("Config", root, path, None, "sshd_config"),
                internet_facing: false, class: Class::SshConfig { pq: pq || kex.is_none() }, extra: None,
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
                for p in &pats {
                    if p.re.is_match(l) {
                        out.push(Finding {
                            key: format!("code:{}:{}", path.display(), p.algorithm), title: path.file_name().unwrap().to_string_lossy().to_string(),
                            what: p.title.into(), algorithm: p.algorithm.into(), place: place("Code", root, path, Some(i + 1), "Source code"),
                            internet_facing: false, class: p.class.clone(), extra: Some(l.trim().chars().take(140).collect()),
                        });
                    }
                }
            }
        }
    }
    (out, files)
}

fn sha2_short(b: &[u8]) -> Vec<u8> {
    use sha2::Digest;
    sha2::Sha256::digest(b)[..8].to_vec()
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
