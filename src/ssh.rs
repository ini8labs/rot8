//! SSH check: reads the server's KEXINIT (sent in the clear before any keys are agreed) and lists
//! its key exchange and host key algorithms. No login is attempted.
use crate::model::Endpoint;
use std::time::{Duration, Instant};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio::time::timeout;

pub const PQ_KEX: &[&str] = &["mlkem768x25519-sha256", "sntrup761x25519-sha512", "sntrup761x25519-sha512@openssh.com", "mlkem768nistp256-sha256"];

async fn kexinit(host: &str, port: u16) -> anyhow::Result<(String, Vec<String>, Vec<String>)> {
    let tcp = timeout(Duration::from_secs(6), TcpStream::connect((host, port))).await??;
    let mut r = BufReader::new(tcp);
    let mut banner = String::new();
    for _ in 0..20 {
        banner.clear();
        timeout(Duration::from_secs(6), r.read_line(&mut banner)).await??;
        if banner.starts_with("SSH-") { break; }
    }
    anyhow::ensure!(banner.starts_with("SSH-"), "no SSH banner");
    r.get_mut().write_all(b"SSH-2.0-rot8_0.1\r\n").await?;
    let mut len = [0u8; 4];
    timeout(Duration::from_secs(6), r.read_exact(&mut len)).await??;
    let n = u32::from_be_bytes(len) as usize;
    anyhow::ensure!(n > 22 && n < 65536, "bad packet length");
    let mut pkt = vec![0u8; n];
    timeout(Duration::from_secs(6), r.read_exact(&mut pkt)).await??;
    let pad = pkt[0] as usize;
    let payload = &pkt[1..n - pad];
    anyhow::ensure!(payload[0] == 20, "first packet is not KEXINIT");
    let mut i = 17;
    let mut list = || -> anyhow::Result<Vec<String>> {
        anyhow::ensure!(i + 4 <= payload.len(), "short KEXINIT");
        let l = u32::from_be_bytes(payload[i..i + 4].try_into()?) as usize;
        let s = std::str::from_utf8(&payload[i + 4..i + 4 + l])?.to_string();
        i += 4 + l;
        Ok(s.split(',').filter(|x| !x.is_empty()).map(String::from).collect())
    };
    let kex = list()?;
    let hostkeys = list()?;
    Ok((banner.trim().to_string(), kex, hostkeys))
}

pub async fn probe(host: &str, port: u16) -> Endpoint {
    let t = Instant::now();
    let mut ep = Endpoint::new(host, port, "SSH");
    match kexinit(host, port).await {
        Ok((banner, kex, hostkeys)) => {
            let pq = kex.iter().find(|k| PQ_KEX.contains(&k.as_str()));
            ep.pq = pq.is_some();
            ep.kx = pq.cloned().unwrap_or_else(|| kex.iter().find(|k| !k.starts_with("ext-info") && !k.starts_with("kex-strict")).cloned().unwrap_or_default());
            ep.suite = banner;
            let hk = hostkeys.iter().map(|h| match h.as_str() {
                "ssh-ed25519" => "Ed25519 host key", "rsa-sha2-512" | "rsa-sha2-256" | "ssh-rsa" => "RSA host key",
                h if h.starts_with("ecdsa") => "ECDSA host key", _ => "",
            }).find(|s| !s.is_empty()).unwrap_or("host key");
            ep.cert = Some(crate::model::CertInfo { key: hk.into(), ..Default::default() });
        }
        Err(e) => ep.error = Some(e.to_string()),
    }
    ep.ms = t.elapsed().as_millis() as u64;
    ep
}

#[cfg(test)]
#[path = "tests/ssh.rs"]
mod suite;
