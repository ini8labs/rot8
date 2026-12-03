//! SSH check: reads the server's KEXINIT (sent in the clear before any keys are agreed) and lists
//! its key exchange and host key algorithms. No login is attempted.
use crate::model::Endpoint;
use std::time::{Duration, Instant};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio::time::timeout;

pub const PQ_KEX: &[&str] = &["mlkem768x25519-sha256", "sntrup761x25519-sha512", "sntrup761x25519-sha512@openssh.com", "mlkem768nistp256-sha256"];

/// How long each network step may wait.
const WAIT: Duration = Duration::from_secs(6);

/// Longest line read while looking for the banner (RFC 4253 allows 255 bytes), so a server that
/// never sends a newline cannot fill memory.
const LINE_MAX: u64 = 1024;

/// What the client says about itself before reading the server's KEXINIT.
const CLIENT_BANNER: &[u8] = b"SSH-2.0-rot8_0.1\r\n";

async fn kexinit(host: &str, port: u16, wait: Duration) -> anyhow::Result<(String, Vec<String>, Vec<String>)> {
    let tcp = timeout(wait, TcpStream::connect((host, port))).await??;
    let mut r = BufReader::new(tcp);
    let mut banner = String::new();
    for _ in 0..20 {
        banner.clear();
        timeout(wait, (&mut r).take(LINE_MAX).read_line(&mut banner)).await??;
        if banner.starts_with("SSH-") { break; }
    }
    anyhow::ensure!(banner.starts_with("SSH-"), "no SSH banner");
    r.get_mut().write_all(CLIENT_BANNER).await?;
    let mut len = [0u8; 4];
    timeout(wait, r.read_exact(&mut len)).await??;
    let n = packet_len(len)?;
    let mut pkt = vec![0u8; n];
    timeout(wait, r.read_exact(&mut pkt)).await??;
    let (kex, hostkeys) = parse_kexinit(&pkt)?;
    Ok((banner.trim().to_string(), kex, hostkeys))
}

/// Length of the first binary packet; anything a KEXINIT cannot be is refused before reading it.
fn packet_len(b: [u8; 4]) -> anyhow::Result<usize> {
    let n = u32::from_be_bytes(b) as usize;
    anyhow::ensure!(n > 22 && n < 65536, "bad packet length");
    Ok(n)
}

/// Reads a binary packet (padding length, payload, padding; no length prefix) that should hold a
/// KEXINIT, and returns its key exchange and host key name-lists.
fn parse_kexinit(pkt: &[u8]) -> anyhow::Result<(Vec<String>, Vec<String>)> {
    let pad = *pkt.first().ok_or_else(|| anyhow::anyhow!("short KEXINIT"))? as usize;
    anyhow::ensure!(pad < pkt.len(), "bad padding length");
    let payload = &pkt[1..pkt.len() - pad];
    anyhow::ensure!(payload.first() == Some(&20), "first packet is not KEXINIT");
    // message number (1) and cookie (16), then the name-lists
    let mut i = 17;
    let kex = name_list(payload, &mut i)?;
    let hostkeys = name_list(payload, &mut i)?;
    Ok((kex, hostkeys))
}

/// One SSH name-list at `*i` (4-byte length, then comma-separated names); moves `*i` past it.
fn name_list(payload: &[u8], i: &mut usize) -> anyhow::Result<Vec<String>> {
    let short = || anyhow::anyhow!("short KEXINIT");
    let head = payload.get(*i..i.checked_add(4).ok_or_else(short)?).ok_or_else(short)?;
    let l = u32::from_be_bytes(head.try_into()?) as usize;
    let end = (*i + 4).checked_add(l).ok_or_else(short)?;
    let s = std::str::from_utf8(payload.get(*i + 4..end).ok_or_else(short)?)?;
    *i = end;
    Ok(s.split(',').filter(|x| !x.is_empty()).map(String::from).collect())
}

/// The verdict from what the server offered: post-quantum when any offered key exchange is
/// hybrid post-quantum; otherwise the first real (not pseudo) key exchange; the first host key type we know.
fn summarize(ep: &mut Endpoint, banner: String, kex: &[String], hostkeys: &[String]) {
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

pub async fn probe(host: &str, port: u16) -> Endpoint {
    probe_within(host, port, WAIT).await
}

async fn probe_within(host: &str, port: u16, wait: Duration) -> Endpoint {
    let t = Instant::now();
    let mut ep = Endpoint::new(host, port, "SSH");
    match kexinit(host, port, wait).await {
        Ok((banner, kex, hostkeys)) => summarize(&mut ep, banner, &kex, &hostkeys),
        Err(e) => ep.error = Some(e.to_string()),
    }
    ep.ms = t.elapsed().as_millis() as u64;
    ep
}

#[cfg(test)]
#[path = "tests/ssh.rs"]
mod suite;
