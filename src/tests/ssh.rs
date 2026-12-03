//! Tests for `ssh` (a child module of it, so private items are reachable via `super::`).
//! Pure tests for the KEXINIT parser and the verdict, then the whole probe against mock SSH servers
//! on 127.0.0.1 (each serves one connection and then reads until the client hangs up).
use super::*;
use proptest::prelude::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::mpsc;

const SERVER_BANNER: &str = "SSH-2.0-ExampleSSH_9.9 test";
/// Classical algorithms as a current server lists them, pseudo-algorithms included.
const CLASSICAL: &[&str] = &["curve25519-sha256", "curve25519-sha256@libssh.org", "ecdh-sha2-nistp256", "diffie-hellman-group14-sha256",
                             "ext-info-s", "kex-strict-s-v00@openssh.com"];

fn names(v: &[&str]) -> Vec<String> { v.iter().map(|s| s.to_string()).collect() }

/// A KEXINIT payload: message 20, a cookie, the ten name-lists, first_kex_packet_follows, reserved.
fn kexinit_payload(kex: &[&str], hostkeys: &[&str]) -> Vec<u8> {
    let mut p = vec![20u8];
    p.extend_from_slice(&[0x5a; 16]);
    let lists = [kex.join(","), hostkeys.join(","), "aes128-ctr".into(), "aes128-ctr".into(), "hmac-sha2-256".into(), "hmac-sha2-256".into(),
                 "none".into(), "none".into(), String::new(), String::new()];
    for l in lists {
        p.extend_from_slice(&(l.len() as u32).to_be_bytes());
        p.extend_from_slice(l.as_bytes());
    }
    p.push(0);
    p.extend_from_slice(&[0; 4]);
    p
}

/// The packet body after the length field: padding length, payload, padding (to a multiple of 8, at least 4).
fn body(payload: &[u8]) -> Vec<u8> {
    let mut pad = 8 - (5 + payload.len()) % 8;
    if pad < 4 { pad += 8; }
    let mut out = vec![pad as u8];
    out.extend_from_slice(payload);
    out.extend(std::iter::repeat_n(0u8, pad));
    out
}

/// A whole binary packet: length, then `body`.
fn packet(payload: &[u8]) -> Vec<u8> {
    let b = body(payload);
    let mut out = (b.len() as u32).to_be_bytes().to_vec();
    out.extend(b);
    out
}

fn banner_line() -> Vec<u8> { format!("{SERVER_BANNER}\r\n").into_bytes() }

/// The server's banner followed by a KEXINIT that offers `kex` and `hostkeys`.
fn hello(kex: &[&str], hostkeys: &[&str]) -> Vec<u8> {
    let mut b = banner_line();
    b.extend(packet(&kexinit_payload(kex, hostkeys)));
    b
}

#[derive(Clone, Copy, PartialEq)]
enum After {
    /// keep the connection open and read until the client hangs up
    Hold,
    /// send end-of-stream, then read until the client hangs up
    Close,
}

/// One-connection mock server: writes `script`, then behaves as `after`. The receiver gets every
/// byte the client sent.
async fn server(script: Vec<u8>, after: After) -> (u16, mpsc::UnboundedReceiver<Vec<u8>>) {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    let (tx, rx) = mpsc::unbounded_channel();
    tokio::spawn(async move {
        let Ok((mut s, _)) = l.accept().await else { return };
        let _ = s.write_all(&script).await;
        if after == After::Close { let _ = s.shutdown().await; }
        let (mut got, mut b) = (vec![], [0u8; 1024]);
        while let Ok(n @ 1..) = s.read(&mut b).await { got.extend_from_slice(&b[..n]); }
        let _ = tx.send(got);
    });
    (port, rx)
}

/// A mock that streams bytes with no newline until the client goes away.
async fn endless_server() -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    tokio::spawn(async move {
        let Ok((mut s, _)) = l.accept().await else { return };
        let chunk = vec![b'A'; 16 * 1024];
        while s.write_all(&chunk).await.is_ok() {}
    });
    port
}

async fn run(port: u16, wait: Duration) -> Endpoint {
    tokio::time::timeout(Duration::from_secs(10), probe_within("127.0.0.1", port, wait))
        .await.expect("the probe must finish on its own")
}

async fn run_default(port: u16) -> Endpoint {
    tokio::time::timeout(Duration::from_secs(10), probe("127.0.0.1", port)).await.expect("the probe must finish on its own")
}

async fn closed_port() -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    l.local_addr().unwrap().port()
}

// ---------- pure: KEXINIT parsing ----------

#[test]
fn parses_the_kex_and_host_key_lists_from_a_kexinit_packet() {
    let (kex, hk) = parse_kexinit(&body(&kexinit_payload(&["mlkem768x25519-sha256", "curve25519-sha256"], &["ssh-ed25519", "rsa-sha2-512"]))).unwrap();
    assert_eq!(kex, names(&["mlkem768x25519-sha256", "curve25519-sha256"]));
    assert_eq!(hk, names(&["ssh-ed25519", "rsa-sha2-512"]));
}

#[test]
fn parses_a_kexinit_with_no_padding_bytes() {
    let mut b = vec![0u8];
    b.extend(kexinit_payload(&["curve25519-sha256"], &["ssh-rsa"]));
    assert_eq!(parse_kexinit(&b).unwrap(), (names(&["curve25519-sha256"]), names(&["ssh-rsa"])));
}

#[test]
fn rejects_a_first_packet_that_is_not_kexinit() {
    let mut p = kexinit_payload(&["curve25519-sha256"], &["ssh-ed25519"]);
    p[0] = 21; // NEWKEYS
    assert_eq!(parse_kexinit(&body(&p)).unwrap_err().to_string(), "first packet is not KEXINIT");
}

#[test]
fn rejects_padding_longer_than_the_packet_without_panicking() {
    // regression: `n - pad` used to underflow and panic
    let mut b = vec![255u8];
    b.extend_from_slice(&[20u8; 22]);
    assert_eq!(parse_kexinit(&b).unwrap_err().to_string(), "bad padding length");
    assert_eq!(parse_kexinit(&[1u8]).unwrap_err().to_string(), "bad padding length");
}

#[test]
fn rejects_padding_that_leaves_no_payload() {
    let b = [22u8; 23]; // padding length 22 = everything after the padding byte
    assert_eq!(parse_kexinit(&b).unwrap_err().to_string(), "first packet is not KEXINIT");
}

#[test]
fn rejects_an_empty_packet() {
    assert_eq!(parse_kexinit(&[]).unwrap_err().to_string(), "short KEXINIT");
}

#[test]
fn rejects_a_name_list_longer_than_the_packet_without_panicking() {
    // regression: the name-list slice used to be taken without a bounds check
    let mut p = vec![20u8];
    p.extend_from_slice(&[0; 16]);
    p.extend_from_slice(&0xffff_u32.to_be_bytes());
    p.extend_from_slice(b"curve25519-sha256");
    assert_eq!(parse_kexinit(&body(&p)).unwrap_err().to_string(), "short KEXINIT");
    let mut p = vec![20u8];
    p.extend_from_slice(&[0; 16]);
    p.extend_from_slice(&u32::MAX.to_be_bytes());
    assert_eq!(parse_kexinit(&body(&p)).unwrap_err().to_string(), "short KEXINIT");
}

#[test]
fn rejects_a_kexinit_cut_inside_the_cookie_or_before_the_host_key_list() {
    assert_eq!(parse_kexinit(&body(&[20, 1, 2, 3])).unwrap_err().to_string(), "short KEXINIT");
    let mut p = vec![20u8];
    p.extend_from_slice(&[0; 16]);
    p.extend_from_slice(&17u32.to_be_bytes());
    p.extend_from_slice(b"curve25519-sha256");
    p.extend_from_slice(&[0, 0]); // half a length field for the host key list
    assert_eq!(parse_kexinit(&[0u8].into_iter().chain(p).collect::<Vec<_>>()).unwrap_err().to_string(), "short KEXINIT");
}

#[test]
fn name_list_drops_empty_names_and_advances_past_the_list() {
    let mut b = 7u32.to_be_bytes().to_vec();
    b.extend_from_slice(b",a,,bc,");
    b.extend_from_slice(&0u32.to_be_bytes());
    let mut i = 0;
    assert_eq!(name_list(&b, &mut i).unwrap(), names(&["a", "bc"]));
    assert_eq!(i, 11);
    assert_eq!(name_list(&b, &mut i).unwrap(), Vec::<String>::new());
    assert_eq!(i, 15);
    assert_eq!(name_list(&b, &mut i).unwrap_err().to_string(), "short KEXINIT");
    assert_eq!(i, 15, "a failed read leaves the position alone");
}

#[test]
fn name_list_rejects_bytes_that_are_not_utf8() {
    let mut b = 2u32.to_be_bytes().to_vec();
    b.extend_from_slice(&[0xff, 0xfe]);
    let mut i = 0;
    assert!(name_list(&b, &mut i).is_err());
    assert_eq!(i, 0);
}

#[test]
fn packet_length_must_fit_a_kexinit_and_stay_under_64_kib() {
    for bad in [0u32, 1, 22, 65536, 1 << 24, u32::MAX] {
        assert_eq!(packet_len(bad.to_be_bytes()).unwrap_err().to_string(), "bad packet length", "{bad}");
    }
    for good in [23u32, 1024, 65535] {
        assert_eq!(packet_len(good.to_be_bytes()).unwrap(), good as usize);
    }
}

// ---------- pure: verdict ----------

fn verdict(kex: &[&str], hostkeys: &[&str]) -> Endpoint {
    let mut ep = Endpoint::new("ssh.example.test", 22, "SSH");
    summarize(&mut ep, SERVER_BANNER.into(), &names(kex), &names(hostkeys));
    ep
}

#[test]
fn hybrid_mlkem_kex_is_post_quantum() {
    let ep = verdict(&["mlkem768x25519-sha256", "curve25519-sha256"], &["ssh-ed25519"]);
    assert!(ep.pq);
    assert_eq!(ep.kx, "mlkem768x25519-sha256");
    assert_eq!(ep.suite, SERVER_BANNER);
    assert_eq!(ep.protocol, "SSH");
    assert_eq!(ep.error, None);
}

#[test]
fn every_listed_hybrid_kex_counts_as_post_quantum() {
    assert_eq!(PQ_KEX, &["mlkem768x25519-sha256", "sntrup761x25519-sha512", "sntrup761x25519-sha512@openssh.com", "mlkem768nistp256-sha256"]);
    for k in PQ_KEX {
        let ep = verdict(&["curve25519-sha256", k], &["ssh-ed25519"]);
        assert!(ep.pq, "{k}");
        assert_eq!(ep.kx, *k);
    }
}

#[test]
fn the_first_hybrid_kex_wins_even_when_classical_ones_come_first() {
    let ep = verdict(&["curve25519-sha256", "sntrup761x25519-sha512@openssh.com", "mlkem768x25519-sha256"], &[]);
    assert!(ep.pq);
    assert_eq!(ep.kx, "sntrup761x25519-sha512@openssh.com");
}

#[test]
fn classical_kex_reports_the_first_real_algorithm() {
    let ep = verdict(CLASSICAL, &["rsa-sha2-512"]);
    assert!(!ep.pq);
    assert_eq!(ep.kx, "curve25519-sha256");
}

#[test]
fn pseudo_algorithms_are_never_reported_as_the_key_exchange() {
    let ep = verdict(&["ext-info-s", "kex-strict-s-v00@openssh.com", "diffie-hellman-group14-sha256"], &[]);
    assert!(!ep.pq);
    assert_eq!(ep.kx, "diffie-hellman-group14-sha256");
    let ep = verdict(&["ext-info-s", "kex-strict-s-v00@openssh.com"], &[]);
    assert_eq!(ep.kx, "");
}

#[test]
fn a_name_that_only_resembles_a_hybrid_kex_is_not_post_quantum() {
    let ep = verdict(&["mlkem768x25519-sha256-fake", "x-sntrup761x25519-sha512"], &[]);
    assert!(!ep.pq);
    assert_eq!(ep.kx, "mlkem768x25519-sha256-fake");
}

#[test]
fn empty_kex_list_gives_no_kex_and_no_pq() {
    let ep = verdict(&[], &[]);
    assert!(!ep.pq);
    assert_eq!(ep.kx, "");
    assert_eq!(ep.cert.unwrap().key, "host key");
}

#[test]
fn host_key_is_the_first_type_we_recognise() {
    for (hk, want) in [
        (&["ssh-ed25519", "rsa-sha2-512"][..], "Ed25519 host key"),
        (&["rsa-sha2-512", "ssh-ed25519"][..], "RSA host key"),
        (&["rsa-sha2-256"][..], "RSA host key"),
        (&["ssh-rsa"][..], "RSA host key"),
        (&["ecdsa-sha2-nistp256"][..], "ECDSA host key"),
        (&["ecdsa-sha2-nistp521", "ssh-ed25519"][..], "ECDSA host key"),
        (&["ssh-dss", "rsa-sha2-256"][..], "RSA host key"),
        (&["ssh-ed25519-cert-v01@openssh.com", "ssh-ed25519"][..], "Ed25519 host key"),
        (&["ssh-dss"][..], "host key"),
        (&[][..], "host key"),
    ] {
        let ep = verdict(&["curve25519-sha256"], hk);
        let c = ep.cert.unwrap();
        assert_eq!(c.key, want, "{hk:?}");
        assert_eq!((c.subject.as_str(), c.not_after.as_str(), c.quantum_safe), ("", "", false));
    }
}

// ---------- properties ----------

proptest! {
    #[test]
    fn kexinit_parser_never_panics_on_random_bytes(b in proptest::collection::vec(any::<u8>(), 0..400)) {
        let _ = parse_kexinit(&b);
    }

    #[test]
    fn kexinit_parser_never_panics_on_a_damaged_kexinit(cut in 0usize..400, at in 0usize..400, v in any::<u8>()) {
        let mut b = body(&kexinit_payload(&["mlkem768x25519-sha256", "curve25519-sha256"], &["ssh-ed25519"]));
        let at = at % b.len();
        b[at] = v;
        b.truncate(cut.min(b.len()));
        let _ = parse_kexinit(&b);
    }

    #[test]
    fn kexinit_round_trips_any_name_lists(kex in proptest::collection::vec("[a-z0-9@.+-]{1,24}", 0..8),
                                          hk in proptest::collection::vec("[a-z0-9@.+-]{1,24}", 0..5)) {
        let k: Vec<&str> = kex.iter().map(|s| s.as_str()).collect();
        let h: Vec<&str> = hk.iter().map(|s| s.as_str()).collect();
        let (pk, ph) = parse_kexinit(&body(&kexinit_payload(&k, &h))).unwrap();
        prop_assert_eq!(pk, kex);
        prop_assert_eq!(ph, hk);
    }

    #[test]
    fn name_list_never_panics_and_only_moves_forward(b in proptest::collection::vec(any::<u8>(), 0..64), start in 0usize..80) {
        let mut i = start;
        match name_list(&b, &mut i) {
            Ok(v) => {
                prop_assert!(i >= start + 4 && i <= b.len());
                prop_assert!(v.iter().all(|n| !n.is_empty() && !n.contains(',')));
            }
            Err(_) => prop_assert_eq!(i, start),
        }
    }

    #[test]
    fn verdict_is_pq_exactly_when_a_listed_hybrid_kex_is_offered(kex in proptest::collection::vec(
            prop_oneof![Just("mlkem768x25519-sha256".to_string()), Just("sntrup761x25519-sha512".to_string()),
                        Just("curve25519-sha256".to_string()), Just("ext-info-s".to_string()), "[a-z0-9-]{1,12}"], 0..6)) {
        let mut ep = Endpoint::new("ssh.example.test", 22, "SSH");
        summarize(&mut ep, String::new(), &kex, &[]);
        let want = kex.iter().any(|k| PQ_KEX.contains(&k.as_str()));
        prop_assert_eq!(ep.pq, want);
        prop_assert!(ep.kx.is_empty() || kex.contains(&ep.kx));
    }
}

// ---------- the whole probe against mock servers ----------

const FAST: Duration = Duration::from_millis(400);

#[tokio::test]
async fn probe_reports_post_quantum_for_a_server_offering_mlkem768x25519() {
    let (port, mut seen) = server(hello(&["mlkem768x25519-sha256", "curve25519-sha256", "ext-info-s"], &["ssh-ed25519", "rsa-sha2-512"]), After::Hold).await;
    let ep = run_default(port).await;
    assert_eq!(ep.error, None);
    assert!(ep.pq);
    assert_eq!(ep.kx, "mlkem768x25519-sha256");
    assert_eq!(ep.protocol, "SSH");
    assert_eq!((ep.host.as_str(), ep.port), ("127.0.0.1", port));
    assert_eq!(ep.suite, SERVER_BANNER, "the banner is recorded without its line ending");
    assert_eq!(ep.cert.unwrap().key, "Ed25519 host key");
    let sent = tokio::time::timeout(Duration::from_secs(5), seen.recv()).await.unwrap().unwrap();
    assert_eq!(sent, b"SSH-2.0-rot8_0.1\r\n", "the client only says who it is: no key exchange, no login");
}

#[tokio::test]
async fn probe_reports_post_quantum_for_a_server_offering_sntrup761x25519() {
    let (port, _seen) = server(hello(&["curve25519-sha256", "sntrup761x25519-sha512", "kex-strict-s-v00@openssh.com"], &["ecdsa-sha2-nistp256"]), After::Hold).await;
    let ep = run_default(port).await;
    assert_eq!(ep.error, None);
    assert!(ep.pq);
    assert_eq!(ep.kx, "sntrup761x25519-sha512");
    assert_eq!(ep.cert.unwrap().key, "ECDSA host key");
}

#[tokio::test]
async fn probe_reports_classical_kex_when_no_hybrid_is_offered() {
    let (port, _seen) = server(hello(CLASSICAL, &["rsa-sha2-512", "rsa-sha2-256"]), After::Hold).await;
    let ep = run_default(port).await;
    assert_eq!(ep.error, None);
    assert!(!ep.pq);
    assert_eq!(ep.kx, "curve25519-sha256");
    assert_eq!(ep.cert.unwrap().key, "RSA host key");
    assert!(ep.ms < 5000);
}

#[tokio::test]
async fn probe_skips_text_lines_before_the_banner() {
    let mut script = b"Authorised use only\r\n\r\nSecond notice line\n".to_vec();
    script.extend(hello(&["curve25519-sha256"], &["ssh-ed25519"]));
    let (port, _seen) = server(script, After::Hold).await;
    let ep = run(port, FAST).await;
    assert_eq!(ep.error, None);
    assert_eq!(ep.suite, SERVER_BANNER);
    assert_eq!(ep.kx, "curve25519-sha256");
}

#[tokio::test]
async fn probe_accepts_the_banner_on_the_twentieth_line() {
    let mut script = "notice\r\n".repeat(19).into_bytes();
    script.extend(hello(&["curve25519-sha256"], &["ssh-ed25519"]));
    let (port, _seen) = server(script, After::Hold).await;
    let ep = run(port, FAST).await;
    assert_eq!(ep.error, None);
    assert_eq!(ep.suite, SERVER_BANNER);
}

#[tokio::test]
async fn probe_gives_up_when_the_banner_is_not_in_the_first_twenty_lines() {
    let mut script = "notice\r\n".repeat(20).into_bytes();
    script.extend(hello(&["mlkem768x25519-sha256"], &["ssh-ed25519"]));
    let (port, _seen) = server(script, After::Hold).await;
    let ep = run(port, FAST).await;
    assert_eq!(ep.error.as_deref(), Some("no SSH banner"));
    assert!(!ep.pq);
    assert_eq!(ep.kx, "");
    assert!(ep.cert.is_none());
}

#[tokio::test]
async fn probe_fails_cleanly_when_the_server_closes_without_a_banner() {
    let (port, _seen) = server(b"HTTP/1.1 400 Bad Request\r\n\r\n".to_vec(), After::Close).await;
    let ep = run(port, FAST).await;
    assert_eq!(ep.error.as_deref(), Some("no SSH banner"));
    assert!(ep.ms < 2000, "end of stream must not wait for the timeout: {} ms", ep.ms);
}

#[tokio::test]
async fn probe_fails_cleanly_when_the_server_closes_after_its_banner() {
    let (port, _seen) = server(banner_line(), After::Close).await;
    let ep = run(port, Duration::from_secs(3)).await;
    let err = ep.error.expect("an error");
    assert!(err.contains("eof"), "{err}");
    assert!(ep.ms < 2000, "end of stream must not wait for the timeout: {} ms", ep.ms);
    assert!(ep.cert.is_none() && !ep.pq);
}

#[tokio::test]
async fn probe_rejects_an_absurd_packet_length_without_reading_it() {
    let mut script = banner_line();
    script.extend_from_slice(&u32::MAX.to_be_bytes());
    let (port, _seen) = server(script, After::Hold).await;
    let ep = run(port, Duration::from_secs(3)).await;
    assert_eq!(ep.error.as_deref(), Some("bad packet length"));
    assert!(ep.ms < 2000);
}

#[tokio::test]
async fn probe_fails_cleanly_on_a_truncated_packet_followed_by_close() {
    let mut script = banner_line();
    let p = packet(&kexinit_payload(&["mlkem768x25519-sha256"], &["ssh-ed25519"]));
    script.extend_from_slice(&p[..p.len() / 2]);
    let (port, _seen) = server(script, After::Close).await;
    let ep = run(port, Duration::from_secs(3)).await;
    let err = ep.error.expect("an error");
    assert!(err.contains("eof"), "{err}");
    assert!(!ep.pq, "half a KEXINIT proves nothing");
}

#[tokio::test]
async fn probe_times_out_on_a_truncated_packet_that_never_finishes() {
    let mut script = banner_line();
    let p = packet(&kexinit_payload(&["mlkem768x25519-sha256"], &["ssh-ed25519"]));
    script.extend_from_slice(&p[..p.len() / 2]);
    let (port, _seen) = server(script, After::Hold).await;
    let ep = run(port, FAST).await;
    assert_eq!(ep.error.as_deref(), Some("deadline has elapsed"));
    assert!(ep.ms >= 400 && ep.ms < 3000, "{} ms", ep.ms);
}

#[tokio::test]
async fn probe_times_out_on_a_server_that_never_speaks() {
    let (port, _seen) = server(vec![], After::Hold).await;
    let ep = run(port, FAST).await;
    assert_eq!(ep.error.as_deref(), Some("deadline has elapsed"));
    assert!(ep.ms >= 400 && ep.ms < 3000, "{} ms", ep.ms);
    assert_eq!(ep.protocol, "SSH");
}

#[tokio::test]
async fn probe_does_not_panic_on_padding_longer_than_the_packet() {
    let mut script = banner_line();
    script.extend_from_slice(&23u32.to_be_bytes());
    script.push(255);
    script.extend_from_slice(&[20u8; 22]);
    let (port, _seen) = server(script, After::Hold).await;
    let ep = run(port, FAST).await;
    assert_eq!(ep.error.as_deref(), Some("bad padding length"));
}

#[tokio::test]
async fn probe_does_not_panic_on_a_name_list_longer_than_the_packet() {
    let mut p = vec![20u8];
    p.extend_from_slice(&[0; 16]);
    p.extend_from_slice(&0xffff_u32.to_be_bytes());
    p.extend_from_slice(b"mlkem768x25519-sha256");
    let mut script = banner_line();
    script.extend(packet(&p));
    let (port, _seen) = server(script, After::Hold).await;
    let ep = run(port, FAST).await;
    assert_eq!(ep.error.as_deref(), Some("short KEXINIT"));
    assert!(!ep.pq);
}

#[tokio::test]
async fn probe_reports_a_first_packet_that_is_not_kexinit() {
    let mut p = kexinit_payload(&["mlkem768x25519-sha256"], &["ssh-ed25519"]);
    p[0] = 1; // DISCONNECT
    let mut script = banner_line();
    script.extend(packet(&p));
    let (port, _seen) = server(script, After::Hold).await;
    let ep = run(port, FAST).await;
    assert_eq!(ep.error.as_deref(), Some("first packet is not KEXINIT"));
    assert!(!ep.pq);
}

#[tokio::test]
async fn probe_stops_reading_a_banner_that_never_ends() {
    // regression: the banner line was read without a size limit until the timeout
    let port = endless_server().await;
    let ep = run(port, Duration::from_secs(4)).await;
    assert_eq!(ep.error.as_deref(), Some("no SSH banner"));
    assert!(ep.ms < 3000, "a server that never sends a newline must not hold the probe: {} ms", ep.ms);
}

#[tokio::test]
async fn probe_rejects_a_banner_that_is_not_text() {
    let (port, _seen) = server(vec![0xff, 0xfe, 0x00, b'\n'], After::Hold).await;
    let ep = run(port, FAST).await;
    assert!(ep.error.is_some());
    assert!(!ep.pq);
}

#[tokio::test]
async fn probe_reports_a_closed_port_quickly() {
    let port = closed_port().await;
    let ep = run(port, Duration::from_secs(3)).await;
    let err = ep.error.expect("an error");
    assert!(err.contains("refused"), "{err}");
    assert!(ep.ms < 2000);
    assert_eq!((ep.protocol.as_str(), ep.pq, ep.kx.as_str()), ("SSH", false, ""));
}

#[test]
fn default_wait_and_banner_limits_are_the_scan_values() {
    assert_eq!(WAIT, Duration::from_secs(6));
    assert_eq!(LINE_MAX, 1024);
    assert_eq!(CLIENT_BANNER, b"SSH-2.0-rot8_0.1\r\n");
}
