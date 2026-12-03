//! Tests for `reach` (a child module of it, so private items are reachable via `super::`).
//! Address tables are checked at their exact boundaries; the HTTP client is checked against a
//! listener on 127.0.0.1 that counts connections. No test resolves a name on the internet.
use super::*;
use proptest::prelude::*;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

fn ip(s: &str) -> IpAddr {
    s.parse().unwrap_or_else(|_| panic!("{s} is an address"))
}

fn public(s: &str) -> bool {
    is_public(ip(s))
}

// ------------------------------------------------------------------ IPv4

#[test]
fn ipv4_private_loopback_link_local_and_shared_addresses_are_not_public() {
    for a in ["127.0.0.1", "127.255.255.255", "127.1.2.3", "10.0.0.0", "10.0.0.1", "10.255.255.255", "172.16.0.0", "172.16.0.1", "172.20.10.5",
              "172.31.255.255", "192.168.0.0", "192.168.1.1", "192.168.255.255", "169.254.0.0", "169.254.169.254", "169.254.170.2",
              "169.254.255.255", "100.64.0.0", "100.100.100.200", "100.127.255.255", "0.0.0.0", "0.1.2.3", "0.255.255.255"] {
        assert!(!public(a), "{a} must not be public");
    }
}

#[test]
fn ipv4_reserved_documentation_benchmarking_multicast_and_broadcast_are_not_public() {
    for a in ["192.0.0.0", "192.0.0.8", "192.0.0.11", "192.0.0.255", "192.0.2.0", "192.0.2.1", "192.0.2.255", "198.51.100.7", "203.0.113.200",
              "198.18.0.0", "198.19.255.255", "192.88.99.1", "224.0.0.1", "239.255.255.250", "239.255.255.255", "240.0.0.0", "250.1.2.3",
              "255.255.255.254", "255.255.255.255"] {
        assert!(!public(a), "{a} must not be public");
    }
}

#[test]
fn ipv4_boundaries_are_exact() {
    // (last address outside a block, first inside) and (last inside, first outside)
    let cases = [
        ("0.255.255.255", false), ("1.0.0.0", true),
        ("9.255.255.255", true), ("10.0.0.0", false), ("10.255.255.255", false), ("11.0.0.0", true),
        ("100.63.255.255", true), ("100.64.0.0", false), ("100.127.255.255", false), ("100.128.0.0", true),
        ("126.255.255.255", true), ("127.0.0.0", false), ("127.255.255.255", false), ("128.0.0.0", true),
        ("169.253.255.255", true), ("169.254.0.0", false), ("169.254.255.255", false), ("169.255.0.0", true),
        ("172.15.255.255", true), ("172.16.0.0", false), ("172.31.255.255", false), ("172.32.0.0", true),
        ("191.255.255.255", true), ("192.0.0.0", false), ("192.0.0.255", false), ("192.0.1.0", true),
        ("192.0.1.255", true), ("192.0.2.0", false), ("192.0.2.255", false), ("192.0.3.0", true),
        ("192.88.98.255", true), ("192.88.99.0", false), ("192.88.99.255", false), ("192.88.100.0", true),
        ("192.167.255.255", true), ("192.168.0.0", false), ("192.168.255.255", false), ("192.169.0.0", true),
        ("198.17.255.255", true), ("198.18.0.0", false), ("198.19.255.255", false), ("198.20.0.0", true),
        ("198.51.99.255", true), ("198.51.100.0", false), ("198.51.100.255", false), ("198.51.101.0", true),
        ("203.0.112.255", true), ("203.0.113.0", false), ("203.0.113.255", false), ("203.0.114.0", true),
        ("223.255.255.255", true), ("224.0.0.0", false),
    ];
    for (a, want) in cases { assert_eq!(public(a), want, "{a}"); }
}

#[test]
fn ipv4_globally_reachable_anycast_inside_the_ietf_block_is_public() {
    assert!(public("192.0.0.9") && public("192.0.0.10"));
    assert!(!public("192.0.0.8") && !public("192.0.0.11"));
}

#[test]
fn ordinary_ipv4_internet_addresses_are_public() {
    for a in ["1.1.1.1", "8.8.8.8", "9.9.9.9", "93.184.215.14", "104.16.1.1", "151.101.1.69", "172.64.0.1", "185.199.108.153", "223.5.5.5"] {
        assert!(public(a), "{a} is public");
    }
}

// ------------------------------------------------------------------ IPv6

#[test]
fn ipv6_loopback_unspecified_local_and_multicast_are_not_public() {
    for a in ["::", "::1", "fe80::1", "fe80::abcd:1234", "febf:ffff::1", "fc00::1", "fd00::5", "fd12:3456:789a::1", "fdff:ffff::1",
              "fec0::1", "ff02::1", "ff05::2", "ff0e::1", "100::1", "100::ffff:1"] {
        assert!(!public(a), "{a} must not be public");
    }
}

#[test]
fn ipv6_documentation_6to4_teredo_and_protocol_blocks_are_not_public() {
    for a in ["2001:db8::1", "2001:db8:ffff::1", "2002::1", "2002:7f00:1::1", "2002:c0a8:101::1", "2001::1", "2001:0:4136:e378::1",
              "2001:1::1", "2001:1ff::1", "3fff::1", "3fff:fff::1", "5f00::1", "64:ff9b:1::1"] {
        assert!(!public(a), "{a} must not be public");
    }
}

#[test]
fn ipv6_boundaries_are_exact() {
    let cases = [
        ("1fff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", false), ("2000::", true),
        ("2000:ffff::1", true), ("2001::", false), ("2001:1ff:ffff::1", false), ("2001:200::", true),
        ("2001:db7:ffff::1", true), ("2001:db8::", false), ("2001:db8:ffff:ffff:ffff:ffff:ffff:ffff", false), ("2001:db9::", true),
        ("2001:ffff::1", true), ("2002::", false), ("2002:ffff:ffff:ffff:ffff:ffff:ffff:ffff", false), ("2003::", true),
        ("3ffe:ffff::1", true), ("3fff::", false), ("3fff:fff:ffff::1", false), ("3fff:1000::", true),
        ("3fff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", true), ("4000::", false), ("5f00::", false),
        ("fbff:ffff::1", false), ("fc00::", false), ("fdff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", false), ("fe00::", false),
        ("fe7f:ffff::1", false), ("fe80::", false), ("febf:ffff:ffff:ffff:ffff:ffff:ffff:ffff", false),
    ];
    for (a, want) in cases { assert_eq!(public(a), want, "{a}"); }
}

#[test]
fn ordinary_ipv6_internet_addresses_are_public() {
    for a in ["2606:4700:4700::1111", "2001:4860:4860::8888", "2a00:1450:4001:80b::200e", "2620:fe::fe", "2400:cb00::1"] {
        assert!(public(a), "{a} is public");
    }
}

#[test]
fn ipv4_mapped_addresses_are_judged_as_the_ipv4_address_inside() {
    for a in ["::ffff:127.0.0.1", "::ffff:10.0.0.1", "::ffff:169.254.169.254", "::ffff:192.168.1.1", "::ffff:172.16.0.1", "::ffff:100.64.0.1",
              "::ffff:0.0.0.0", "::ffff:255.255.255.255", "::ffff:224.0.0.1", "::ffff:7f00:1", "::ffff:a9fe:a9fe"] {
        assert!(!public(a), "{a} must not be public");
    }
    for a in ["::ffff:1.1.1.1", "::ffff:8.8.8.8", "::ffff:172.15.255.255", "::ffff:172.32.0.0", "::ffff:100.63.255.255"] {
        assert!(public(a), "{a} is public");
    }
}

#[test]
fn nat64_addresses_are_judged_as_the_ipv4_address_inside() {
    for a in ["64:ff9b::127.0.0.1", "64:ff9b::10.1.2.3", "64:ff9b::169.254.169.254", "64:ff9b::192.168.0.1", "64:ff9b::a9fe:a9fe"] {
        assert!(!public(a), "{a} must not be public");
    }
    assert!(public("64:ff9b::8.8.8.8"));
    assert!(!public("64:ff9b:0:0:1::8.8.8.8"), "only the /96 well-known prefix carries an IPv4 address");
}

#[test]
fn ipv4_compatible_addresses_are_never_public() {
    // ::a.b.c.d (deprecated): judged not public whatever is inside
    for a in ["::127.0.0.1", "::10.0.0.1", "::169.254.169.254", "::8.8.8.8", "::1.1.1.1", "::ffff"] {
        assert!(!public(a), "{a} must not be public");
    }
}

proptest! {
    #[test]
    fn a_mapped_address_is_public_exactly_when_its_ipv4_address_is(a in any::<u32>()) {
        let v4 = Ipv4Addr::from(a);
        prop_assert_eq!(is_public(IpAddr::V6(v4.to_ipv6_mapped())), is_public(IpAddr::V4(v4)));
    }

    #[test]
    fn a_compatible_address_is_never_public(a in any::<u32>()) {
        #[allow(deprecated)]
        let v6 = Ipv4Addr::from(a).to_ipv6_compatible();
        prop_assert!(!is_public(IpAddr::V6(v6)));
    }

    #[test]
    fn private_ipv4_blocks_are_never_public(host in any::<u32>()) {
        for (net, bits) in [([10u8, 0, 0, 0], 8u32), ([172, 16, 0, 0], 12), ([192, 168, 0, 0], 16), ([127, 0, 0, 0], 8), ([169, 254, 0, 0], 16), ([100, 64, 0, 0], 10), ([0, 0, 0, 0], 8)] {
            let a = Ipv4Addr::from((u32::from(Ipv4Addr::from(net)) & (u32::MAX << (32 - bits))) | (host >> bits));
            prop_assert!(!is_public(IpAddr::V4(a)), "{}", a);
        }
    }

    #[test]
    fn ipv6_outside_global_unicast_is_never_public(a in any::<u128>()) {
        let v6 = Ipv6Addr::from(a);
        let embedded = v6.segments()[..6] == [0, 0, 0, 0, 0, 0xffff] || v6.segments()[..6] == [0x64, 0xff9b, 0, 0, 0, 0];
        if v6.segments()[0] & 0xe000 != 0x2000 && !embedded {
            prop_assert!(!is_public(IpAddr::V6(v6)), "{}", v6);
        }
    }

    #[test]
    fn unique_local_link_local_and_multicast_ipv6_are_never_public(low in any::<u128>()) {
        for (prefix, bits) in [(0xfc00u128 << 112, 7u32), (0xfe80u128 << 112, 10), (0xff00u128 << 112, 8)] {
            let a = Ipv6Addr::from(prefix | (low >> bits));
            prop_assert!(!is_public(IpAddr::V6(a)), "{}", a);
        }
    }

    #[test]
    fn any_reach_allows_everything_and_public_only_follows_is_public(a in any::<u128>(), b in any::<u32>()) {
        for ip in [IpAddr::V6(Ipv6Addr::from(a)), IpAddr::V4(Ipv4Addr::from(b))] {
            prop_assert!(Reach::Any.allows(ip));
            prop_assert_eq!(Reach::PublicOnly.allows(ip), is_public(ip));
        }
    }
}

// ------------------------------------------------------------------ Reach

#[test]
fn vet_keeps_only_allowed_addresses_in_order() {
    let ips = [ip("10.0.0.1"), ip("8.8.8.8"), ip("::1"), ip("2606:4700:4700::1111"), ip("169.254.169.254"), ip("1.1.1.1")];
    assert_eq!(Reach::PublicOnly.vet(&ips), [ip("8.8.8.8"), ip("2606:4700:4700::1111"), ip("1.1.1.1")]);
    assert_eq!(Reach::Any.vet(&ips), ips, "the CLI keeps internal addresses");
    assert!(Reach::PublicOnly.vet(&[ip("127.0.0.1"), ip("fd00::1")]).is_empty());
}

#[test]
fn socket_addresses_are_vetted_by_their_ip() {
    let addrs: Vec<SocketAddr> = ["127.0.0.1:443", "8.8.8.8:443", "[::1]:443", "[2001:4860:4860::8888]:443"].iter().map(|s| s.parse().unwrap()).collect();
    assert_eq!(vet_socket_addrs(Reach::PublicOnly, addrs.clone()), [addrs[1], addrs[3]]);
    assert_eq!(vet_socket_addrs(Reach::Any, addrs.clone()), addrs);
}

#[test]
fn urls_naming_a_non_public_address_are_refused_on_the_website() {
    let url = |s: &str| reqwest::Url::parse(s).unwrap();
    for u in ["http://127.0.0.1/", "https://10.0.0.1:8443/x", "http://169.254.169.254/latest/meta-data/", "http://[::1]/", "http://[fd00::1]:80/",
              "http://[::ffff:127.0.0.1]/", "http://[::ffff:a9fe:a9fe]/", "http://0.0.0.0/", "http://2130706433/", "http://0x7f.1/", "file:///etc/passwd"] {
        assert!(!Reach::PublicOnly.allows_url(&url(u)), "{u}");
    }
    for u in ["https://www.example.com/", "https://8.8.8.8/", "https://[2606:4700:4700::1111]/", "http://localhost/"] {
        assert!(Reach::PublicOnly.allows_url(&url(u)), "{u}: names are checked when they resolve");
    }
    for u in ["http://127.0.0.1/", "http://[::1]/", "http://169.254.169.254/"] {
        assert!(Reach::Any.allows_url(&url(u)), "{u}");
    }
}

// ------------------------------------------------------------------ the HTTP client

/// A plain HTTP server on 127.0.0.1 that answers 200 and counts the connections it accepts.
async fn counting_server() -> (u16, Arc<AtomicUsize>) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    let n = Arc::new(AtomicUsize::new(0));
    let seen = n.clone();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = l.accept().await {
            seen.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(async move {
                let mut b = [0u8; 2048];
                let _ = s.read(&mut b).await;
                let _ = s.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\nconnection: close\r\n\r\nok").await;
            });
        }
    });
    (port, n)
}

#[tokio::test]
async fn the_website_client_will_not_fetch_a_name_that_resolves_to_this_machine() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let (port, hits) = counting_server().await;
    // "localhost" resolves on this machine (RFC 6761), to loopback addresses only
    let url = format!("http://localhost:{port}/");
    let r = client(Reach::PublicOnly, Duration::from_secs(5), "rot8-test").get(&url).send().await;
    let e = r.expect_err("a loopback address must not be fetched");
    assert!(e.is_connect() || format!("{e:?}").contains("no public address"), "{e:?}");
    assert_eq!(hits.load(Ordering::SeqCst), 0, "nothing reached the loopback server");
    // the CLI's client reaches it, so the refusal above is the reach, not the server
    let ok = client(Reach::Any, Duration::from_secs(5), "rot8-test").get(&url).send().await.expect("the CLI may fetch internal addresses");
    assert_eq!(ok.status(), 200);
    assert!(hits.load(Ordering::SeqCst) >= 1);
}
