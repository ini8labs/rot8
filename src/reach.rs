//! Which addresses a check may connect to.
//!
//! The CLI runs inside its users' own networks: `rot8 check` and `rot8 scan --host db.internal`
//! must reach private addresses, so it probes whatever a name resolves to. The public website
//! (`/check`, `/report`, `/api/check`) checks a domain a visitor typed; if that domain's names
//! resolved to 127.0.0.1, 10.0.0.0/8 or 169.254.169.254, the server would probe its own network for
//! the visitor (server-side request forgery). There, every resolved address must be public, and the
//! server connects to the address it vetted instead of resolving the name again (DNS rebinding).
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

/// Where a check may connect.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reach {
    /// Any address: the CLI, run by people inside their own networks.
    Any,
    /// Public addresses only: the website, run on behalf of anyone on the internet.
    PublicOnly,
}

impl Reach {
    pub fn allows(self, ip: IpAddr) -> bool {
        self == Reach::Any || is_public(ip)
    }

    /// The addresses of `ips` this reach may connect to, in order.
    pub fn vet(self, ips: &[IpAddr]) -> Vec<IpAddr> {
        ips.iter().copied().filter(|ip| self.allows(*ip)).collect()
    }

    /// Whether a URL may be fetched (or followed as a redirect): an address written in the URL must
    /// be allowed. A name is checked when it is resolved (`client`'s resolver).
    pub fn allows_url(self, url: &reqwest::Url) -> bool {
        let Some(host) = url.host_str() else { return false };
        // an IPv6 address is written in brackets
        match host.strip_prefix('[').and_then(|h| h.strip_suffix(']')).unwrap_or(host).parse::<IpAddr>() {
            Ok(ip) => self.allows(ip),
            Err(_) => true,
        }
    }
}

/// True for an address anyone on the internet can reach: not this host, not a private or shared
/// network, not link-local (cloud metadata lives at 169.254.169.254), not reserved, documentation,
/// benchmarking, multicast or broadcast. IPv4 written inside IPv6 (mapped ::ffff:a.b.c.d and NAT64
/// 64:ff9b::a.b.c.d) is judged as that IPv4 address. Errs on the side of "not public".
pub fn is_public(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(a) => public_v4(a),
        IpAddr::V6(a) => public_v6(a),
    }
}

/// True when `a` is inside `net`/`bits`.
fn in_v4(a: Ipv4Addr, net: [u8; 4], bits: u32) -> bool {
    let mask = if bits == 0 { 0 } else { u32::MAX << (32 - bits) };
    u32::from(a) & mask == u32::from(Ipv4Addr::from(net)) & mask
}

/// IPv4 blocks that are not globally reachable (IANA IPv4 Special-Purpose Address Registry), plus
/// multicast and the deprecated 6to4 relay anycast block.
const NOT_PUBLIC_V4: &[([u8; 4], u32)] = &[
    ([0, 0, 0, 0], 8),        // "this network", including the unspecified 0.0.0.0
    ([10, 0, 0, 0], 8),       // private
    ([100, 64, 0, 0], 10),    // shared address space (carrier-grade NAT)
    ([127, 0, 0, 0], 8),      // loopback
    ([169, 254, 0, 0], 16),   // link-local, cloud metadata services
    ([172, 16, 0, 0], 12),    // private
    ([192, 0, 0, 0], 24),     // IETF protocol assignments (see the two exceptions below)
    ([192, 0, 2, 0], 24),     // documentation (TEST-NET-1)
    ([192, 88, 99, 0], 24),   // 6to4 relay anycast (deprecated)
    ([192, 168, 0, 0], 16),   // private
    ([198, 18, 0, 0], 15),    // benchmarking
    ([198, 51, 100, 0], 24),  // documentation (TEST-NET-2)
    ([203, 0, 113, 0], 24),   // documentation (TEST-NET-3)
    ([224, 0, 0, 0], 4),      // multicast
    ([240, 0, 0, 0], 4),      // reserved, including the broadcast 255.255.255.255
];

fn public_v4(a: Ipv4Addr) -> bool {
    // 192.0.0.9 (PCP anycast) and 192.0.0.10 (TURN anycast) are globally reachable
    if a == Ipv4Addr::new(192, 0, 0, 9) || a == Ipv4Addr::new(192, 0, 0, 10) { return true; }
    !NOT_PUBLIC_V4.iter().any(|(net, bits)| in_v4(a, *net, *bits))
}

/// The IPv4 address carried in the last 32 bits of `a`.
fn last32(a: Ipv6Addr) -> Ipv4Addr {
    let o = a.octets();
    Ipv4Addr::new(o[12], o[13], o[14], o[15])
}

fn public_v6(a: Ipv6Addr) -> bool {
    let s = a.segments();
    // IPv4-mapped (::ffff:0:0/96): the socket reaches that IPv4 address
    if s[..6] == [0, 0, 0, 0, 0, 0xffff] { return public_v4(last32(a)); }
    // NAT64 well-known prefix (64:ff9b::/96): a translator reaches that IPv4 address
    if s[..6] == [0x64, 0xff9b, 0, 0, 0, 0] { return public_v4(last32(a)); }
    // Only global unicast (2000::/3) is public. Outside it: unspecified, loopback, IPv4-compatible
    // (::/96, deprecated), discard (100::/64), local-use NAT64 (64:ff9b:1::/48), unique local
    // (fc00::/7), link-local (fe80::/10), site-local (fec0::/10), SRv6 (5f00::/16) and multicast (ff00::/8).
    if s[0] & 0xe000 != 0x2000 { return false; }
    // Inside it, blocks that are not globally reachable or that hide another address:
    let not_public = s[0] == 0x2001 && s[1] < 0x0200     // IETF protocol assignments (2001::/23), Teredo included
        || s[0] == 0x2001 && s[1] == 0x0db8              // documentation (2001:db8::/32)
        || s[0] == 0x2002                                 // 6to4 (2002::/16): carries an IPv4 address
        || s[0] == 0x3fff && s[1] < 0x1000;               // documentation (3fff::/20)
    !not_public
}

/// The addresses a reqwest client may connect to for `host`, as reqwest's resolver must return them.
pub fn vet_socket_addrs(reach: Reach, addrs: impl IntoIterator<Item = SocketAddr>) -> Vec<SocketAddr> {
    addrs.into_iter().filter(|a| reach.allows(a.ip())).collect()
}

/// A resolver for reqwest that only hands out addresses the reach allows: the client then connects
/// to exactly the addresses that were checked, so a name cannot resolve to something else later.
struct Vetted(Reach);

impl reqwest::dns::Resolve for Vetted {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        let (reach, host) = (self.0, name.as_str().to_string());
        Box::pin(async move {
            let found = tokio::net::lookup_host((host.as_str(), 0)).await?;
            let ok = vet_socket_addrs(reach, found);
            if ok.is_empty() {
                return Err(format!("{host} has no public address").into());
            }
            Ok(Box::new(ok.into_iter()) as reqwest::dns::Addrs)
        })
    }
}

/// An HTTP client that keeps to `reach`: for `PublicOnly`, names resolve through `Vetted`, an
/// address written in a URL must be public, redirects are followed (at most five) only to allowed
/// URLs, and no proxy is used (a proxy would resolve names itself).
pub fn client(reach: Reach, timeout: std::time::Duration, user_agent: &str) -> reqwest::Client {
    let b = reqwest::Client::builder().timeout(timeout).user_agent(user_agent);
    let b = match reach {
        Reach::Any => b.redirect(reqwest::redirect::Policy::limited(5)),
        Reach::PublicOnly => b.no_proxy().dns_resolver(Vetted(reach)).redirect(reqwest::redirect::Policy::custom(move |a| {
            if a.previous().len() >= 5 { a.error("too many redirects") }
            else if !reach.allows_url(a.url()) { a.stop() }
            else { a.follow() }
        })),
    };
    b.build().unwrap()
}

#[cfg(test)]
#[path = "tests/reach.rs"]
mod suite;
