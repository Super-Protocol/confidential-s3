//! What the gateway is willing to dereference an evidence token against.
//!
//! Not a port: stage 4's own addition (SUP-127), closing the fetch half of the surface
//! SUP-123's pre-review found. `evidence_source` is **caller-supplied** — that is ADR-001
//! §2's design, and it is what lets an unmodified S3 SDK carry attestation — so an
//! authenticated caller decides the URL the gateway's own HTTP client dials. Without a
//! guard that is a server-side request forgery primitive with a confidential deployment's
//! network position: cloud metadata at `169.254.169.254`, services on the pod's loopback,
//! anything on the RFC-1918 network the deployment sits in.
//!
//! Two layers, because one is not enough:
//!
//! 1. [`SourceGuard::check`] vets the URL the fetch is about to use — scheme, no embedded
//!    credentials, and the address class of a literal host.
//! 2. [`GuardedResolver`] vets what a *name* resolves to. A host called
//!    `metadata.google.internal`, or any name an attacker points at `169.254.169.254`,
//!    passes step 1 untouched; the address it answers with is the only thing that says
//!    where the packet goes. Enforcing at resolution rather than after a lookup of our
//!    own also closes the window where the two disagree — this resolver's answer is the
//!    answer the connection is made with.
//!
//! A refusal is a `GatewayError::Auth`, which is the same fetch-failure channel an
//! unreachable evidence service already used: reported on the identity, fatal only where
//! ADR-001 §8 says so (the account is confined), never a 500.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;

use reqwest::dns::{Addrs, Name, Resolve, Resolving};
use reqwest::Url;

use gateway_core::GatewayError;

/// What an allowlist entry names.
///
/// An address is kept **parsed**, and a domain is put through the same URL parser the
/// host it will be compared against came out of. One host has many spellings and the
/// parser picks one: `2606:4700:0:0:0:0:0:1111` and `[2606:4700::1111]`, `0x7f.1` and
/// `127.0.0.1`, `EVIDENCE.Example` and `evidence.example` are each one destination, and
/// comparing the two spellings as text says otherwise. Such a failure is closed rather
/// than open — the entry simply never matches, so the allowlist refuses everyone — which
/// makes it a config footgun rather than a hole, and worth removing all the same.
#[derive(Debug, Clone, PartialEq, Eq)]
enum NamedHost {
    Address(IpAddr),
    /// Lowercased, and compared case-insensitively: DNS names are not case-sensitive.
    Domain(String),
}

/// A host an operator has named, optionally pinned to one port.
#[derive(Debug, Clone, PartialEq, Eq)]
struct AllowedHost {
    host: NamedHost,
    /// `None` matches any port.
    port: Option<u16>,
}

impl AllowedHost {
    fn parse(entry: &str) -> Result<Self, GatewayError> {
        let entry = entry.trim();
        if entry.is_empty() {
            return Err(bad_config("an empty entry"));
        }
        // A pasted URL is the mistake to expect here, and it would otherwise become a
        // host nothing ever matches — an allowlist that silently refuses everything.
        if entry.contains("://") || entry.contains('/') {
            return Err(bad_config(format!(
                "{entry:?} looks like a URL; entries are `host` or `host:port`"
            )));
        }

        let (host, port) = split_host_port(entry)?;
        if host.is_empty() {
            return Err(bad_config(format!("{entry:?} names no host")));
        }
        let host = match host.parse::<IpAddr>() {
            Ok(address) => NamedHost::Address(address),
            // Not an address as written — but several spellings of an IPv4 address are
            // not (`0x7f.1`, `010.0.0.5`, `2130706433`), and the URL parser folds every
            // one of them into the dotted-quad a URL's host arrives as. Putting the
            // entry through that same parser is what makes the two comparable; it also
            // lowercases and punycodes a domain, and rejects an entry that is not a
            // usable host at all rather than storing one nothing ever matches.
            Err(_) => match canonical_host(host)? {
                CanonicalHost::Address(address) => NamedHost::Address(address),
                CanonicalHost::Domain(domain) => NamedHost::Domain(domain),
            },
        };
        Ok(Self { host, port })
    }

    /// Does this entry admit `host` on `port`? `host` is unbracketed, as
    /// [`SourceGuard::check`] hands it over.
    fn admits(&self, host: &str, port: Option<u16>) -> bool {
        self.matches_host(host) && (self.port.is_none() || self.port == port)
    }

    /// The host half of [`Self::admits`], also used to decide whether the operator named
    /// a host that a resolver's answer should not be second-guessed for.
    fn matches_host(&self, host: &str) -> bool {
        match &self.host {
            NamedHost::Address(address) => host.parse::<IpAddr>().is_ok_and(|h| h == *address),
            NamedHost::Domain(domain) => domain.eq_ignore_ascii_case(host),
        }
    }
}

/// A host entry as the URL parser settles it.
enum CanonicalHost {
    Address(IpAddr),
    Domain(String),
}

/// Normalize an allowlist host through the parser that produced the host it will be
/// compared against.
///
/// The entry is a bare host, so it is parsed as the authority of a URL with nothing else
/// in it; anything that survives with a path, query, port or userinfo attached was not a
/// bare host, and saying so is better than storing whatever the parser made of it.
fn canonical_host(host: &str) -> Result<CanonicalHost, GatewayError> {
    let url = Url::parse(&format!("https://{host}/"))
        .map_err(|e| bad_config(format!("{host:?} is not a usable host ({e})")))?;

    if !url.username().is_empty()
        || url.password().is_some()
        || url.port().is_some()
        || url.path() != "/"
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return Err(bad_config(format!(
            "{host:?} is not a bare host; entries are `host` or `host:port`"
        )));
    }

    let Some(canonical) = url.host_str() else {
        return Err(bad_config(format!("{host:?} names no host")));
    };
    // `host_str` brackets an IPv6 literal, as it does everywhere else.
    let canonical = canonical
        .strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(canonical);

    Ok(match canonical.parse::<IpAddr>() {
        Ok(address) => CanonicalHost::Address(address),
        Err(_) => CanonicalHost::Domain(canonical.to_ascii_lowercase()),
    })
}

/// Split `host`, `host:port`, `[v6]` or `[v6]:port`.
fn split_host_port(entry: &str) -> Result<(&str, Option<u16>), GatewayError> {
    if let Some(rest) = entry.strip_prefix('[') {
        let (host, after) = rest
            .split_once(']')
            .ok_or_else(|| bad_config(format!("{entry:?} has an unclosed `[`")))?;
        host.parse::<Ipv6Addr>()
            .map_err(|_| bad_config(format!("{host:?} is not an IPv6 address")))?;
        let port = match after {
            "" => None,
            _ => Some(parse_port(after.strip_prefix(':').ok_or_else(|| {
                bad_config(format!("{entry:?} has trailing junk"))
            })?)?),
        };
        return Ok((host, port));
    }

    match entry.rsplit_once(':') {
        // A bare IPv6 address is full of colons, and its last group looks like a port.
        // Brackets are how a port is expressed; without them the whole thing is the host
        // — and it has to be a real address, or it would fall through to being read as a
        // domain name that nothing ever matches.
        Some((host, _)) if host.contains(':') => {
            entry.parse::<Ipv6Addr>().map_err(|_| {
                bad_config(format!(
                    "{entry:?} is not an IPv6 address; bracket it as `[addr]:port` to pin a port"
                ))
            })?;
            Ok((entry, None))
        }
        Some((host, port)) => Ok((host, Some(parse_port(port)?))),
        None => Ok((entry, None)),
    }
}

fn parse_port(text: &str) -> Result<u16, GatewayError> {
    text.parse::<u16>()
        .map_err(|_| bad_config(format!("{text:?} is not a port")))
}

/// What an evidence source is allowed to be, for this deployment.
///
/// [`SourceGuard::strict`] is the default posture and the one a deployment runs: HTTPS
/// only, and no source that resolves into the deployment's own network. The relaxations
/// exist because the end-to-end suites run a stand-in evidence service on loopback over
/// plain HTTP, and because an operator may have a real evidence service on an internal
/// address and is entitled to say so.
#[derive(Debug, Clone)]
pub struct SourceGuard {
    allow_http: bool,
    allow_private_addresses: bool,
    /// Empty means "any host, subject to the address check". Non-empty is the strict
    /// mode: only these, and being named here is itself the operator's decision that the
    /// address class is fine.
    allowed_hosts: Vec<AllowedHost>,
}

impl Default for SourceGuard {
    fn default() -> Self {
        Self::strict()
    }
}

impl SourceGuard {
    /// HTTPS only, no private or loopback destinations, any public host.
    pub fn strict() -> Self {
        Self {
            allow_http: false,
            allow_private_addresses: false,
            allowed_hosts: Vec::new(),
        }
    }

    /// Permit `http://` sources. For the test suites and local development: the evidence
    /// document decides whether a caller is admitted, and over plain HTTP anyone on the
    /// path can write it.
    pub fn allow_http(mut self, allow: bool) -> Self {
        self.allow_http = allow;
        self
    }

    /// Permit a source that resolves to a loopback, link-local, private or otherwise
    /// non-public address. This is the SSRF guard itself; turning it off is only sensible
    /// in a test harness, where the evidence service is on loopback by design.
    pub fn allow_private_addresses(mut self, allow: bool) -> Self {
        self.allow_private_addresses = allow;
        self
    }

    /// Restrict sources to an explicit set of `host` / `host:port` entries.
    ///
    /// The stricter alternative SUP-127 weighed: with one of these set, a caller cannot
    /// name any endpoint the operator did not. An entry also *overrides* the address
    /// check — naming `10.0.0.5:8080` is how an operator says their evidence service
    /// really is on the internal network.
    pub fn with_allowed_hosts<S: AsRef<str>>(mut self, hosts: &[S]) -> Result<Self, GatewayError> {
        self.allowed_hosts = hosts
            .iter()
            .map(|entry| AllowedHost::parse(entry.as_ref()))
            .collect::<Result<_, _>>()?;
        Ok(self)
    }

    /// Vet a fully built evidence URL — token already substituted, because a `{token}`
    /// placeholder can sit in the host (`https://{token}.evidence.example/`) and then the
    /// caller's token is what decides where the request goes.
    ///
    /// Returns the parsed URL so the fetch uses exactly what was checked.
    pub fn check(&self, url: &str) -> Result<Url, GatewayError> {
        let parsed =
            Url::parse(url).map_err(|e| refused(format!("{url:?} is not a valid URL ({e})")))?;

        if !(parsed.scheme() == "https" || (self.allow_http && parsed.scheme() == "http")) {
            return Err(refused(format!(
                "scheme {:?} is not allowed{}",
                parsed.scheme(),
                if self.allow_http {
                    " (http and https are)"
                } else {
                    " (https only)"
                }
            )));
        }

        // `https://evidence.example@169.254.169.254/` has host `169.254.169.254`. Anyone
        // reading it — or an allowlist compared by eye — sees the other one.
        if !parsed.username().is_empty() || parsed.password().is_some() {
            return Err(refused(
                "an evidence source must not carry credentials in its URL",
            ));
        }

        let Some(host) = parsed.host_str() else {
            return Err(refused(format!("{url:?} names no host")));
        };
        // `host_str` brackets an IPv6 literal; the allowlist and the parse below want the
        // address itself. The URL parser has already lowercased the host and normalized
        // any of the integer spellings of an IPv4 address (`2130706433`, `0x7f.1`).
        let host = host
            .strip_prefix('[')
            .and_then(|h| h.strip_suffix(']'))
            .unwrap_or(host);

        if !self.allowed_hosts.is_empty() {
            let port = parsed.port_or_known_default();
            if !self
                .allowed_hosts
                .iter()
                .any(|allowed| allowed.admits(host, port))
            {
                return Err(refused(format!(
                    "{host} is not in this deployment's evidence.allowed_hosts"
                )));
            }
            return Ok(parsed);
        }

        // A literal host never reaches a resolver — the connector dials it directly — so
        // this is the only place it is classified.
        if let Ok(ip) = host.parse::<IpAddr>() {
            self.admit_address(host, ip)?;
        }

        Ok(parsed)
    }

    /// Was this host named by the operator? Such a host skips the address check, in
    /// [`Self::check`] and here alike.
    fn is_named(&self, host: &str) -> bool {
        self.allowed_hosts
            .iter()
            .any(|allowed| allowed.matches_host(host))
    }

    fn admit_address(&self, host: &str, ip: IpAddr) -> Result<(), GatewayError> {
        if self.allow_private_addresses {
            return Ok(());
        }
        let Some(class) = refused_class(ip) else {
            return Ok(());
        };
        // A literal host is the address; a name is worth reporting with what it answered.
        Err(refused(if host == ip.to_string() {
            format!("{ip} is a {class} address")
        } else {
            format!("{host} resolves to {ip}, which is a {class} address")
        }))
    }

    /// Vet what a name answered with, before anything connects to it.
    ///
    /// One refused address refuses the **whole name**, rather than being filtered out of
    /// the list: a name that answers with a public address and a private one is the
    /// bypass, not a host that happens to be dual-homed.
    fn admit_resolution(&self, host: &str, addrs: &[SocketAddr]) -> Result<(), GatewayError> {
        if self.is_named(host) || self.allow_private_addresses {
            return Ok(());
        }
        if addrs.is_empty() {
            return Err(refused(format!("{host} resolved to no addresses")));
        }
        for addr in addrs {
            self.admit_address(host, addr.ip())?;
        }
        Ok(())
    }
}

/// The address classes an evidence source may not resolve to, and the name of each.
///
/// Deliberately a denylist of everything that is not ordinary public unicast, rather than
/// "is it RFC 1918": the address that matters most here is `169.254.169.254`, which is
/// neither private nor loopback.
pub fn refused_class(ip: IpAddr) -> Option<&'static str> {
    match ip {
        IpAddr::V4(v4) => refused_class_v4(v4),
        IpAddr::V6(v6) => refused_class_v6(v6),
    }
}

fn refused_class_v4(ip: Ipv4Addr) -> Option<&'static str> {
    let [a, b, _, _] = ip.octets();
    if ip.is_unspecified() {
        // `0.0.0.0` connects to the local host on Linux.
        return Some("unspecified");
    }
    if ip.is_loopback() {
        return Some("loopback");
    }
    if ip.is_link_local() {
        // 169.254.0.0/16 — the cloud instance metadata services live here.
        return Some("link-local");
    }
    if ip.is_private() {
        return Some("private");
    }
    if a == 0 {
        return Some("this-network");
    }
    if a == 100 && (64..128).contains(&b) {
        // RFC 6598 carrier-grade NAT space, routed inside many hosting networks.
        return Some("shared address space");
    }
    if a == 198 && (b == 18 || b == 19) {
        return Some("benchmarking");
    }
    if ip.is_broadcast() {
        return Some("broadcast");
    }
    if ip.is_multicast() {
        return Some("multicast");
    }
    if a >= 240 {
        return Some("reserved");
    }
    None
}

fn refused_class_v6(ip: Ipv6Addr) -> Option<&'static str> {
    let segments = ip.segments();

    if ip.is_unspecified() {
        return Some("unspecified");
    }
    if ip.is_loopback() {
        return Some("loopback");
    }
    // An IPv4 address wearing an IPv6 coat: `::ffff:169.254.169.254` reaches the very same
    // metadata service, so what decides is the address the packet will actually carry.
    if let Some(v4) = ip.to_ipv4_mapped() {
        return refused_class_v4(v4);
    }
    // 64:ff9b::/96 — the well-known NAT64 prefix. The last 32 bits are the IPv4
    // destination a translator dials on our behalf.
    if segments[..6] == [0x0064, 0xff9b, 0, 0, 0, 0] {
        return refused_class_v4(embedded_v4(segments[6], segments[7]));
    }
    // `::a.b.c.d`, the deprecated IPv4-compatible form. Nothing legitimate uses it, and
    // stacks differ on what they do with it.
    if segments[..6] == [0, 0, 0, 0, 0, 0] {
        return Some("IPv4-compatible");
    }
    if segments[0] & 0xffc0 == 0xfe80 {
        // fe80::/10 — link-local unicast.
        return Some("link-local");
    }
    if segments[0] & 0xffc0 == 0xfec0 {
        // fec0::/10 — deprecated site-local, but stacks still route it.
        return Some("site-local");
    }
    if segments[0] & 0xfe00 == 0xfc00 {
        // fc00::/7 — unique local, the IPv6 answer to RFC 1918.
        return Some("unique-local");
    }
    if ip.is_multicast() {
        return Some("multicast");
    }
    None
}

fn embedded_v4(high: u16, low: u16) -> Ipv4Addr {
    Ipv4Addr::new(
        (high >> 8) as u8,
        (high & 0xff) as u8,
        (low >> 8) as u8,
        (low & 0xff) as u8,
    )
}

/// The DNS resolver [`HttpEvidenceClient`](super::client::HttpEvidenceClient) hands to
/// `reqwest`, so that the addresses the guard admits are the addresses the connection is
/// made with.
pub(crate) struct GuardedResolver {
    guard: SourceGuard,
}

impl GuardedResolver {
    pub(crate) fn new(guard: SourceGuard) -> Self {
        Self { guard }
    }
}

impl Resolve for GuardedResolver {
    fn resolve(&self, name: Name) -> Resolving {
        let guard = self.guard.clone();
        let host = name.as_str().to_owned();
        Box::pin(async move {
            // Port 0: reqwest replaces it with the port the URL asked for.
            let addrs: Vec<SocketAddr> = tokio::net::lookup_host((host.as_str(), 0))
                .await
                .map_err(|e| refused(format!("{host} could not be resolved ({e})")))?
                .collect();
            guard.admit_resolution(&host, &addrs)?;
            Ok(Box::new(addrs.into_iter()) as Addrs)
        })
    }
}

/// Build the resolver as `reqwest::ClientBuilder::dns_resolver` wants it.
pub(crate) fn guarded_resolver(guard: SourceGuard) -> Arc<GuardedResolver> {
    Arc::new(GuardedResolver::new(guard))
}

fn refused(reason: impl std::fmt::Display) -> GatewayError {
    GatewayError::Auth(format!("evidence source refused: {reason}"))
}

fn bad_config(reason: impl std::fmt::Display) -> GatewayError {
    GatewayError::Config(format!("evidence.allowed_hosts: {reason}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(text: &str) -> IpAddr {
        text.parse().expect("a test address")
    }

    /// The targets this issue exists for. Each is a real thing an authenticated caller
    /// would point the gateway at.
    #[test]
    fn the_refused_targets() {
        for (address, class) in [
            ("169.254.169.254", "link-local"), // AWS/GCP/Azure instance metadata
            ("127.0.0.1", "loopback"),
            ("127.1.2.3", "loopback"),
            ("0.0.0.0", "unspecified"),
            ("10.1.2.3", "private"),
            ("172.16.0.1", "private"),
            ("172.31.255.254", "private"),
            ("192.168.1.1", "private"),
            ("100.64.0.1", "shared address space"),
            ("198.18.0.1", "benchmarking"),
            ("224.0.0.1", "multicast"),
            ("255.255.255.255", "broadcast"),
            ("240.0.0.1", "reserved"),
            ("::1", "loopback"),
            ("::", "unspecified"),
            ("fe80::1", "link-local"),
            ("fd00::1", "unique-local"),
            ("fec0::1", "site-local"),
            ("ff02::1", "multicast"),
            // The same metadata service, reached through IPv6 spellings of its address.
            ("::ffff:169.254.169.254", "link-local"),
            ("64:ff9b::169.254.169.254", "link-local"),
            ("::ffff:127.0.0.1", "loopback"),
            ("::10.1.2.3", "IPv4-compatible"),
        ] {
            assert_eq!(
                refused_class(ip(address)),
                Some(class),
                "{address} should be refused as {class}"
            );
        }
    }

    #[test]
    fn ordinary_public_addresses_are_not_refused() {
        for address in [
            "8.8.8.8",
            "1.1.1.1",
            "172.32.0.1", // just past RFC 1918's 172.16/12
            "172.15.255.255",
            "100.63.255.255",  // just below the shared-address block
            "100.128.0.1",     // just above it
            "198.20.0.1",      // just past the benchmarking block
            "223.255.255.255", // just below multicast
            "2606:4700::1111",
            "::ffff:8.8.8.8", // mapped, but what it reaches is public
            "64:ff9b::8.8.8.8",
        ] {
            assert_eq!(
                refused_class(ip(address)),
                None,
                "{address} should be allowed"
            );
        }
    }

    #[test]
    fn a_strict_guard_takes_an_ordinary_https_source() {
        let url = SourceGuard::strict()
            .check("https://evidence.example/v1/evidence/abc")
            .expect("a public https source");
        assert_eq!(url.host_str(), Some("evidence.example"));
    }

    #[test]
    fn a_strict_guard_refuses_http() {
        let refused = SourceGuard::strict()
            .check("http://evidence.example/v1/evidence/abc")
            .expect_err("http is not allowed by default");
        assert!(matches!(refused, GatewayError::Auth(_)), "{refused:?}");
        assert!(refused.to_string().contains("https only"), "{refused}");
    }

    #[test]
    fn allow_http_takes_http_and_still_refuses_other_schemes() {
        let guard = SourceGuard::strict().allow_http(true);
        assert!(guard.check("http://evidence.example/e/abc").is_ok());
        for url in [
            "file:///etc/passwd",
            "ftp://evidence.example/e/abc",
            "gopher://evidence.example:70/e",
        ] {
            assert!(guard.check(url).is_err(), "{url} should be refused");
        }
    }

    #[test]
    fn a_literal_metadata_address_is_refused_before_anything_is_dialled() {
        let refused = SourceGuard::strict()
            .allow_http(true)
            .check("http://169.254.169.254/latest/meta-data/iam/security-credentials/")
            .expect_err("the metadata service");
        assert!(refused.to_string().contains("link-local"), "{refused}");
    }

    #[test]
    fn the_integer_spellings_of_a_loopback_address_are_refused_too() {
        // The URL parser normalizes these, which is exactly why the check reads the
        // parsed host rather than the string it was handed.
        let guard = SourceGuard::strict().allow_http(true);
        for url in [
            "http://127.0.0.1/e",
            "http://2130706433/e",
            "http://0x7f.0x0.0x0.0x1/e",
            "http://0177.0.0.1/e",
            "http://[::ffff:127.0.0.1]/e",
        ] {
            let refused = guard.check(url).expect_err(url);
            assert!(refused.to_string().contains("loopback"), "{url}: {refused}");
        }
    }

    #[test]
    fn a_url_carrying_credentials_is_refused_whatever_its_host() {
        // The trick this closes: the host is `169.254.169.254`, and the part that reads
        // like one is a username.
        let refused = SourceGuard::strict()
            .check("https://evidence.example@169.254.169.254/latest/meta-data/")
            .expect_err("userinfo");
        assert!(refused.to_string().contains("credentials"), "{refused}");
    }

    #[test]
    fn an_allowlist_refuses_every_host_it_does_not_name() {
        let guard = SourceGuard::strict()
            .with_allowed_hosts(&["evidence.example", "other.example:8443"])
            .expect("a valid allowlist");

        assert!(guard.check("https://evidence.example/e/abc").is_ok());
        assert!(guard.check("https://evidence.example:9443/e/abc").is_ok());
        assert!(guard.check("https://other.example:8443/e/abc").is_ok());
        // Named with a port: another port on the same host is a different endpoint.
        assert!(guard.check("https://other.example/e/abc").is_err());
        assert!(guard
            .check("https://evidence.example.evil.test/e/abc")
            .is_err());
        assert!(guard.check("https://evil.test/e/abc").is_err());
    }

    #[test]
    fn an_allowlisted_host_may_be_on_an_internal_address() {
        // Naming it is the operator saying so. Without the entry the same URL is refused.
        let guard = SourceGuard::strict()
            .allow_http(true)
            .with_allowed_hosts(&["10.0.0.5:8080"])
            .expect("a valid allowlist");

        assert!(guard.check("http://10.0.0.5:8080/e/abc").is_ok());
        assert!(guard.check("http://10.0.0.5:9090/e/abc").is_err());
        assert!(guard.check("http://10.0.0.6:8080/e/abc").is_err());
    }

    #[test]
    fn an_allowlist_entry_is_a_host_not_a_url() {
        for entry in ["https://evidence.example", "evidence.example/v1", "", "   "] {
            let rejected = SourceGuard::strict()
                .with_allowed_hosts(&[entry])
                .expect_err(entry);
            assert!(matches!(rejected, GatewayError::Config(_)), "{rejected:?}");
        }
    }

    #[test]
    fn a_bracketed_ipv6_entry_pins_its_port_and_a_bare_one_does_not() {
        let guard = SourceGuard::strict()
            .with_allowed_hosts(&["[2606:4700::1111]:8443", "2606:4700::2222"])
            .expect("valid ipv6 entries");

        assert!(guard.check("https://[2606:4700::1111]:8443/e").is_ok());
        assert!(guard.check("https://[2606:4700::1111]/e").is_err());
        assert!(guard.check("https://[2606:4700::2222]:9999/e").is_ok());
    }

    #[test]
    fn an_allowlisted_address_matches_however_either_side_spells_it() {
        // An entry is compared as an address, not as text. The URL parser canonicalizes
        // the host it produces, so a config written the long way round would otherwise
        // match nothing at all — fail-closed, but a config footgun.
        let guard = SourceGuard::strict()
            .with_allowed_hosts(&[
                "2606:4700:0:0:0:0:0:1111",
                "[2606:4700:0:0:0:0:0:2222]:8443",
                "evidence.internal",
            ])
            .expect("valid entries, written uncompressed");

        assert!(guard.check("https://[2606:4700::1111]/e").is_ok());
        assert!(guard.check("https://[2606:4700::2222]:8443/e").is_ok());
        // And the other direction, since the parser is what settles the URL's spelling.
        assert!(guard.check("https://[2606:4700:0:0:0:0:0:1111]/e").is_ok());
        assert!(guard.check("https://[2606:4700::3333]/e").is_err());

        // The resolver side reads the same entries.
        assert!(guard.is_named("2606:4700::1111"));
        assert!(guard.is_named("EVIDENCE.INTERNAL"));
        assert!(!guard.is_named("2606:4700::3333"));
    }

    #[test]
    fn an_allowlist_entry_is_normalized_the_way_a_url_host_is() {
        // The IPv6 case above, in the spellings the URL parser folds for IPv4 and for a
        // domain. `0x7f.1` and `2130706434` are addresses a URL arrives as `127.0.0.1`
        // and `127.0.0.2`; an entry left as written would be read as a domain name that
        // no host ever matches, and an allowlist that matches nothing refuses everyone.
        let guard = SourceGuard::strict()
            .with_allowed_hosts(&["0x7f.1", "2130706434:8443", "EVIDENCE.Example"])
            .expect("valid entries, written the long way round");

        assert!(guard.check("https://127.0.0.1/e").is_ok());
        assert!(guard.check("https://0x7f.1/e").is_ok());
        assert!(guard.check("https://127.0.0.2:8443/e").is_ok());
        // Still the entry's own port, and still no other address.
        assert!(guard.check("https://127.0.0.2/e").is_err());
        assert!(guard.check("https://127.0.0.3/e").is_err());

        // A domain is folded the same way, in both directions.
        assert!(guard.check("https://evidence.example/e").is_ok());
        assert!(guard.check("https://Evidence.EXAMPLE/e").is_ok());
        assert!(guard.is_named("evidence.example"));
    }

    #[test]
    fn an_allowlist_entry_that_is_not_a_bare_host_is_a_config_error() {
        // Each of these parses as *something*, and storing whatever the parser made of
        // it would be an entry that quietly means a different endpoint than it reads as.
        for entry in [
            "user@evidence.example",
            "evidence.example?v=1",
            "evidence.example#frag",
            "evidence example",
        ] {
            let rejected = SourceGuard::strict()
                .with_allowed_hosts(&[entry])
                .expect_err(entry);
            assert!(matches!(rejected, GatewayError::Config(_)), "{rejected:?}");
        }
    }

    #[test]
    fn a_colon_shaped_entry_that_is_not_an_address_is_a_config_error() {
        // Otherwise it becomes a domain name with colons in it, which no host ever
        // matches: an allowlist that refuses every caller and looks fine in the file.
        for entry in ["fe80::zz", "not:an:address", "2606:4700::gggg"] {
            let rejected = SourceGuard::strict()
                .with_allowed_hosts(&[entry])
                .expect_err(entry);
            assert!(matches!(rejected, GatewayError::Config(_)), "{rejected:?}");
        }
    }

    #[test]
    fn allow_private_addresses_relaxes_the_address_check_and_nothing_else() {
        let guard = SourceGuard::strict()
            .allow_http(true)
            .allow_private_addresses(true);

        assert!(guard.check("http://127.0.0.1:9000/e/abc").is_ok());
        assert!(guard.check("http://169.254.169.254/e/abc").is_ok());
        // Still not a licence to use any scheme, or to hide the host behind userinfo.
        assert!(guard.check("file:///etc/passwd").is_err());
        assert!(guard.check("http://user@127.0.0.1/e").is_err());
    }

    #[test]
    fn a_name_that_answers_with_a_private_address_is_refused_whole() {
        let guard = SourceGuard::strict();
        let addrs = |list: &[&str]| -> Vec<SocketAddr> {
            list.iter().map(|a| SocketAddr::new(ip(a), 443)).collect()
        };

        assert!(guard
            .admit_resolution("evidence.example", &addrs(&["93.184.216.34"]))
            .is_ok());

        // The bypass: one public record to satisfy a filter that looks at the first
        // answer, one that actually goes somewhere internal.
        let refused = guard
            .admit_resolution(
                "rebind.evil.test",
                &addrs(&["93.184.216.34", "169.254.169.254"]),
            )
            .expect_err("a mixed answer");
        assert!(refused.to_string().contains("link-local"), "{refused}");

        assert!(guard.admit_resolution("nowhere.test", &[]).is_err());
    }

    #[test]
    fn a_named_host_is_admitted_whatever_it_resolves_to() {
        let guard = SourceGuard::strict()
            .with_allowed_hosts(&["evidence.internal"])
            .expect("a valid allowlist");

        assert!(guard
            .admit_resolution("evidence.internal", &[SocketAddr::new(ip("10.0.0.5"), 443)])
            .is_ok());
        assert!(guard
            .admit_resolution("other.internal", &[SocketAddr::new(ip("10.0.0.5"), 443)])
            .is_err());
    }
}
