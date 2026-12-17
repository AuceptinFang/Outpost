//! Reports accept only IPv4 targets. The database still uses 16-byte addresses
//! so historical reports, including their original targets, remain readable.
use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use std::{
    fmt,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
};

/// IPv4 in mapped form: `::ffff:0:0/96`.
const MAPPED: Range = Range::block(0xffff << 32, 96);

/// IPv4 ranges that are never targets because the internet does not route
/// them: this network, private, carrier-grade NAT (also Tailscale), loopback,
/// link-local, IETF protocol assignments, benchmarking (also proxy fake-IP),
/// multicast and reserved. Documentation ranges stay allowed as examples.
const BLOCKED_V4: [(u32, u8); 11] = [
    (0x0000_0000, 8),
    (0x0a00_0000, 8),
    (0x6440_0000, 10),
    (0x7f00_0000, 8),
    (0xa9fe_0000, 16),
    (0xac10_0000, 12),
    (0xc000_0000, 24),
    (0xc0a8_0000, 16),
    (0xc612_0000, 15),
    (0xe000_0000, 4),
    (0xf000_0000, 4),
];

/// A block of addresses in the shared 128-bit space.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Range {
    first: u128,
    prefix: u8,
}

impl Range {
    /// Every address in the shared space.
    pub const ALL: Self = Self::block(0, 0);

    const fn block(first: u128, prefix: u8) -> Self {
        Self { first, prefix }
    }

    pub fn new(net: IpNet) -> Self {
        match net.trunc() {
            IpNet::V4(net) => Self::block(
                MAPPED.first | u128::from(u32::from(net.network())),
                net.prefix_len() + 96,
            ),
            IpNet::V6(net) => Self::block(u128::from(net.network()), net.prefix_len()),
        }
    }

    /// The block holding exactly one address.
    pub fn host(ip: IpAddr) -> Self {
        Self::block(encode(ip), 128)
    }

    /// Rebuild a stored block, or `None` for a malformed row.
    pub fn from_bytes(first: &[u8], prefix: u8) -> Option<Self> {
        let first = u128::from_be_bytes(first.try_into().ok()?);
        (prefix <= 128 && first & !mask(prefix) == 0).then_some(Self::block(first, prefix))
    }

    pub fn first(&self) -> u128 {
        self.first
    }

    pub fn last(&self) -> u128 {
        self.first | !mask(self.prefix)
    }

    /// Prefix length in the shared space: an IPv4 /24 is 120.
    pub fn prefix(&self) -> u8 {
        self.prefix
    }

    pub fn first_bytes(&self) -> [u8; 16] {
        self.first.to_be_bytes()
    }

    pub fn last_bytes(&self) -> [u8; 16] {
        self.last().to_be_bytes()
    }

    pub fn is_v4(&self) -> bool {
        MAPPED.contains(self)
    }

    pub fn contains(&self, other: &Self) -> bool {
        self.first <= other.first && other.last() <= self.last()
    }

    fn overlaps(&self, other: &Self) -> bool {
        self.first <= other.last() && other.first <= self.last()
    }

    /// The two blocks one bit longer, or `None` for a single address.
    pub fn halves(&self) -> Option<(Self, Self)> {
        (self.prefix < 128).then(|| {
            let prefix = self.prefix + 1;
            let upper = self.first | 1 << (128 - u32::from(prefix));
            (Self::block(self.first, prefix), Self::block(upper, prefix))
        })
    }

    /// The block in its own family, as people write it.
    pub fn net(&self) -> IpNet {
        if self.is_v4() {
            // The mapped prefix puts the address in the low 32 bits.
            let addr = Ipv4Addr::from(self.first as u32);
            IpNet::V4(Ipv4Net::new(addr, self.prefix - 96).expect("prefix is at most 32"))
        } else {
            IpNet::V6(Ipv6Net::new(Ipv6Addr::from(self.first), self.prefix).expect("valid prefix"))
        }
    }

    /// Return non-overlapping blocks covering every address in `self` except `host`.
    pub fn exclude_host(&self, host: IpAddr) -> Vec<Self> {
        let target = Self::host(host);
        if !self.contains(&target) {
            return vec![*self];
        }
        let mut out = Vec::new();
        let mut current = *self;
        while let Some((lower, upper)) = current.halves() {
            if lower.contains(&target) {
                out.push(upper);
                current = lower;
            } else {
                out.push(lower);
                current = upper;
            }
        }
        out.sort_unstable();
        out
    }
}

impl fmt::Display for Range {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.net().fmt(f)
    }
}

const fn mask(prefix: u8) -> u128 {
    if prefix == 0 {
        0
    } else {
        u128::MAX << (128 - prefix as u32)
    }
}

/// Encode an address in the shared space. A mapped IPv6 address counts as IPv4.
pub fn encode(ip: IpAddr) -> u128 {
    match ip.to_canonical() {
        IpAddr::V4(ip) => MAPPED.first | u128::from(u32::from(ip)),
        IpAddr::V6(ip) => u128::from(ip),
    }
}

/// Only public IPv4 ranges can be authorized.
pub fn is_public(range: &Range) -> bool {
    range.is_v4()
        && !BLOCKED_V4.iter().any(|&(network, prefix)| {
            let blocked = Ipv4Net::new(network.into(), prefix).expect("valid constant");
            range.overlaps(&Range::new(IpNet::V4(blocked)))
        })
}

/// One entry of a report: an address block, or a host name resolved when the
/// report is submitted.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Target {
    Block(Range),
    Host(String),
}

/// Validate the submission format. This does not authorize network access.
pub fn parse_targets(input: &str) -> Result<Vec<Target>, &'static str> {
    let mut targets = input
        .split(',')
        .map(|entry| parse_target(entry.trim()))
        .collect::<Result<Vec<_>, _>>()?;
    targets.sort_unstable();
    targets.dedup();
    Ok(targets)
}

fn parse_target(entry: &str) -> Result<Target, &'static str> {
    let net = match (entry.parse::<IpNet>(), entry.parse::<IpAddr>()) {
        (Ok(net), _) => net,
        (_, Ok(ip)) => IpNet::from(ip),
        _ => return host_name(entry).map(Target::Host),
    };
    // Check the input family before converting IPv4 to its mapped storage form.
    let IpNet::V4(net) = net else {
        return Err("报备不支持 IPv6");
    };
    if net.addr() != net.network() {
        return Err("网段必须使用网络起始地址");
    }
    if net.prefix_len() < 24 {
        return Err("IPv4 网段最大为 /24");
    }
    let range = Range::new(IpNet::V4(net));
    if !is_public(&range) {
        return Err("不接受私网或本地保留地址");
    }
    Ok(Target::Block(range))
}

/// An ASCII DNS name of at least two labels whose last label is not numeric.
fn host_name(entry: &str) -> Result<String, &'static str> {
    let name = entry
        .strip_suffix('.')
        .unwrap_or(entry)
        .to_ascii_lowercase();
    let labels: Vec<_> = name.split('.').collect();
    let valid = name.len() <= 253
        && labels.len() >= 2
        && labels.iter().all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || c == b'-')
        })
        && labels
            .last()
            .is_some_and(|tld| tld.bytes().any(|c| c.is_ascii_alphabetic()));
    if valid {
        Ok(name)
    } else {
        Err("需要公网 IPv4 网段、地址或域名")
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostError {
    Unresolved,
    NotPublic,
}

/// Ignore AAAA answers. Require at least one A answer and reject the whole
/// name if any IPv4 address is non-public.
pub fn resolved(addresses: impl IntoIterator<Item = IpAddr>) -> Result<Vec<Range>, HostError> {
    let mut blocks: Vec<_> = addresses
        .into_iter()
        .filter(IpAddr::is_ipv4)
        .map(Range::host)
        .collect();
    blocks.sort_unstable();
    blocks.dedup();
    if blocks.is_empty() {
        return Err(HostError::Unresolved);
    }
    if !blocks.iter().all(is_public) {
        return Err(HostError::NotPublic);
    }
    Ok(blocks)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn block(s: &str) -> Range {
        match parse_targets(s).unwrap().as_slice() {
            [Target::Block(range)] => *range,
            other => panic!("{s}: {other:?}"),
        }
    }

    #[test]
    fn validates_every_item() {
        for invalid in [
            "",
            "10.1.2.3/32",
            "172.21.0.0/24",
            "192.168.1.0/24",
            "192.0.2.0/23",
            "192.0.2.1/24",
            "192.0.2.0/24,",
            "192.0.2.0/24,127.0.0.1/32",
            "::1/128",
            "::/128",
            "fe80::/64",
            "fd00::/64",
            "ff02::1",
            "::ffff:10.0.0.1",
            "::ffff:192.0.2.1",
            "::ffff:192.0.2.0/120",
            "2001:db8::1",
            "2001:db8::/64",
            "2001:db8::1/128",
            "192.0.2.1,2001:db8::1",
            "64:ff9b::a00:1",
            "2002:a00:1::/64",
            "2001:0:a00::1",
            "100.64.0.0/24",
            "100.127.255.0/24",
            "100.120.87.76",
            "198.18.0.0/24",
            "198.19.255.255",
            "192.0.0.0/24",
            "2001:2::/64",
            "2001:2:0:ffff::1",
            "2001:db8::/63",
            "2001:db8::1/64",
            "localhost",
            "-bad.example.com",
            "*.example.com",
            "192.0.2",
            "例子.cn",
        ] {
            assert!(parse_targets(invalid).is_err(), "{invalid}");
        }
        assert_eq!(
            parse_targets("192.0.2.0/24, 192.0.2.1/32,192.0.2.1")
                .unwrap()
                .len(),
            2
        );
        // The neighbours of each blocked range are public.
        assert_eq!(
            parse_targets(
                "100.63.255.0/24, 100.128.0.0/24, 198.17.255.0/24, 198.20.0.0/24, 192.0.1.0/24"
            )
            .unwrap()
            .len(),
            5
        );
        assert_eq!(
            parse_targets("Example.COM., 192.0.2.0/24, example.com").unwrap(),
            vec![
                Target::Block(block("192.0.2.0/24")),
                Target::Host("example.com".into()),
            ]
        );
    }

    #[test]
    fn historical_ipv6_blocks_can_be_displayed_but_not_authorized() {
        let v4 = block("192.0.2.0/24");
        assert!(v4.is_v4());
        assert_eq!((v4.prefix(), v4.to_string()), (120, "192.0.2.0/24".into()));
        let mapped: IpAddr = "::ffff:192.0.2.9".parse().unwrap();
        assert!(v4.contains(&Range::host(mapped)));
        assert!(v4.contains(&Range::host("192.0.2.255".parse().unwrap())));
        assert!(!v4.contains(&Range::host("192.0.3.0".parse().unwrap())));
        let v6 = Range::new("2001:db8:1::/64".parse().unwrap());
        assert!(!v6.is_v4());
        assert!(!is_public(&v6));
        assert_eq!(v6.to_string(), "2001:db8:1::/64");
        assert!(v6.contains(&Range::host("2001:db8:1::ffff".parse().unwrap())));
        assert_eq!(Range::from_bytes(&v6.first_bytes(), v6.prefix()), Some(v6));
        assert_eq!(Range::from_bytes(&v6.last_bytes(), v6.prefix()), None);
        let (lo, hi) = v4.halves().unwrap();
        assert_eq!(
            (lo.to_string(), hi.to_string()),
            ("192.0.2.0/25".into(), "192.0.2.128/25".into())
        );
    }

    #[test]
    fn names_must_resolve_to_public_addresses() {
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        assert_eq!(resolved([]), Err(HostError::Unresolved));
        assert_eq!(resolved([ip("2001:db8::5")]), Err(HostError::Unresolved));
        assert_eq!(
            resolved([ip("::ffff:203.0.113.5")]),
            Err(HostError::Unresolved)
        );
        assert_eq!(
            resolved([ip("203.0.113.5"), ip("127.0.0.1")]),
            Err(HostError::NotPublic)
        );
        assert_eq!(
            resolved([
                ip("2001:db8::5"),
                ip("203.0.113.5"),
                ip("::ffff:203.0.113.5")
            ])
            .unwrap()
            .iter()
            .map(Range::to_string)
            .collect::<Vec<_>>(),
            ["203.0.113.5/32"]
        );
    }
}
