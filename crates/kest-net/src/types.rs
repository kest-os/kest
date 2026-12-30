//! Core networking domain types, validation, and formatting.

use core::fmt;
use kest_proto::{Error, Result};

/// Maximum Linux IFNAMSIZ excluding trailing NUL.
pub const MAX_IFACE_NAME_LEN: usize = 15;
/// Maximum configured DNS nameservers.
pub const MAX_DNS_SERVERS: usize = 4;
/// Maximum configured DNS search domains.
pub const MAX_SEARCH_DOMAINS: usize = 4;
/// Maximum length of a single DNS search domain.
pub const MAX_DOMAIN_LEN: usize = 253;

/// IPv4 address in network byte order (big-endian octets).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Ipv4Addr(pub [u8; 4]);

impl Ipv4Addr {
    pub const UNSPECIFIED: Self = Self([0, 0, 0, 0]);
    pub const LOOPBACK: Self = Self([127, 0, 0, 1]);
    pub const BROADCAST: Self = Self([255, 255, 255, 255]);

    #[inline]
    pub const fn new(a: u8, b: u8, c: u8, d: u8) -> Self {
        Self([a, b, c, d])
    }

    #[inline]
    pub const fn from_u32(v: u32) -> Self {
        Self(v.to_be_bytes())
    }

    #[inline]
    pub const fn to_u32(self) -> u32 {
        u32::from_be_bytes(self.0)
    }

    #[inline]
    pub const fn octets(self) -> [u8; 4] {
        self.0
    }

    #[inline]
    pub const fn is_unspecified(self) -> bool {
        self.to_u32() == 0
    }

    #[inline]
    pub const fn is_loopback(self) -> bool {
        self.0[0] == 127
    }

    #[inline]
    pub const fn is_broadcast(self) -> bool {
        self.to_u32() == u32::MAX
    }

    /// Convert a contiguous subnet mask (e.g. `255.255.255.0`) into a CIDR prefix length.
    pub const fn mask_to_prefix_len(self) -> Option<u8> {
        let bits = self.to_u32();
        let ones = bits.leading_ones() as u8;
        if ones == 0 {
            if bits == 0 { Some(0) } else { None }
        } else if ones == 32 {
            Some(32)
        } else if bits == (!0u32 << (32 - ones)) {
            Some(ones)
        } else {
            None
        }
    }

    /// Convert a CIDR prefix length (`0..=32`) to an IPv4 subnet mask.
    pub const fn prefix_len_to_mask(prefix_len: u8) -> Option<Self> {
        if prefix_len > 32 {
            return None;
        }
        let bits = if prefix_len == 0 {
            0
        } else {
            !0u32 << (32 - prefix_len)
        };
        Some(Self::from_u32(bits))
    }

    /// Parse dotted-quad IPv4 string strictly (no leading whitespace or trailing bytes).
    pub fn parse(raw: &str) -> Result<Self> {
        let mut parts = raw.split('.');
        let mut octets = [0u8; 4];
        for slot in &mut octets {
            let seg = parts.next().ok_or(Error::InvalidInput)?;
            if seg.is_empty() || seg.len() > 3 || !seg.bytes().all(|b| b.is_ascii_digit()) {
                return Err(Error::InvalidInput);
            }
            if seg.len() > 1 && seg.starts_with('0') {
                return Err(Error::InvalidInput);
            }
            *slot = seg.parse::<u8>().map_err(|_| Error::InvalidInput)?;
        }
        if parts.next().is_some() {
            return Err(Error::InvalidInput);
        }
        Ok(Self(octets))
    }
}

impl fmt::Display for Ipv4Addr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}.{}.{}", self.0[0], self.0[1], self.0[2], self.0[3])
    }
}

/// IPv4 address paired with a validated CIDR prefix length (`0..=32`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Ipv4Cidr {
    pub addr: Ipv4Addr,
    pub prefix_len: u8,
}

impl Ipv4Cidr {
    pub fn new(addr: Ipv4Addr, prefix_len: u8) -> Result<Self> {
        if prefix_len > 32 {
            return Err(Error::InvalidInput);
        }
        Ok(Self { addr, prefix_len })
    }

    pub fn from_mask(addr: Ipv4Addr, mask: Ipv4Addr) -> Result<Self> {
        let prefix_len = mask.mask_to_prefix_len().ok_or(Error::InvalidInput)?;
        Ok(Self { addr, prefix_len })
    }

    pub fn subnet_mask(self) -> Ipv4Addr {
        Ipv4Addr::prefix_len_to_mask(self.prefix_len).unwrap_or(Ipv4Addr::UNSPECIFIED)
    }

    pub fn network(self) -> Ipv4Addr {
        Ipv4Addr::from_u32(self.addr.to_u32() & self.subnet_mask().to_u32())
    }

    pub fn parse(raw: &str) -> Result<Self> {
        let (ip_s, pfx_s) = raw.split_once('/').ok_or(Error::InvalidInput)?;
        let addr = Ipv4Addr::parse(ip_s)?;
        if pfx_s.is_empty() || pfx_s.len() > 2 || !pfx_s.bytes().all(|b| b.is_ascii_digit()) {
            return Err(Error::InvalidInput);
        }
        let prefix_len = pfx_s.parse::<u8>().map_err(|_| Error::InvalidInput)?;
        Self::new(addr, prefix_len)
    }
}

impl fmt::Display for Ipv4Cidr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.addr, self.prefix_len)
    }
}

/// IEEE 802.3 48-bit MAC address.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct MacAddr(pub [u8; 6]);

impl MacAddr {
    pub const ZERO: Self = Self([0; 6]);

    #[inline]
    pub const fn new(bytes: [u8; 6]) -> Self {
        Self(bytes)
    }

    #[inline]
    pub const fn is_zero(self) -> bool {
        matches!(self.0, [0, 0, 0, 0, 0, 0])
    }
}

impl fmt::Display for MacAddr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
            self.0[0], self.0[1], self.0[2], self.0[3], self.0[4], self.0[5]
        )
    }
}

/// Validate a Linux network interface name.
pub fn validate_iface_name(name: &str) -> Result<()> {
    if name.is_empty() || name.len() > MAX_IFACE_NAME_LEN {
        return Err(Error::InvalidInput);
    }
    if !name
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(Error::InvalidInput);
    }
    Ok(())
}

/// Operational link state (`IFLA_OPERSTATE`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum LinkOperState {
    #[default]
    Unknown,
    Down,
    LowerLayerDown,
    Dormant,
    Up,
}

impl LinkOperState {
    pub const fn from_u8(v: u8) -> Self {
        match v {
            2 => Self::Down,
            3 => Self::LowerLayerDown,
            5 => Self::Dormant,
            6 => Self::Up,
            _ => Self::Unknown,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Unknown => "unknown",
            Self::Down => "down",
            Self::LowerLayerDown => "lower_down",
            Self::Dormant => "dormant",
            Self::Up => "up",
        }
    }
}

/// Observed state of a network link.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LinkInfo {
    pub index: u32,
    pub name: String,
    pub mac: MacAddr,
    pub up: bool,
    pub carrier: bool,
    pub oper_state: LinkOperState,
    pub mtu: u32,
    pub ipv4: Option<Ipv4Cidr>,
}

/// IPv4 routing table entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RouteEntry {
    pub dst: Ipv4Cidr,
    pub gateway: Option<Ipv4Addr>,
    pub iface: String,
    pub metric: u32,
}

impl RouteEntry {
    pub fn default_via(gateway: Ipv4Addr, iface: impl Into<String>, metric: u32) -> Result<Self> {
        let iface = iface.into();
        validate_iface_name(&iface)?;
        if gateway.is_unspecified() {
            return Err(Error::InvalidInput);
        }
        Ok(Self {
            dst: Ipv4Cidr {
                addr: Ipv4Addr::UNSPECIFIED,
                prefix_len: 0,
            },
            gateway: Some(gateway),
            iface,
            metric,
        })
    }
}

/// Validated DNS resolver configuration.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DnsConfig {
    pub servers: Vec<Ipv4Addr>,
    pub search_domains: Vec<String>,
}

impl DnsConfig {
    pub fn new(servers: Vec<Ipv4Addr>, search_domains: Vec<String>) -> Result<Self> {
        let mut cfg = Self::default();
        for s in servers {
            cfg.add_server(s)?;
        }
        for d in search_domains {
            cfg.add_search_domain(d)?;
        }
        Ok(cfg)
    }

    pub fn add_server(&mut self, addr: Ipv4Addr) -> Result<()> {
        if addr.is_unspecified() || addr.is_broadcast() {
            return Err(Error::InvalidInput);
        }
        if self.servers.contains(&addr) {
            return Ok(());
        }
        if self.servers.len() >= MAX_DNS_SERVERS {
            return Err(Error::InvalidInput);
        }
        self.servers.push(addr);
        Ok(())
    }

    pub fn add_search_domain(&mut self, domain: impl Into<String>) -> Result<()> {
        let domain = domain.into();
        validate_domain_name(&domain)?;
        if self.search_domains.contains(&domain) {
            return Ok(());
        }
        if self.search_domains.len() >= MAX_SEARCH_DOMAINS {
            return Err(Error::InvalidInput);
        }
        self.search_domains.push(domain);
        Ok(())
    }

    /// Render deterministic `/etc/resolv.conf` contents.
    pub fn render_resolv_conf(&self) -> String {
        let mut out = String::from("# Generated by kest-net — do not edit manually\n");
        if !self.search_domains.is_empty() {
            out.push_str("search");
            for d in &self.search_domains {
                out.push(' ');
                out.push_str(d);
            }
            out.push('\n');
        }
        for s in &self.servers {
            out.push_str("nameserver ");
            out.push_str(&s.to_string());
            out.push('\n');
        }
        out
    }
}

/// Validate a DNS domain name (rejects whitespace, control chars, leading/trailing dots).
pub fn validate_domain_name(domain: &str) -> Result<()> {
    if domain.is_empty() || domain.len() > MAX_DOMAIN_LEN {
        return Err(Error::InvalidInput);
    }
    for label in domain.split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err(Error::InvalidInput);
        }
        let bytes = label.as_bytes();
        if bytes[0] == b'-' || bytes[bytes.len() - 1] == b'-' {
            return Err(Error::InvalidInput);
        }
        if !bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'-')
        {
            return Err(Error::InvalidInput);
        }
    }
    Ok(())
}

/// Phase 4 Wi-Fi scaffolding state.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum WifiState {
    #[default]
    Unavailable,
    Disconnected,
    Scanning,
    Associating {
        ssid: String,
    },
    Connected {
        ssid: String,
        signal_dbm: i8,
    },
}

/// High-level connectivity status published to `kest-state` (`net.status`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum NetStatus {
    #[default]
    Offline,
    Connecting,
    Online,
}

impl NetStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Offline => "offline",
            Self::Connecting => "connecting",
            Self::Online => "online",
        }
    }
}

/// Complete immutable snapshot of managed network state.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NetSnapshot {
    pub status: NetStatus,
    pub default_iface: Option<String>,
    pub ipv4: Option<Ipv4Cidr>,
    pub gateway: Option<Ipv4Addr>,
    pub dns: DnsConfig,
    pub links: Vec<LinkInfo>,
    pub routes: Vec<RouteEntry>,
    pub wifi: WifiState,
}
