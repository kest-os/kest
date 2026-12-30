//! Pure-Rust RFC 2131 DHCPv4 packet codec and deterministic client state machine.

use kest_proto::{Error, Result};

use crate::types::{Ipv4Addr, Ipv4Cidr, MAX_DNS_SERVERS, MacAddr};

pub const DHCP_CLIENT_PORT: u16 = 68;
pub const DHCP_SERVER_PORT: u16 = 67;
pub const DHCP_FIXED_LEN: usize = 240; // 236-byte BOOTP header + 4-byte magic cookie
pub const DHCP_MAX_PACKET_LEN: usize = 1500;
pub const DHCP_MAGIC_COOKIE: [u8; 4] = [99, 130, 83, 99];

const BOOTREQUEST: u8 = 1;
const BOOTREPLY: u8 = 2;
const HTYPE_ETHERNET: u8 = 1;
const HLEN_ETHERNET: u8 = 6;

const OPT_PAD: u8 = 0;
const OPT_SUBNET_MASK: u8 = 1;
const OPT_ROUTER: u8 = 3;
const OPT_DNS: u8 = 6;
const OPT_REQUESTED_IP: u8 = 50;
const OPT_LEASE_TIME: u8 = 51;
const OPT_MESSAGE_TYPE: u8 = 53;
const OPT_SERVER_ID: u8 = 54;
const OPT_PARAM_REQ_LIST: u8 = 55;
const OPT_RENEWAL_T1: u8 = 58;
const OPT_REBINDING_T2: u8 = 59;
const OPT_END: u8 = 255;

const NS_PER_SEC: u64 = 1_000_000_000;

/// RFC 2131 DHCPv4 message types (option 53).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum DhcpMessageType {
    Discover = 1,
    Offer = 2,
    Request = 3,
    Decline = 4,
    Ack = 5,
    Nak = 6,
    Release = 7,
    Inform = 8,
}

impl DhcpMessageType {
    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            1 => Some(Self::Discover),
            2 => Some(Self::Offer),
            3 => Some(Self::Request),
            4 => Some(Self::Decline),
            5 => Some(Self::Ack),
            6 => Some(Self::Nak),
            7 => Some(Self::Release),
            8 => Some(Self::Inform),
            _ => None,
        }
    }
}

/// Decoded/encodable DHCPv4 packet.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DhcpPacket {
    pub msg_type: DhcpMessageType,
    pub xid: u32,
    pub client_mac: MacAddr,
    pub ciaddr: Ipv4Addr,
    pub yiaddr: Ipv4Addr,
    pub siaddr: Ipv4Addr,
    pub broadcast: bool,
    pub server_id: Option<Ipv4Addr>,
    pub requested_ip: Option<Ipv4Addr>,
    pub subnet_mask: Option<Ipv4Addr>,
    pub router: Option<Ipv4Addr>,
    pub dns_servers: Vec<Ipv4Addr>,
    pub lease_time_secs: Option<u32>,
    pub renewal_t1_secs: Option<u32>,
    pub rebinding_t2_secs: Option<u32>,
}

/// Encode a DHCPv4 packet to wire bytes (zero `unsafe`).
pub fn encode_dhcp_packet(pkt: &DhcpPacket) -> Result<Vec<u8>> {
    let mut buf = vec![0u8; DHCP_FIXED_LEN];
    buf[0] = match pkt.msg_type {
        DhcpMessageType::Offer | DhcpMessageType::Ack | DhcpMessageType::Nak => BOOTREPLY,
        _ => BOOTREQUEST,
    };
    buf[1] = HTYPE_ETHERNET;
    buf[2] = HLEN_ETHERNET;
    buf[4..8].copy_from_slice(&pkt.xid.to_be_bytes());
    if pkt.broadcast {
        buf[10..12].copy_from_slice(&0x8000u16.to_be_bytes());
    }
    buf[12..16].copy_from_slice(&pkt.ciaddr.octets());
    buf[16..20].copy_from_slice(&pkt.yiaddr.octets());
    buf[20..24].copy_from_slice(&pkt.siaddr.octets());
    buf[28..34].copy_from_slice(&pkt.client_mac.0);
    buf[236..240].copy_from_slice(&DHCP_MAGIC_COOKIE);

    // Option 53: DHCP Message Type
    buf.extend_from_slice(&[OPT_MESSAGE_TYPE, 1, pkt.msg_type as u8]);

    if let Some(ip) = pkt.requested_ip {
        buf.extend_from_slice(&[OPT_REQUESTED_IP, 4]);
        buf.extend_from_slice(&ip.octets());
    }
    if let Some(sid) = pkt.server_id {
        buf.extend_from_slice(&[OPT_SERVER_ID, 4]);
        buf.extend_from_slice(&sid.octets());
    }
    if let Some(mask) = pkt.subnet_mask {
        buf.extend_from_slice(&[OPT_SUBNET_MASK, 4]);
        buf.extend_from_slice(&mask.octets());
    }
    if let Some(gw) = pkt.router {
        buf.extend_from_slice(&[OPT_ROUTER, 4]);
        buf.extend_from_slice(&gw.octets());
    }
    if !pkt.dns_servers.is_empty() {
        let count = pkt.dns_servers.len().min(MAX_DNS_SERVERS);
        buf.extend_from_slice(&[OPT_DNS, (count * 4) as u8]);
        for s in pkt.dns_servers.iter().take(count) {
            buf.extend_from_slice(&s.octets());
        }
    }
    if let Some(lt) = pkt.lease_time_secs {
        buf.extend_from_slice(&[OPT_LEASE_TIME, 4]);
        buf.extend_from_slice(&lt.to_be_bytes());
    }
    if let Some(t1) = pkt.renewal_t1_secs {
        buf.extend_from_slice(&[OPT_RENEWAL_T1, 4]);
        buf.extend_from_slice(&t1.to_be_bytes());
    }
    if let Some(t2) = pkt.rebinding_t2_secs {
        buf.extend_from_slice(&[OPT_REBINDING_T2, 4]);
        buf.extend_from_slice(&t2.to_be_bytes());
    }
    if matches!(
        pkt.msg_type,
        DhcpMessageType::Discover | DhcpMessageType::Request
    ) {
        buf.extend_from_slice(&[
            OPT_PARAM_REQ_LIST,
            4,
            OPT_SUBNET_MASK,
            OPT_ROUTER,
            OPT_DNS,
            OPT_LEASE_TIME,
        ]);
    }
    buf.push(OPT_END);
    if buf.len() > DHCP_MAX_PACKET_LEN {
        return Err(Error::InvalidInput);
    }
    Ok(buf)
}

/// Strictly decode a DHCPv4 packet from wire bytes.
pub fn decode_dhcp_packet(buf: &[u8]) -> Result<DhcpPacket> {
    if buf.len() < DHCP_FIXED_LEN || buf.len() > DHCP_MAX_PACKET_LEN {
        return Err(Error::CorruptFrame);
    }
    let op = buf[0];
    if (op != BOOTREQUEST && op != BOOTREPLY) || buf[1] != HTYPE_ETHERNET || buf[2] != HLEN_ETHERNET
    {
        return Err(Error::CorruptFrame);
    }
    if buf[236..240] != DHCP_MAGIC_COOKIE {
        return Err(Error::CorruptFrame);
    }

    let xid = u32::from_be_bytes([buf[4], buf[5], buf[6], buf[7]]);
    let flags = u16::from_be_bytes([buf[10], buf[11]]);
    let ciaddr = Ipv4Addr([buf[12], buf[13], buf[14], buf[15]]);
    let yiaddr = Ipv4Addr([buf[16], buf[17], buf[18], buf[19]]);
    let siaddr = Ipv4Addr([buf[20], buf[21], buf[22], buf[23]]);
    let client_mac = MacAddr([buf[28], buf[29], buf[30], buf[31], buf[32], buf[33]]);

    let mut msg_type = None;
    let mut server_id = None;
    let mut requested_ip = None;
    let mut subnet_mask = None;
    let mut router = None;
    let mut dns_servers = Vec::new();
    let mut lease_time_secs = None;
    let mut renewal_t1_secs = None;
    let mut rebinding_t2_secs = None;

    let mut i = DHCP_FIXED_LEN;
    let mut saw_end = false;
    while i < buf.len() {
        let code = buf[i];
        i += 1;
        if code == OPT_PAD {
            continue;
        }
        if code == OPT_END {
            saw_end = true;
            break;
        }
        if i >= buf.len() {
            return Err(Error::CorruptFrame);
        }
        let len = buf[i] as usize;
        i += 1;
        if i.checked_add(len).is_none_or(|end| end > buf.len()) {
            return Err(Error::CorruptFrame);
        }
        let val = &buf[i..i + len];
        i += len;

        match code {
            OPT_MESSAGE_TYPE => {
                if len != 1 {
                    return Err(Error::CorruptFrame);
                }
                msg_type = DhcpMessageType::from_u8(val[0]);
            }
            OPT_SUBNET_MASK if len == 4 => {
                subnet_mask = Some(Ipv4Addr([val[0], val[1], val[2], val[3]]));
            }
            OPT_ROUTER if len >= 4 && len.is_multiple_of(4) => {
                router = Some(Ipv4Addr([val[0], val[1], val[2], val[3]]));
            }
            OPT_DNS if len >= 4 && len.is_multiple_of(4) => {
                for &chunk in val.as_chunks::<4>().0 {
                    if dns_servers.len() < MAX_DNS_SERVERS {
                        dns_servers.push(Ipv4Addr(chunk));
                    }
                }
            }
            OPT_REQUESTED_IP if len == 4 => {
                requested_ip = Some(Ipv4Addr([val[0], val[1], val[2], val[3]]));
            }
            OPT_SERVER_ID if len == 4 => {
                server_id = Some(Ipv4Addr([val[0], val[1], val[2], val[3]]));
            }
            OPT_LEASE_TIME if len == 4 => {
                lease_time_secs = Some(u32::from_be_bytes([val[0], val[1], val[2], val[3]]));
            }
            OPT_RENEWAL_T1 if len == 4 => {
                renewal_t1_secs = Some(u32::from_be_bytes([val[0], val[1], val[2], val[3]]));
            }
            OPT_REBINDING_T2 if len == 4 => {
                rebinding_t2_secs = Some(u32::from_be_bytes([val[0], val[1], val[2], val[3]]));
            }
            _ => {}
        }
    }

    if !saw_end {
        return Err(Error::CorruptFrame);
    }
    let msg_type = msg_type.ok_or(Error::CorruptFrame)?;

    Ok(DhcpPacket {
        msg_type,
        xid,
        client_mac,
        ciaddr,
        yiaddr,
        siaddr,
        broadcast: (flags & 0x8000) != 0,
        server_id,
        requested_ip,
        subnet_mask,
        router,
        dns_servers,
        lease_time_secs,
        renewal_t1_secs,
        rebinding_t2_secs,
    })
}

/// Active, validated DHCPv4 lease.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DhcpLease {
    pub cidr: Ipv4Cidr,
    pub router: Option<Ipv4Addr>,
    pub dns_servers: Vec<Ipv4Addr>,
    pub server_id: Ipv4Addr,
    pub acquired_at_ns: u64,
    pub t1_ns: u64,
    pub t2_ns: u64,
    pub expires_at_ns: u64,
}

/// DHCPv4 client FSM states (RFC 2131).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum DhcpState {
    Init,
    Selecting,
    Requesting,
    Bound,
    Renewing,
    Rebinding,
}

impl DhcpState {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Init => "init",
            Self::Selecting => "selecting",
            Self::Requesting => "requesting",
            Self::Bound => "bound",
            Self::Renewing => "renewing",
            Self::Rebinding => "rebinding",
        }
    }
}

/// Tuning parameters for [`DhcpClient`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DhcpConfig {
    pub initial_retry_ns: u64,
    pub max_retry_ns: u64,
    pub max_request_retries: u32,
}

impl Default for DhcpConfig {
    fn default() -> Self {
        Self {
            initial_retry_ns: 2 * NS_PER_SEC,
            max_retry_ns: 64 * NS_PER_SEC,
            max_request_retries: 4,
        }
    }
}

/// Side-effect requested by [`DhcpClient`] on `start`, `tick`, or `handle_packet`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DhcpAction {
    None,
    Send(DhcpPacket),
    LeaseAcquired(DhcpLease),
    LeaseExpired { send_discover: DhcpPacket },
}

/// Deterministic RFC 2131 DHCPv4 client state machine.
#[derive(Clone, Debug)]
pub struct DhcpClient {
    mac: MacAddr,
    cfg: DhcpConfig,
    state: DhcpState,
    xid: u32,
    retry_count: u32,
    next_timer_ns: u64,
    offered_ip: Option<Ipv4Addr>,
    offered_server: Option<Ipv4Addr>,
    lease: Option<DhcpLease>,
}

impl DhcpClient {
    pub fn new(mac: MacAddr, initial_xid: u32, cfg: DhcpConfig) -> Self {
        Self {
            mac,
            cfg,
            state: DhcpState::Init,
            xid: initial_xid.max(1),
            retry_count: 0,
            next_timer_ns: 0,
            offered_ip: None,
            offered_server: None,
            lease: None,
        }
    }

    pub const fn state(&self) -> DhcpState {
        self.state
    }

    pub const fn xid(&self) -> u32 {
        self.xid
    }

    pub fn lease(&self) -> Option<&DhcpLease> {
        self.lease.as_ref()
    }

    fn bump_xid(&mut self) {
        self.xid = self.xid.wrapping_add(1).max(1);
    }

    fn backoff_ns(&self) -> u64 {
        let shift = self.retry_count.min(6);
        self.cfg
            .initial_retry_ns
            .saturating_mul(1u64 << shift)
            .min(self.cfg.max_retry_ns)
    }

    fn make_discover(&self) -> DhcpPacket {
        DhcpPacket {
            msg_type: DhcpMessageType::Discover,
            xid: self.xid,
            client_mac: self.mac,
            ciaddr: Ipv4Addr::UNSPECIFIED,
            yiaddr: Ipv4Addr::UNSPECIFIED,
            siaddr: Ipv4Addr::UNSPECIFIED,
            broadcast: true,
            server_id: None,
            requested_ip: None,
            subnet_mask: None,
            router: None,
            dns_servers: Vec::new(),
            lease_time_secs: None,
            renewal_t1_secs: None,
            rebinding_t2_secs: None,
        }
    }

    fn make_request(
        &self,
        ciaddr: Ipv4Addr,
        requested_ip: Option<Ipv4Addr>,
        server_id: Option<Ipv4Addr>,
        broadcast: bool,
    ) -> DhcpPacket {
        DhcpPacket {
            msg_type: DhcpMessageType::Request,
            xid: self.xid,
            client_mac: self.mac,
            ciaddr,
            yiaddr: Ipv4Addr::UNSPECIFIED,
            siaddr: Ipv4Addr::UNSPECIFIED,
            broadcast,
            server_id,
            requested_ip,
            subnet_mask: None,
            router: None,
            dns_servers: Vec::new(),
            lease_time_secs: None,
            renewal_t1_secs: None,
            rebinding_t2_secs: None,
        }
    }

    /// Start discovery immediately at `now_ns`.
    pub fn start(&mut self, now_ns: u64) -> DhcpAction {
        self.bump_xid();
        self.state = DhcpState::Selecting;
        self.retry_count = 0;
        self.offered_ip = None;
        self.offered_server = None;
        self.lease = None;
        self.next_timer_ns = now_ns.saturating_add(self.backoff_ns());
        DhcpAction::Send(self.make_discover())
    }

    /// Reset to `Init` (e.g., on link carrier loss).
    pub fn reset(&mut self) {
        self.state = DhcpState::Init;
        self.retry_count = 0;
        self.offered_ip = None;
        self.offered_server = None;
        self.lease = None;
        self.next_timer_ns = 0;
    }

    /// Advance timers at `now_ns` and emit any retransmission or expiry action.
    pub fn tick(&mut self, now_ns: u64) -> DhcpAction {
        match self.state {
            DhcpState::Init => DhcpAction::None,
            DhcpState::Selecting => {
                if now_ns < self.next_timer_ns {
                    return DhcpAction::None;
                }
                self.retry_count = self.retry_count.saturating_add(1);
                self.next_timer_ns = now_ns.saturating_add(self.backoff_ns());
                DhcpAction::Send(self.make_discover())
            }
            DhcpState::Requesting => {
                if now_ns < self.next_timer_ns {
                    return DhcpAction::None;
                }
                if self.retry_count >= self.cfg.max_request_retries {
                    return self.start(now_ns);
                }
                self.retry_count = self.retry_count.saturating_add(1);
                self.next_timer_ns = now_ns.saturating_add(self.backoff_ns());
                DhcpAction::Send(self.make_request(
                    Ipv4Addr::UNSPECIFIED,
                    self.offered_ip,
                    self.offered_server,
                    true,
                ))
            }
            DhcpState::Bound => {
                let Some(lease) = &self.lease else {
                    return self.start(now_ns);
                };
                if now_ns >= lease.expires_at_ns {
                    let pkt = match self.start(now_ns) {
                        DhcpAction::Send(p) => p,
                        _ => unreachable!(),
                    };
                    return DhcpAction::LeaseExpired { send_discover: pkt };
                }
                if now_ns >= lease.t1_ns {
                    let ciaddr = lease.cidr.addr;
                    let server_id = lease.server_id;
                    self.bump_xid();
                    self.state = DhcpState::Renewing;
                    self.retry_count = 0;
                    self.next_timer_ns = now_ns.saturating_add(self.backoff_ns());
                    return DhcpAction::Send(self.make_request(
                        ciaddr,
                        None,
                        Some(server_id),
                        false,
                    ));
                }
                DhcpAction::None
            }
            DhcpState::Renewing => {
                let Some(lease) = self.lease.clone() else {
                    return self.start(now_ns);
                };
                if now_ns >= lease.expires_at_ns {
                    let pkt = match self.start(now_ns) {
                        DhcpAction::Send(p) => p,
                        _ => unreachable!(),
                    };
                    return DhcpAction::LeaseExpired { send_discover: pkt };
                }
                if now_ns >= lease.t2_ns {
                    self.bump_xid();
                    self.state = DhcpState::Rebinding;
                    self.retry_count = 0;
                    self.next_timer_ns = now_ns.saturating_add(self.backoff_ns());
                    return DhcpAction::Send(self.make_request(lease.cidr.addr, None, None, true));
                }
                if now_ns >= self.next_timer_ns {
                    self.retry_count = self.retry_count.saturating_add(1);
                    self.next_timer_ns = now_ns.saturating_add(self.backoff_ns());
                    return DhcpAction::Send(self.make_request(
                        lease.cidr.addr,
                        None,
                        Some(lease.server_id),
                        false,
                    ));
                }
                DhcpAction::None
            }
            DhcpState::Rebinding => {
                let Some(lease) = self.lease.clone() else {
                    return self.start(now_ns);
                };
                if now_ns >= lease.expires_at_ns {
                    let pkt = match self.start(now_ns) {
                        DhcpAction::Send(p) => p,
                        _ => unreachable!(),
                    };
                    return DhcpAction::LeaseExpired { send_discover: pkt };
                }
                if now_ns >= self.next_timer_ns {
                    self.retry_count = self.retry_count.saturating_add(1);
                    self.next_timer_ns = now_ns.saturating_add(self.backoff_ns());
                    return DhcpAction::Send(self.make_request(lease.cidr.addr, None, None, true));
                }
                DhcpAction::None
            }
        }
    }

    /// Handle an incoming DHCPv4 server packet at `now_ns`.
    pub fn handle_packet(&mut self, pkt: &DhcpPacket, now_ns: u64) -> DhcpAction {
        if pkt.xid != self.xid || pkt.client_mac != self.mac {
            return DhcpAction::None;
        }
        match (self.state, pkt.msg_type) {
            (DhcpState::Selecting, DhcpMessageType::Offer) => {
                let Some(server_id) = pkt.server_id.filter(|s| !s.is_unspecified()) else {
                    return DhcpAction::None;
                };
                if pkt.yiaddr.is_unspecified() || pkt.yiaddr.is_broadcast() {
                    return DhcpAction::None;
                }
                self.offered_ip = Some(pkt.yiaddr);
                self.offered_server = Some(server_id);
                self.state = DhcpState::Requesting;
                self.retry_count = 0;
                self.next_timer_ns = now_ns.saturating_add(self.backoff_ns());
                DhcpAction::Send(self.make_request(
                    Ipv4Addr::UNSPECIFIED,
                    Some(pkt.yiaddr),
                    Some(server_id),
                    true,
                ))
            }
            (
                DhcpState::Requesting | DhcpState::Renewing | DhcpState::Rebinding,
                DhcpMessageType::Ack,
            ) => {
                let Some(lease) = build_validated_lease(pkt, now_ns, self.offered_server) else {
                    return DhcpAction::None;
                };
                self.state = DhcpState::Bound;
                self.retry_count = 0;
                self.next_timer_ns = lease.t1_ns;
                self.lease = Some(lease.clone());
                DhcpAction::LeaseAcquired(lease)
            }
            (
                DhcpState::Requesting | DhcpState::Renewing | DhcpState::Rebinding,
                DhcpMessageType::Nak,
            ) => {
                let had_lease = self.lease.is_some();
                let pkt = match self.start(now_ns) {
                    DhcpAction::Send(p) => p,
                    _ => unreachable!(),
                };
                if had_lease {
                    DhcpAction::LeaseExpired { send_discover: pkt }
                } else {
                    DhcpAction::Send(pkt)
                }
            }
            _ => DhcpAction::None,
        }
    }
}

fn build_validated_lease(
    pkt: &DhcpPacket,
    now_ns: u64,
    fallback_server: Option<Ipv4Addr>,
) -> Option<DhcpLease> {
    if pkt.yiaddr.is_unspecified() || pkt.yiaddr.is_broadcast() {
        return None;
    }
    let mask = pkt.subnet_mask?;
    let cidr = Ipv4Cidr::from_mask(pkt.yiaddr, mask).ok()?;
    let server_id = pkt
        .server_id
        .or(fallback_server)
        .filter(|s| !s.is_unspecified())?;
    let lease_secs = pkt.lease_time_secs.filter(|&s| s >= 10)?;

    let lease_ns = u64::from(lease_secs).saturating_mul(NS_PER_SEC);
    let default_t1 = lease_secs / 2;
    let default_t2 = (lease_secs / 8).saturating_mul(7).max(default_t1 + 1);
    let t1_secs = pkt
        .renewal_t1_secs
        .filter(|&t| t > 0 && t < lease_secs)
        .unwrap_or(default_t1);
    let t2_secs = pkt
        .rebinding_t2_secs
        .filter(|&t| t > t1_secs && t < lease_secs)
        .unwrap_or(default_t2.min(lease_secs.saturating_sub(1)));
    if t1_secs >= t2_secs || t2_secs >= lease_secs {
        return None;
    }

    Some(DhcpLease {
        cidr,
        router: pkt.router.filter(|g| !g.is_unspecified()),
        dns_servers: pkt
            .dns_servers
            .iter()
            .copied()
            .filter(|s| !s.is_unspecified() && !s.is_broadcast())
            .take(MAX_DNS_SERVERS)
            .collect(),
        server_id,
        acquired_at_ns: now_ns,
        t1_ns: now_ns.saturating_add(u64::from(t1_secs).saturating_mul(NS_PER_SEC)),
        t2_ns: now_ns.saturating_add(u64::from(t2_secs).saturating_mul(NS_PER_SEC)),
        expires_at_ns: now_ns.saturating_add(lease_ns),
    })
}
