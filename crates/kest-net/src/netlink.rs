//! Pure-Rust Linux RTNETLINK wire codec (zero `unsafe`, bounds-checked).

use kest_proto::{Error, Result};

use crate::types::{Ipv4Addr, LinkOperState, MacAddr, validate_iface_name};

pub const NLMSG_HDRLEN: usize = 16;
pub const NLA_HDRLEN: usize = 4;
pub const MAX_NL_MSG_LEN: usize = 65_536;

pub const NLM_F_REQUEST: u16 = 0x0001;
pub const NLM_F_ACK: u16 = 0x0004;
pub const NLM_F_ROOT: u16 = 0x0100;
pub const NLM_F_MATCH: u16 = 0x0200;
pub const NLM_F_DUMP: u16 = NLM_F_ROOT | NLM_F_MATCH;
pub const NLM_F_CREATE: u16 = 0x0400;
pub const NLM_F_REPLACE: u16 = 0x0100;

pub const AF_UNSPEC: u8 = 0;
pub const AF_INET: u8 = 2;

pub const IFF_UP: u32 = 0x1;
pub const IFF_RUNNING: u32 = 0x40;
pub const IFF_LOWER_UP: u32 = 0x10000;

pub const IFLA_ADDRESS: u16 = 1;
pub const IFLA_IFNAME: u16 = 3;
pub const IFLA_MTU: u16 = 4;
pub const IFLA_OPERSTATE: u16 = 16;

pub const IFA_ADDRESS: u16 = 1;
pub const IFA_LOCAL: u16 = 2;

pub const RTA_DST: u16 = 1;
pub const RTA_OIF: u16 = 4;
pub const RTA_GATEWAY: u16 = 5;
pub const RTA_PRIORITY: u16 = 6;

pub const RT_TABLE_MAIN: u8 = 254;
pub const RTPROT_STATIC: u8 = 4;
pub const RT_SCOPE_UNIVERSE: u8 = 0;
pub const RTN_UNICAST: u8 = 1;

/// Netlink message types supported by `kest-net`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum NlMsgType {
    Error,
    Done,
    NewLink,
    DelLink,
    GetLink,
    NewAddr,
    DelAddr,
    GetAddr,
    NewRoute,
    DelRoute,
    GetRoute,
    Unknown(u16),
}

impl NlMsgType {
    pub const fn from_u16(raw: u16) -> Self {
        match raw {
            2 => Self::Error,
            3 => Self::Done,
            16 => Self::NewLink,
            17 => Self::DelLink,
            18 => Self::GetLink,
            20 => Self::NewAddr,
            21 => Self::DelAddr,
            22 => Self::GetAddr,
            24 => Self::NewRoute,
            25 => Self::DelRoute,
            26 => Self::GetRoute,
            other => Self::Unknown(other),
        }
    }

    pub const fn to_u16(self) -> u16 {
        match self {
            Self::Error => 2,
            Self::Done => 3,
            Self::NewLink => 16,
            Self::DelLink => 17,
            Self::GetLink => 18,
            Self::NewAddr => 20,
            Self::DelAddr => 21,
            Self::GetAddr => 22,
            Self::NewRoute => 24,
            Self::DelRoute => 25,
            Self::GetRoute => 26,
            Self::Unknown(v) => v,
        }
    }
}

/// 16-byte Linux `nlmsghdr`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NlMsgHeader {
    pub len: u32,
    pub kind: NlMsgType,
    pub flags: u16,
    pub seq: u32,
    pub pid: u32,
}

impl NlMsgHeader {
    pub fn encode(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.len.to_ne_bytes());
        out.extend_from_slice(&self.kind.to_u16().to_ne_bytes());
        out.extend_from_slice(&self.flags.to_ne_bytes());
        out.extend_from_slice(&self.seq.to_ne_bytes());
        out.extend_from_slice(&self.pid.to_ne_bytes());
    }

    pub fn decode(buf: &[u8]) -> Result<Self> {
        if buf.len() < NLMSG_HDRLEN {
            return Err(Error::CorruptFrame);
        }
        let len = u32::from_ne_bytes([buf[0], buf[1], buf[2], buf[3]]);
        let kind = NlMsgType::from_u16(u16::from_ne_bytes([buf[4], buf[5]]));
        let flags = u16::from_ne_bytes([buf[6], buf[7]]);
        let seq = u32::from_ne_bytes([buf[8], buf[9], buf[10], buf[11]]);
        let pid = u32::from_ne_bytes([buf[12], buf[13], buf[14], buf[15]]);
        if (len as usize) < NLMSG_HDRLEN || (len as usize) > MAX_NL_MSG_LEN {
            return Err(Error::CorruptFrame);
        }
        Ok(Self {
            len,
            kind,
            flags,
            seq,
            pid,
        })
    }
}

/// Single RTNETLINK attribute (`rtattr`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RtAttr {
    pub rta_type: u16,
    pub payload: Vec<u8>,
}

/// Decoded `RTM_NEWLINK` / `RTM_DELLINK` payload.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LinkMessage {
    pub index: u32,
    pub flags: u32,
    pub name: String,
    pub mtu: u32,
    pub mac: MacAddr,
    pub oper_state: LinkOperState,
}

impl LinkMessage {
    pub const fn is_up(&self) -> bool {
        (self.flags & IFF_UP) != 0
    }

    pub const fn has_carrier(&self) -> bool {
        (self.flags & (IFF_RUNNING | IFF_LOWER_UP)) != 0
    }
}

/// Decoded `RTM_NEWADDR` / `RTM_DELADDR` IPv4 payload.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AddrMessage {
    pub index: u32,
    pub prefix_len: u8,
    pub local: Option<Ipv4Addr>,
    pub address: Option<Ipv4Addr>,
}

/// Decoded `RTM_NEWROUTE` / `RTM_DELROUTE` IPv4 payload.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RouteMessage {
    pub dst_len: u8,
    pub dst: Ipv4Addr,
    pub gateway: Option<Ipv4Addr>,
    pub oif: Option<u32>,
    pub metric: u32,
}

/// Parsed RTNETLINK message union.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DecodedNlMsg {
    Done { seq: u32 },
    Error { seq: u32, errno: i32 },
    NewLink(LinkMessage),
    DelLink(LinkMessage),
    NewAddr(AddrMessage),
    NewRoute(RouteMessage),
    Other { header: NlMsgHeader },
}

#[inline]
const fn nl_align4(n: usize) -> usize {
    (n + 3) & !3
}

fn push_rtattr(out: &mut Vec<u8>, rta_type: u16, payload: &[u8]) -> Result<()> {
    let rta_len = NLA_HDRLEN
        .checked_add(payload.len())
        .ok_or(Error::InvalidInput)?;
    let rta_len_u16 = u16::try_from(rta_len).map_err(|_| Error::InvalidInput)?;
    out.extend_from_slice(&rta_len_u16.to_ne_bytes());
    out.extend_from_slice(&rta_type.to_ne_bytes());
    out.extend_from_slice(payload);
    let pad = nl_align4(rta_len) - rta_len;
    out.resize(out.len() + pad, 0);
    Ok(())
}

fn finalize_nlmsg(buf: &mut [u8]) -> Result<()> {
    let len = u32::try_from(buf.len()).map_err(|_| Error::InvalidInput)?;
    if (len as usize) > MAX_NL_MSG_LEN || buf.len() < NLMSG_HDRLEN {
        return Err(Error::InvalidInput);
    }
    buf[0..4].copy_from_slice(&len.to_ne_bytes());
    Ok(())
}

/// Encode an `RTM_GETLINK` dump request.
pub fn encode_getlink_dump(seq: u32) -> Vec<u8> {
    let mut out = Vec::with_capacity(NLMSG_HDRLEN + 16);
    NlMsgHeader {
        len: (NLMSG_HDRLEN + 16) as u32,
        kind: NlMsgType::GetLink,
        flags: NLM_F_REQUEST | NLM_F_DUMP,
        seq,
        pid: 0,
    }
    .encode(&mut out);
    // struct ifinfomsg (16 bytes): family=AF_UNSPEC, rest zeroed.
    out.resize(NLMSG_HDRLEN + 16, 0);
    out
}

/// Encode an `RTM_NEWADDR` request to assign an IPv4 address to interface `ifindex`.
pub fn encode_newaddr_v4(
    seq: u32,
    ifindex: u32,
    addr: Ipv4Addr,
    prefix_len: u8,
) -> Result<Vec<u8>> {
    if prefix_len > 32 || addr.is_unspecified() {
        return Err(Error::InvalidInput);
    }
    let mut out = Vec::with_capacity(NLMSG_HDRLEN + 8 + 16);
    NlMsgHeader {
        len: 0,
        kind: NlMsgType::NewAddr,
        flags: NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_REPLACE,
        seq,
        pid: 0,
    }
    .encode(&mut out);
    // struct ifaddrmsg (8 bytes)
    out.push(AF_INET);
    out.push(prefix_len);
    out.push(0); // flags
    out.push(RT_SCOPE_UNIVERSE);
    out.extend_from_slice(&ifindex.to_ne_bytes());

    push_rtattr(&mut out, IFA_LOCAL, &addr.octets())?;
    push_rtattr(&mut out, IFA_ADDRESS, &addr.octets())?;
    finalize_nlmsg(&mut out)?;
    Ok(out)
}

/// Encode an `RTM_NEWROUTE` or `RTM_DELROUTE` IPv4 route message.
pub fn encode_route_v4(
    seq: u32,
    delete: bool,
    dst: Ipv4Addr,
    dst_len: u8,
    gateway: Option<Ipv4Addr>,
    oif: u32,
    metric: u32,
) -> Result<Vec<u8>> {
    if dst_len > 32 || oif == 0 {
        return Err(Error::InvalidInput);
    }
    let mut out = Vec::with_capacity(NLMSG_HDRLEN + 12 + 32);
    NlMsgHeader {
        len: 0,
        kind: if delete {
            NlMsgType::DelRoute
        } else {
            NlMsgType::NewRoute
        },
        flags: if delete {
            NLM_F_REQUEST | NLM_F_ACK
        } else {
            NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_REPLACE
        },
        seq,
        pid: 0,
    }
    .encode(&mut out);
    // struct rtmsg (12 bytes)
    out.extend_from_slice(&[
        AF_INET,
        dst_len,
        0, // src_len
        0, // tos
        RT_TABLE_MAIN,
        RTPROT_STATIC,
        RT_SCOPE_UNIVERSE,
        RTN_UNICAST,
    ]);
    out.extend_from_slice(&0u32.to_ne_bytes()); // rtm_flags

    if dst_len > 0 {
        push_rtattr(&mut out, RTA_DST, &dst.octets())?;
    }
    if let Some(gw) = gateway {
        push_rtattr(&mut out, RTA_GATEWAY, &gw.octets())?;
    }
    push_rtattr(&mut out, RTA_OIF, &oif.to_ne_bytes())?;
    if metric > 0 {
        push_rtattr(&mut out, RTA_PRIORITY, &metric.to_ne_bytes())?;
    }
    finalize_nlmsg(&mut out)?;
    Ok(out)
}

/// Encode a synthetic `RTM_NEWLINK` frame (useful for deterministic codec/sim tests).
pub fn encode_newlink_frame(seq: u32, link: &LinkMessage) -> Result<Vec<u8>> {
    validate_iface_name(&link.name)?;
    let mut out = Vec::with_capacity(NLMSG_HDRLEN + 16 + 48);
    NlMsgHeader {
        len: 0,
        kind: NlMsgType::NewLink,
        flags: 0,
        seq,
        pid: 0,
    }
    .encode(&mut out);
    // struct ifinfomsg (16 bytes)
    out.push(AF_UNSPEC);
    out.push(0);
    out.extend_from_slice(&1u16.to_ne_bytes()); // ARPHRD_ETHER
    out.extend_from_slice(&(link.index as i32).to_ne_bytes());
    out.extend_from_slice(&link.flags.to_ne_bytes());
    out.extend_from_slice(&0u32.to_ne_bytes()); // ifi_change

    let mut name_nul = link.name.as_bytes().to_vec();
    name_nul.push(0);
    push_rtattr(&mut out, IFLA_IFNAME, &name_nul)?;
    push_rtattr(&mut out, IFLA_MTU, &link.mtu.to_ne_bytes())?;
    push_rtattr(&mut out, IFLA_ADDRESS, &link.mac.0)?;
    let oper = match link.oper_state {
        LinkOperState::Down => 2u8,
        LinkOperState::LowerLayerDown => 3u8,
        LinkOperState::Dormant => 5u8,
        LinkOperState::Up => 6u8,
        LinkOperState::Unknown => 0u8,
    };
    push_rtattr(&mut out, IFLA_OPERSTATE, &[oper])?;
    finalize_nlmsg(&mut out)?;
    Ok(out)
}

fn parse_rtattrs(mut slice: &[u8]) -> Result<Vec<RtAttr>> {
    let mut attrs = Vec::new();
    while !slice.is_empty() {
        if slice.len() < NLA_HDRLEN {
            return Err(Error::CorruptFrame);
        }
        let rta_len = u16::from_ne_bytes([slice[0], slice[1]]) as usize;
        let rta_type = u16::from_ne_bytes([slice[2], slice[3]]);
        if rta_len < NLA_HDRLEN || rta_len > slice.len() {
            return Err(Error::CorruptFrame);
        }
        attrs.push(RtAttr {
            rta_type,
            payload: slice[NLA_HDRLEN..rta_len].to_vec(),
        });
        let step = nl_align4(rta_len);
        if step >= slice.len() {
            break;
        }
        slice = &slice[step..];
    }
    Ok(attrs)
}

fn decode_link(body: &[u8]) -> Result<LinkMessage> {
    if body.len() < 16 {
        return Err(Error::CorruptFrame);
    }
    let index_i32 = i32::from_ne_bytes([body[4], body[5], body[6], body[7]]);
    if index_i32 < 0 {
        return Err(Error::CorruptFrame);
    }
    let flags = u32::from_ne_bytes([body[8], body[9], body[10], body[11]]);
    let attrs = parse_rtattrs(&body[16..])?;

    let mut name = String::new();
    let mut mtu = 1500u32;
    let mut mac = MacAddr::ZERO;
    let mut oper_state = LinkOperState::Unknown;

    for attr in attrs {
        match attr.rta_type {
            IFLA_IFNAME => {
                let trimmed = match attr.payload.iter().position(|&b| b == 0) {
                    Some(pos) => &attr.payload[..pos],
                    None => &attr.payload,
                };
                let s = core::str::from_utf8(trimmed).map_err(|_| Error::CorruptFrame)?;
                validate_iface_name(s).map_err(|_| Error::CorruptFrame)?;
                name = s.to_owned();
            }
            IFLA_MTU if attr.payload.len() == 4 => {
                mtu = u32::from_ne_bytes([
                    attr.payload[0],
                    attr.payload[1],
                    attr.payload[2],
                    attr.payload[3],
                ]);
            }
            IFLA_ADDRESS if attr.payload.len() == 6 => {
                mac = MacAddr([
                    attr.payload[0],
                    attr.payload[1],
                    attr.payload[2],
                    attr.payload[3],
                    attr.payload[4],
                    attr.payload[5],
                ]);
            }
            IFLA_OPERSTATE if attr.payload.len() == 1 => {
                oper_state = LinkOperState::from_u8(attr.payload[0]);
            }
            _ => {}
        }
    }
    if name.is_empty() {
        return Err(Error::CorruptFrame);
    }
    Ok(LinkMessage {
        index: index_i32 as u32,
        flags,
        name,
        mtu,
        mac,
        oper_state,
    })
}

fn decode_addr(body: &[u8]) -> Result<AddrMessage> {
    if body.len() < 8 {
        return Err(Error::CorruptFrame);
    }
    let family = body[0];
    let prefix_len = body[1];
    if family != AF_INET || prefix_len > 32 {
        return Err(Error::CorruptFrame);
    }
    let index = u32::from_ne_bytes([body[4], body[5], body[6], body[7]]);
    let attrs = parse_rtattrs(&body[8..])?;
    let mut local = None;
    let mut address = None;
    for attr in attrs {
        if attr.payload.len() == 4 {
            let ip = Ipv4Addr([
                attr.payload[0],
                attr.payload[1],
                attr.payload[2],
                attr.payload[3],
            ]);
            match attr.rta_type {
                IFA_LOCAL => local = Some(ip),
                IFA_ADDRESS => address = Some(ip),
                _ => {}
            }
        }
    }
    Ok(AddrMessage {
        index,
        prefix_len,
        local,
        address,
    })
}

fn decode_route(body: &[u8]) -> Result<RouteMessage> {
    if body.len() < 12 {
        return Err(Error::CorruptFrame);
    }
    let family = body[0];
    let dst_len = body[1];
    if family != AF_INET || dst_len > 32 {
        return Err(Error::CorruptFrame);
    }
    let attrs = parse_rtattrs(&body[12..])?;
    let mut dst = Ipv4Addr::UNSPECIFIED;
    let mut gateway = None;
    let mut oif = None;
    let mut metric = 0u32;
    for attr in attrs {
        match attr.rta_type {
            RTA_DST if attr.payload.len() == 4 => {
                dst = Ipv4Addr([
                    attr.payload[0],
                    attr.payload[1],
                    attr.payload[2],
                    attr.payload[3],
                ]);
            }
            RTA_GATEWAY if attr.payload.len() == 4 => {
                gateway = Some(Ipv4Addr([
                    attr.payload[0],
                    attr.payload[1],
                    attr.payload[2],
                    attr.payload[3],
                ]));
            }
            RTA_OIF if attr.payload.len() == 4 => {
                oif = Some(u32::from_ne_bytes([
                    attr.payload[0],
                    attr.payload[1],
                    attr.payload[2],
                    attr.payload[3],
                ]));
            }
            RTA_PRIORITY if attr.payload.len() == 4 => {
                metric = u32::from_ne_bytes([
                    attr.payload[0],
                    attr.payload[1],
                    attr.payload[2],
                    attr.payload[3],
                ]);
            }
            _ => {}
        }
    }
    Ok(RouteMessage {
        dst_len,
        dst,
        gateway,
        oif,
        metric,
    })
}

/// Decode one or more concatenated RTNETLINK messages from `buf`.
pub fn decode_netlink_messages(mut buf: &[u8]) -> Result<Vec<DecodedNlMsg>> {
    let mut out = Vec::new();
    while !buf.is_empty() {
        let header = NlMsgHeader::decode(buf)?;
        let msg_len = header.len as usize;
        if msg_len > buf.len() {
            return Err(Error::CorruptFrame);
        }
        let body = &buf[NLMSG_HDRLEN..msg_len];
        let msg = match header.kind {
            NlMsgType::Done => DecodedNlMsg::Done { seq: header.seq },
            NlMsgType::Error => {
                if body.len() < 4 {
                    return Err(Error::CorruptFrame);
                }
                let errno = i32::from_ne_bytes([body[0], body[1], body[2], body[3]]);
                DecodedNlMsg::Error {
                    seq: header.seq,
                    errno,
                }
            }
            NlMsgType::NewLink => DecodedNlMsg::NewLink(decode_link(body)?),
            NlMsgType::DelLink => DecodedNlMsg::DelLink(decode_link(body)?),
            NlMsgType::NewAddr => DecodedNlMsg::NewAddr(decode_addr(body)?),
            NlMsgType::NewRoute => DecodedNlMsg::NewRoute(decode_route(body)?),
            _ => DecodedNlMsg::Other { header },
        };
        out.push(msg);

        let step = nl_align4(msg_len);
        if step >= buf.len() {
            break;
        }
        buf = &buf[step..];
    }
    Ok(out)
}
