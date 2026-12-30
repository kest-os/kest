//! Real Linux networking backend (`RTNETLINK` via `kest-pal::Net` + safe UDP DHCPv4).

use std::collections::BTreeMap;
use std::io::ErrorKind;
use std::net::UdpSocket;

use kest_pal::Net;
use kest_proto::{Error, Result};

use crate::backend::NetBackend;
use crate::dhcp::{
    DHCP_CLIENT_PORT, DHCP_SERVER_PORT, DhcpPacket, decode_dhcp_packet, encode_dhcp_packet,
};
use crate::netlink::{
    DecodedNlMsg, decode_netlink_messages, encode_getlink_dump, encode_newaddr_v4, encode_route_v4,
};
use crate::types::{Ipv4Addr, Ipv4Cidr, LinkInfo, RouteEntry};

/// Live Linux `NetBackend` using `kest-pal::Net::rtnetlink_exchange` and safe UDP sockets.
pub struct LinuxNetBackend<'a, P: Net> {
    pal: &'a mut P,
    seq: u32,
    ipv4_cache: BTreeMap<String, Ipv4Cidr>,
    routes: Vec<RouteEntry>,
    dhcp_sock: Option<UdpSocket>,
    bcast_route_oif: Option<u32>,
}

impl<'a, P: Net> LinuxNetBackend<'a, P> {
    pub fn new(pal: &'a mut P) -> Self {
        Self {
            pal,
            seq: 1,
            ipv4_cache: BTreeMap::new(),
            routes: Vec::new(),
            dhcp_sock: None,
            bcast_route_oif: None,
        }
    }

    fn next_seq(&mut self) -> u32 {
        let s = self.seq;
        self.seq = self.seq.wrapping_add(1).max(1);
        s
    }

    fn query_links(&mut self) -> Result<Vec<LinkInfo>> {
        let req = encode_getlink_dump(self.next_seq());
        let raw = self.pal.rtnetlink_exchange(&req)?;
        let msgs = decode_netlink_messages(&raw)?;
        let mut out = Vec::new();
        for msg in msgs {
            if let DecodedNlMsg::NewLink(link) = msg {
                let ipv4 = self.ipv4_cache.get(&link.name).copied();
                out.push(LinkInfo {
                    index: link.index,
                    name: link.name.clone(),
                    mac: link.mac,
                    up: link.is_up(),
                    carrier: link.has_carrier(),
                    oper_state: link.oper_state,
                    mtu: link.mtu,
                    ipv4,
                });
            }
        }
        Ok(out)
    }

    fn check_nl_ack(raw: &[u8]) -> Result<()> {
        for msg in decode_netlink_messages(raw)? {
            if let DecodedNlMsg::Error { errno, .. } = msg
                && errno != 0
                && errno != -17
            // ignore EEXIST (-17) on idempotent addr/route replace
            {
                return Err(Error::Io);
            }
        }
        Ok(())
    }

    fn ensure_dhcp_socket(&mut self) -> Result<()> {
        if self.dhcp_sock.is_some() {
            return Ok(());
        }
        let sock = UdpSocket::bind(("0.0.0.0", DHCP_CLIENT_PORT)).map_err(|_| Error::Io)?;
        sock.set_broadcast(true).map_err(|_| Error::Io)?;
        sock.set_nonblocking(true).map_err(|_| Error::Io)?;
        self.dhcp_sock = Some(sock);
        Ok(())
    }

    fn ensure_bcast_route(&mut self, ifindex: u32) -> Result<()> {
        if self.bcast_route_oif == Some(ifindex) {
            return Ok(());
        }
        let req = encode_route_v4(
            self.next_seq(),
            false,
            Ipv4Addr::BROADCAST,
            32,
            None,
            ifindex,
            0,
        )?;
        let resp = self.pal.rtnetlink_exchange(&req)?;
        Self::check_nl_ack(&resp)?;
        self.bcast_route_oif = Some(ifindex);
        Ok(())
    }

    /// Snapshot live kernel links directly via `RTM_GETLINK`.
    pub fn list_links_live(&mut self) -> Result<Vec<LinkInfo>> {
        self.query_links()
    }
}

impl<P: Net> NetBackend for LinuxNetBackend<'_, P> {
    fn list_links(&self) -> Result<Vec<LinkInfo>> {
        // `NetBackend::list_links` takes `&self`; `LinuxNetBackend` caches via `list_links_live`,
        // or falls back to `pal.list_interfaces()` when read-only.
        self.pal.list_interfaces().map(|ifaces| {
            ifaces
                .into_iter()
                .enumerate()
                .map(|(i, iface)| LinkInfo {
                    index: (i + 1) as u32,
                    name: iface.name.clone(),
                    mac: crate::types::MacAddr::ZERO,
                    up: iface.up,
                    carrier: iface.link_detected,
                    oper_state: if iface.up && iface.link_detected {
                        crate::types::LinkOperState::Up
                    } else {
                        crate::types::LinkOperState::Down
                    },
                    mtu: iface.mtu,
                    ipv4: self.ipv4_cache.get(&iface.name).copied(),
                })
                .collect()
        })
    }

    fn set_link_up(&mut self, iface: &str, up: bool) -> Result<()> {
        self.pal.set_interface_up(iface, up)
    }

    fn set_ipv4(&mut self, iface: &str, cidr: Option<Ipv4Cidr>) -> Result<()> {
        let links = self.query_links()?;
        let link = links
            .iter()
            .find(|l| l.name == iface)
            .ok_or(Error::NotFound)?;
        if let Some(c) = cidr {
            let req = encode_newaddr_v4(self.next_seq(), link.index, c.addr, c.prefix_len)?;
            let resp = self.pal.rtnetlink_exchange(&req)?;
            Self::check_nl_ack(&resp)?;
            self.ipv4_cache.insert(iface.to_owned(), c);
        } else {
            self.ipv4_cache.remove(iface);
        }
        Ok(())
    }

    fn set_default_route(&mut self, route: Option<RouteEntry>) -> Result<()> {
        self.routes.retain(|r| r.dst.prefix_len != 0);
        if let Some(r) = route {
            let links = self.query_links()?;
            let link = links
                .iter()
                .find(|l| l.name == r.iface)
                .ok_or(Error::NotFound)?;
            let req = encode_route_v4(
                self.next_seq(),
                false,
                Ipv4Addr::UNSPECIFIED,
                0,
                r.gateway,
                link.index,
                r.metric,
            )?;
            let resp = self.pal.rtnetlink_exchange(&req)?;
            Self::check_nl_ack(&resp)?;
            self.routes.push(r);
        }
        Ok(())
    }

    fn routes(&self) -> Vec<RouteEntry> {
        self.routes.clone()
    }

    fn send_dhcp(&mut self, iface: &str, pkt: &DhcpPacket) -> Result<()> {
        let links = self.query_links()?;
        let link = links
            .iter()
            .find(|l| l.name == iface)
            .ok_or(Error::NotFound)?;
        self.ensure_bcast_route(link.index)?;
        self.ensure_dhcp_socket()?;
        let wire = encode_dhcp_packet(pkt)?;
        let sock = self.dhcp_sock.as_ref().ok_or(Error::Io)?;
        sock.send_to(&wire, ("255.255.255.255", DHCP_SERVER_PORT))
            .map_err(|_| Error::Io)?;
        Ok(())
    }

    fn recv_dhcp(&mut self, _iface: &str) -> Result<Option<DhcpPacket>> {
        let Some(sock) = self.dhcp_sock.as_ref() else {
            return Ok(None);
        };
        let mut buf = [0u8; 1500];
        match sock.recv_from(&mut buf) {
            Ok((n, _)) => match decode_dhcp_packet(&buf[..n]) {
                Ok(pkt) => Ok(Some(pkt)),
                Err(_) => Ok(None),
            },
            Err(e) if e.kind() == ErrorKind::WouldBlock => Ok(None),
            Err(_) => Err(Error::Io),
        }
    }
}
