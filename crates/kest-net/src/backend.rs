//! Network backend trait, deterministic simulator, and `kest-pal::Net` adapter.

use std::collections::{BTreeMap, VecDeque};

use kest_pal::{Net, NetInterface};
use kest_proto::{Error, Result};

use crate::dhcp::{DhcpMessageType, DhcpPacket, decode_dhcp_packet, encode_dhcp_packet};
use crate::types::{Ipv4Addr, Ipv4Cidr, LinkInfo, LinkOperState, MacAddr, RouteEntry};

/// Abstract low-level network transport & link operations.
pub trait NetBackend {
    fn list_links(&self) -> Result<Vec<LinkInfo>>;
    fn set_link_up(&mut self, iface: &str, up: bool) -> Result<()>;
    fn set_ipv4(&mut self, iface: &str, cidr: Option<Ipv4Cidr>) -> Result<()>;
    fn set_default_route(&mut self, route: Option<RouteEntry>) -> Result<()>;
    fn routes(&self) -> Vec<RouteEntry>;
    fn send_dhcp(&mut self, iface: &str, pkt: &DhcpPacket) -> Result<()>;
    fn recv_dhcp(&mut self, iface: &str) -> Result<Option<DhcpPacket>>;
}

/// Fault-injection controls for deterministic simulation testing.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SimFaults {
    /// Drop the next N DHCP packets sent by the client.
    pub drop_next_dhcp_sends: u32,
    /// Respond with DHCPNAK to the next N DHCPREQUEST packets.
    pub nak_next_requests: u32,
    /// Reject `set_link_up` calls with `Error::Io`.
    pub fail_set_up: bool,
}

/// In-memory deterministic DHCPv4 server used by [`SimNetBackend`].
#[derive(Clone, Debug)]
pub struct SimDhcpServer {
    pub server_id: Ipv4Addr,
    pub offer_ip: Ipv4Addr,
    pub subnet_mask: Ipv4Addr,
    pub router: Option<Ipv4Addr>,
    pub dns_servers: Vec<Ipv4Addr>,
    pub lease_time_secs: u32,
}

impl Default for SimDhcpServer {
    fn default() -> Self {
        Self {
            server_id: Ipv4Addr::new(10, 0, 2, 2),
            offer_ip: Ipv4Addr::new(10, 0, 2, 15),
            subnet_mask: Ipv4Addr::new(255, 255, 255, 0),
            router: Some(Ipv4Addr::new(10, 0, 2, 2)),
            dns_servers: vec![Ipv4Addr::new(10, 0, 2, 3)],
            lease_time_secs: 600,
        }
    }
}

/// Deterministic in-memory network fabric for Tier 1 DST.
#[derive(Clone, Debug, Default)]
pub struct SimNetBackend {
    links: BTreeMap<String, LinkInfo>,
    routes: Vec<RouteEntry>,
    dhcp_rx: BTreeMap<String, VecDeque<Vec<u8>>>,
    pub dhcp_server: Option<SimDhcpServer>,
    pub faults: SimFaults,
    pub sent_dhcp_count: u64,
}

impl SimNetBackend {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn add_link(&mut self, index: u32, name: impl Into<String>, mac: MacAddr, carrier: bool) {
        let name = name.into();
        self.links.insert(
            name.clone(),
            LinkInfo {
                index,
                name,
                mac,
                up: false,
                carrier,
                oper_state: if carrier {
                    LinkOperState::Down
                } else {
                    LinkOperState::LowerLayerDown
                },
                mtu: 1500,
                ipv4: None,
            },
        );
    }

    pub fn set_carrier(&mut self, iface: &str, carrier: bool) -> Result<()> {
        let link = self.links.get_mut(iface).ok_or(Error::NotFound)?;
        link.carrier = carrier;
        link.oper_state = match (link.up, carrier) {
            (true, true) => LinkOperState::Up,
            (true, false) => LinkOperState::LowerLayerDown,
            (false, _) => LinkOperState::Down,
        };
        Ok(())
    }

    pub fn push_dhcp_reply(&mut self, iface: &str, pkt: &DhcpPacket) -> Result<()> {
        let wire = encode_dhcp_packet(pkt)?;
        self.dhcp_rx
            .entry(iface.to_owned())
            .or_default()
            .push_back(wire);
        Ok(())
    }
}

impl NetBackend for SimNetBackend {
    fn list_links(&self) -> Result<Vec<LinkInfo>> {
        Ok(self.links.values().cloned().collect())
    }

    fn set_link_up(&mut self, iface: &str, up: bool) -> Result<()> {
        if self.faults.fail_set_up {
            return Err(Error::Io);
        }
        let link = self.links.get_mut(iface).ok_or(Error::NotFound)?;
        link.up = up;
        link.oper_state = match (up, link.carrier) {
            (true, true) => LinkOperState::Up,
            (true, false) => LinkOperState::LowerLayerDown,
            (false, _) => LinkOperState::Down,
        };
        Ok(())
    }

    fn set_ipv4(&mut self, iface: &str, cidr: Option<Ipv4Cidr>) -> Result<()> {
        let link = self.links.get_mut(iface).ok_or(Error::NotFound)?;
        link.ipv4 = cidr;
        Ok(())
    }

    fn set_default_route(&mut self, route: Option<RouteEntry>) -> Result<()> {
        self.routes.retain(|r| r.dst.prefix_len != 0);
        if let Some(r) = route {
            self.routes.push(r);
        }
        Ok(())
    }

    fn routes(&self) -> Vec<RouteEntry> {
        self.routes.clone()
    }

    fn send_dhcp(&mut self, iface: &str, pkt: &DhcpPacket) -> Result<()> {
        let link = self.links.get(iface).ok_or(Error::NotFound)?;
        if !link.up || !link.carrier {
            return Err(Error::Unavailable);
        }
        // Validate round-trip wire encoding on every simulated send.
        let wire = encode_dhcp_packet(pkt)?;
        let decoded = decode_dhcp_packet(&wire)?;
        self.sent_dhcp_count = self.sent_dhcp_count.saturating_add(1);

        if self.faults.drop_next_dhcp_sends > 0 {
            self.faults.drop_next_dhcp_sends -= 1;
            return Ok(());
        }

        let Some(srv) = self.dhcp_server.clone() else {
            return Ok(());
        };

        let reply = match decoded.msg_type {
            DhcpMessageType::Discover => Some(DhcpPacket {
                msg_type: DhcpMessageType::Offer,
                xid: decoded.xid,
                client_mac: decoded.client_mac,
                ciaddr: Ipv4Addr::UNSPECIFIED,
                yiaddr: srv.offer_ip,
                siaddr: srv.server_id,
                broadcast: decoded.broadcast,
                server_id: Some(srv.server_id),
                requested_ip: None,
                subnet_mask: Some(srv.subnet_mask),
                router: srv.router,
                dns_servers: srv.dns_servers,
                lease_time_secs: Some(srv.lease_time_secs),
                renewal_t1_secs: None,
                rebinding_t2_secs: None,
            }),
            DhcpMessageType::Request => {
                if self.faults.nak_next_requests > 0 {
                    self.faults.nak_next_requests -= 1;
                    Some(DhcpPacket {
                        msg_type: DhcpMessageType::Nak,
                        xid: decoded.xid,
                        client_mac: decoded.client_mac,
                        ciaddr: Ipv4Addr::UNSPECIFIED,
                        yiaddr: Ipv4Addr::UNSPECIFIED,
                        siaddr: srv.server_id,
                        broadcast: true,
                        server_id: Some(srv.server_id),
                        requested_ip: None,
                        subnet_mask: None,
                        router: None,
                        dns_servers: Vec::new(),
                        lease_time_secs: None,
                        renewal_t1_secs: None,
                        rebinding_t2_secs: None,
                    })
                } else {
                    Some(DhcpPacket {
                        msg_type: DhcpMessageType::Ack,
                        xid: decoded.xid,
                        client_mac: decoded.client_mac,
                        ciaddr: decoded.ciaddr,
                        yiaddr: srv.offer_ip,
                        siaddr: srv.server_id,
                        broadcast: decoded.broadcast,
                        server_id: Some(srv.server_id),
                        requested_ip: None,
                        subnet_mask: Some(srv.subnet_mask),
                        router: srv.router,
                        dns_servers: srv.dns_servers,
                        lease_time_secs: Some(srv.lease_time_secs),
                        renewal_t1_secs: None,
                        rebinding_t2_secs: None,
                    })
                }
            }
            _ => None,
        };

        if let Some(reply_pkt) = reply {
            self.push_dhcp_reply(iface, &reply_pkt)?;
        }
        Ok(())
    }

    fn recv_dhcp(&mut self, iface: &str) -> Result<Option<DhcpPacket>> {
        let Some(q) = self.dhcp_rx.get_mut(iface) else {
            return Ok(None);
        };
        let Some(wire) = q.pop_front() else {
            return Ok(None);
        };
        Ok(Some(decode_dhcp_packet(&wire)?))
    }
}

/// PAL-backed network adapter delegating link discovery & administration to `kest-pal::Net`.
pub struct PalNetBackend<'a, P: Net> {
    pal: &'a mut P,
    ipv4_cache: BTreeMap<String, Ipv4Cidr>,
    routes: Vec<RouteEntry>,
}

impl<'a, P: Net> PalNetBackend<'a, P> {
    pub fn new(pal: &'a mut P) -> Self {
        Self {
            pal,
            ipv4_cache: BTreeMap::new(),
            routes: Vec::new(),
        }
    }

    fn convert_iface(&self, idx: u32, iface: NetInterface) -> LinkInfo {
        let oper_state = match (iface.up, iface.link_detected) {
            (true, true) => LinkOperState::Up,
            (true, false) => LinkOperState::LowerLayerDown,
            (false, _) => LinkOperState::Down,
        };
        let ipv4 = self.ipv4_cache.get(&iface.name).copied();
        LinkInfo {
            index: idx,
            name: iface.name,
            mac: MacAddr::ZERO,
            up: iface.up,
            carrier: iface.link_detected,
            oper_state,
            mtu: iface.mtu,
            ipv4,
        }
    }
}

impl<P: Net> NetBackend for PalNetBackend<'_, P> {
    fn list_links(&self) -> Result<Vec<LinkInfo>> {
        let raw = self.pal.list_interfaces()?;
        Ok(raw
            .into_iter()
            .enumerate()
            .map(|(i, iface)| self.convert_iface((i + 1) as u32, iface))
            .collect())
    }

    fn set_link_up(&mut self, iface: &str, up: bool) -> Result<()> {
        self.pal.set_interface_up(iface, up)
    }

    fn set_ipv4(&mut self, iface: &str, cidr: Option<Ipv4Cidr>) -> Result<()> {
        match cidr {
            Some(c) => {
                self.ipv4_cache.insert(iface.to_owned(), c);
            }
            None => {
                self.ipv4_cache.remove(iface);
            }
        }
        Ok(())
    }

    fn set_default_route(&mut self, route: Option<RouteEntry>) -> Result<()> {
        self.routes.retain(|r| r.dst.prefix_len != 0);
        if let Some(r) = route {
            self.routes.push(r);
        }
        Ok(())
    }

    fn routes(&self) -> Vec<RouteEntry> {
        self.routes.clone()
    }

    fn send_dhcp(&mut self, _iface: &str, _pkt: &DhcpPacket) -> Result<()> {
        Err(Error::Unavailable)
    }

    fn recv_dhcp(&mut self, _iface: &str) -> Result<Option<DhcpPacket>> {
        Ok(None)
    }
}
