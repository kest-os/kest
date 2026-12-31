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

/// Outcome of one-shot boot-time guest network configuration (`configure_guest_net`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum GuestNetReport {
    /// No non-loopback network interface exists (e.g. `--offline` session).
    Offline,
    /// Configured via real RFC 2131 DHCPv4 lease.
    Online {
        iface: String,
        ipv4: Ipv4Cidr,
        gateway: Ipv4Addr,
        dns: Vec<Ipv4Addr>,
    },
    /// A network interface was present, but DHCPv4 did not complete in time.
    Unavailable { iface: String, reason: String },
}

/// Persist live guest network telemetry into `StateStore`.
fn publish_guest_net_state<P: kest_pal::Pal>(
    pal: &mut P,
    state: &mut kest_state::StateStore,
    status: &str,
    iface: &str,
    ipv4: &str,
    gateway: &str,
    dns: &str,
) {
    use kest_state::OwnedStateValue;
    let mut tx = state.begin();
    let ok = (|| -> Result<()> {
        tx.set("net.status", OwnedStateValue::Text(status.to_owned()))?;
        tx.set("net.default_iface", OwnedStateValue::Text(iface.to_owned()))?;
        tx.set("net.ipv4", OwnedStateValue::Text(ipv4.to_owned()))?;
        tx.set("net.gateway", OwnedStateValue::Text(gateway.to_owned()))?;
        tx.set("net.dns", OwnedStateValue::Text(dns.to_owned()))?;
        Ok(())
    })();
    if ok.is_ok()
        && let Err(err) = state.commit(pal, tx)
    {
        eprintln!("kest-net: failed to persist net state: {err}");
    }
}

/// Configure the first non-loopback network interface at boot using pure-Rust RFC 2131 DHCPv4.
///
/// A missing NIC is treated as an intentional offline session (zero delay). When a NIC is
/// present, `DhcpClient` runs a bounded DHCPv4 handshake, installs the leased IPv4 CIDR +
/// default route via RTNETLINK, writes `/etc/resolv.conf` atomically (rolling back kernel
/// addr/route on error), and publishes live telemetry to `kest-state` if supplied.
pub fn configure_guest_net<P: kest_pal::Pal>(
    pal: &mut P,
    state: Option<&mut kest_state::StateStore>,
) -> GuestNetReport {
    let iface = {
        let mut net = LinuxNetBackend::new(pal);
        match net.list_links_live() {
            Ok(links) => links.into_iter().find(|l| l.name != "lo"),
            Err(err) => {
                if let Some(st) = state {
                    publish_guest_net_state(pal, st, "unavailable", "none", "none", "none", "none");
                }
                return GuestNetReport::Unavailable {
                    iface: String::from("none"),
                    reason: format!("{err}"),
                };
            }
        }
    };
    let Some(link) = iface else {
        if let Some(st) = state {
            publish_guest_net_state(pal, st, "offline", "none", "none", "none", "none");
        }
        return GuestNetReport::Offline;
    };

    let name = link.name.clone();
    match acquire_dhcp_lease(pal, &link) {
        Ok((ipv4, gateway, dns_servers)) => {
            let dns_str = dns_servers
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join(",");
            if let Some(st) = state {
                publish_guest_net_state(
                    pal,
                    st,
                    "online",
                    &name,
                    &ipv4.to_string(),
                    &gateway.to_string(),
                    &dns_str,
                );
            }
            GuestNetReport::Online {
                iface: name,
                ipv4,
                gateway,
                dns: dns_servers,
            }
        }
        Err(err) => {
            if let Some(st) = state {
                publish_guest_net_state(pal, st, "unavailable", &name, "none", "none", "none");
            }
            GuestNetReport::Unavailable {
                iface: name,
                reason: format!("{err}"),
            }
        }
    }
}

fn random_dhcp_xid(now_ns: u64) -> u32 {
    use std::collections::hash_map::RandomState;
    use std::hash::{BuildHasher, Hasher};
    let mut h = RandomState::new().build_hasher();
    h.write_u64(now_ns);
    ((h.finish() as u32) ^ (now_ns as u32)) | 1
}

fn acquire_dhcp_lease<P: kest_pal::Pal>(
    pal: &mut P,
    link: &LinkInfo,
) -> Result<(Ipv4Cidr, Ipv4Addr, Vec<Ipv4Addr>)> {
    use crate::{DhcpAction, DhcpClient, DhcpConfig, DnsConfig};
    let mut net = LinuxNetBackend::new(pal);
    net.set_link_up(&link.name, true)?;
    let now = net.pal.now_monotonic_ns();
    let cfg = DhcpConfig {
        initial_retry_ns: 250_000_000,
        max_retry_ns: 1_000_000_000,
        max_request_retries: 8,
    };
    let mut client = DhcpClient::new(link.mac, random_dhcp_xid(now), cfg);
    let mut pending = client.start(now);
    for _ in 0..240 {
        match pending {
            DhcpAction::Send(packet) => net.send_dhcp(&link.name, &packet)?,
            DhcpAction::LeaseAcquired(lease) => {
                let gateway = lease.router.ok_or(Error::Unavailable)?;
                if lease.dns_servers.is_empty() {
                    return Err(Error::Unavailable);
                }
                let mut dns = DnsConfig::default();
                for server in &lease.dns_servers {
                    dns.add_server(*server)?;
                }
                net.set_ipv4(&link.name, Some(lease.cidr))?;
                if let Err(err) =
                    net.set_default_route(Some(RouteEntry::default_via(gateway, &link.name, 100)?))
                {
                    let _ = net.set_ipv4(&link.name, None);
                    return Err(err);
                }
                if let Err(err) = net
                    .pal
                    .write_atomic("/etc/resolv.conf", dns.render_resolv_conf().as_bytes())
                {
                    let _ = net.set_default_route(None);
                    let _ = net.set_ipv4(&link.name, None);
                    return Err(err);
                }
                return Ok((lease.cidr, gateway, lease.dns_servers));
            }
            _ => {}
        }
        net.pal.sleep_ns(15_000_000);
        let now = net.pal.now_monotonic_ns();
        pending = DhcpAction::None;
        // Drain all queued UDP packets so broadcast traffic from other LAN hosts never starves retries.
        for _ in 0..32 {
            match net.recv_dhcp(&link.name)? {
                Some(packet) => {
                    let act = client.handle_packet(&packet, now);
                    if !matches!(act, DhcpAction::None) {
                        pending = act;
                        break;
                    }
                }
                None => break,
            }
        }
        if matches!(pending, DhcpAction::None) {
            pending = client.tick(now);
        }
    }
    Err(Error::TimedOut)
}
