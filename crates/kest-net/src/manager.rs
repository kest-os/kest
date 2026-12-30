//! Network manager orchestrating links, DHCPv4, DNS persistence, and `kest-state` sync.

use std::collections::BTreeMap;

use kest_pal::{Clock, Storage};
use kest_proto::{Error, Result};
use kest_state::{OwnedStateValue, StateStore};

use crate::backend::NetBackend;
use crate::dhcp::{DhcpAction, DhcpClient, DhcpConfig, DhcpLease, DhcpState};
use crate::types::{
    DnsConfig, Ipv4Addr, Ipv4Cidr, LinkInfo, NetSnapshot, NetStatus, RouteEntry, WifiState,
    validate_iface_name,
};

pub const DEFAULT_RESOLV_CONF_PATH: &str = "/etc/resolv.conf";

/// IPv4 addressing policy for an interface.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AddressMode {
    Disabled,
    Dhcp,
    Static {
        cidr: Ipv4Cidr,
        gateway: Option<Ipv4Addr>,
        dns: DnsConfig,
    },
}

/// Desired policy for a managed interface.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InterfacePolicy {
    pub name: String,
    pub mode: AddressMode,
    pub metric: u32,
}

impl InterfacePolicy {
    pub fn dhcp(name: impl Into<String>, metric: u32) -> Result<Self> {
        let name = name.into();
        validate_iface_name(&name)?;
        Ok(Self {
            name,
            mode: AddressMode::Dhcp,
            metric,
        })
    }

    pub fn static_v4(
        name: impl Into<String>,
        cidr: Ipv4Cidr,
        gateway: Option<Ipv4Addr>,
        dns: DnsConfig,
        metric: u32,
    ) -> Result<Self> {
        let name = name.into();
        validate_iface_name(&name)?;
        Ok(Self {
            name,
            mode: AddressMode::Static { cidr, gateway, dns },
            metric,
        })
    }
}

/// High-level Kest network orchestrator.
pub struct NetManager {
    policies: BTreeMap<String, InterfacePolicy>,
    dhcp_clients: BTreeMap<String, DhcpClient>,
    dhcp_cfg: DhcpConfig,
    next_xid: u32,
    resolv_conf_path: String,
    dns: DnsConfig,
    wifi: WifiState,
    last_snapshot: NetSnapshot,
}

impl NetManager {
    pub fn new(dhcp_cfg: DhcpConfig, resolv_conf_path: impl Into<String>) -> Self {
        Self {
            policies: BTreeMap::new(),
            dhcp_clients: BTreeMap::new(),
            dhcp_cfg,
            next_xid: 0x4b45_5301,
            resolv_conf_path: resolv_conf_path.into(),
            dns: DnsConfig::default(),
            wifi: WifiState::Unavailable,
            last_snapshot: NetSnapshot::default(),
        }
    }

    pub fn set_policy(&mut self, policy: InterfacePolicy) {
        self.policies.insert(policy.name.clone(), policy);
    }

    pub fn set_wifi_state(&mut self, wifi: WifiState) {
        self.wifi = wifi;
    }

    pub fn dhcp_state(&self, iface: &str) -> Option<DhcpState> {
        self.dhcp_clients.get(iface).map(DhcpClient::state)
    }

    pub fn snapshot(&self) -> &NetSnapshot {
        &self.last_snapshot
    }

    /// Bring an interface up or down via `backend`.
    pub fn set_link_up<B: NetBackend>(
        &mut self,
        backend: &mut B,
        iface: &str,
        up: bool,
    ) -> Result<()> {
        validate_iface_name(iface)?;
        backend.set_link_up(iface, up)?;
        if !up {
            if let Some(client) = self.dhcp_clients.get_mut(iface) {
                client.reset();
            }
            let _ = backend.set_ipv4(iface, None);
        }
        Ok(())
    }

    /// Configure static IPv4, optional default route, and DNS for `iface`.
    pub fn apply_static<B: NetBackend>(
        &mut self,
        backend: &mut B,
        iface: &str,
        cidr: Ipv4Cidr,
        gateway: Option<Ipv4Addr>,
        dns: DnsConfig,
        metric: u32,
    ) -> Result<()> {
        let policy = InterfacePolicy::static_v4(iface, cidr, gateway, dns.clone(), metric)?;
        self.dhcp_clients.remove(iface);
        backend.set_link_up(iface, true)?;
        backend.set_ipv4(iface, Some(cidr))?;
        if let Some(gw) = gateway {
            let route = RouteEntry::default_via(gw, iface, metric)?;
            backend.set_default_route(Some(route))?;
        }
        self.dns = dns;
        self.policies.insert(iface.to_owned(), policy);
        Ok(())
    }

    /// Start DHCPv4 discovery on `iface`.
    pub fn start_dhcp<B: NetBackend, C: Clock>(
        &mut self,
        backend: &mut B,
        clock: &C,
        iface: &str,
        metric: u32,
    ) -> Result<()> {
        let policy = InterfacePolicy::dhcp(iface, metric)?;
        backend.set_link_up(iface, true)?;
        let links = backend.list_links()?;
        let link = links
            .iter()
            .find(|l| l.name == iface)
            .ok_or(Error::NotFound)?;

        self.policies.insert(iface.to_owned(), policy);
        let xid = self.next_xid;
        self.next_xid = self.next_xid.wrapping_add(1).max(1);
        let mut client = DhcpClient::new(link.mac, xid, self.dhcp_cfg);
        if link.carrier {
            let action = client.start(clock.now_monotonic_ns());
            if let DhcpAction::Send(pkt) = action {
                backend.send_dhcp(iface, &pkt)?;
            }
        }
        self.dhcp_clients.insert(iface.to_owned(), client);
        Ok(())
    }

    /// Advance DHCP timers, process incoming packets, reconcile links, and update snapshot.
    pub fn tick<B: NetBackend, C: Clock>(
        &mut self,
        backend: &mut B,
        clock: &C,
    ) -> Result<&NetSnapshot> {
        let now_ns = clock.now_monotonic_ns();
        let links = backend.list_links()?;
        let link_map: BTreeMap<String, LinkInfo> =
            links.into_iter().map(|l| (l.name.clone(), l)).collect();

        let dhcp_ifaces: Vec<String> = self
            .policies
            .values()
            .filter(|p| matches!(p.mode, AddressMode::Dhcp))
            .map(|p| p.name.clone())
            .collect();

        for iface in dhcp_ifaces {
            let Some(link) = link_map.get(&iface) else {
                continue;
            };
            let metric = self.policies.get(&iface).map_or(100, |p| p.metric);

            if !link.up || !link.carrier {
                if let Some(client) = self.dhcp_clients.get_mut(&iface)
                    && client.state() != DhcpState::Init
                {
                    client.reset();
                    let _ = backend.set_ipv4(&iface, None);
                    let _ = backend.set_default_route(None);
                }
                continue;
            }

            if !self.dhcp_clients.contains_key(&iface) {
                let xid = self.next_xid;
                self.next_xid = self.next_xid.wrapping_add(1).max(1);
                self.dhcp_clients
                    .insert(iface.clone(), DhcpClient::new(link.mac, xid, self.dhcp_cfg));
            }

            // Start discovery if link just gained carrier while in Init.
            let initial_action = {
                let client = self.dhcp_clients.get_mut(&iface).unwrap();
                if client.state() == DhcpState::Init {
                    client.start(now_ns)
                } else {
                    client.tick(now_ns)
                }
            };
            self.apply_dhcp_action(backend, &iface, metric, initial_action)?;

            // Drain any pending DHCP responses (bounded per tick).
            for _ in 0..8 {
                let Some(pkt) = backend.recv_dhcp(&iface)? else {
                    break;
                };
                let action = {
                    let client = self.dhcp_clients.get_mut(&iface).unwrap();
                    client.handle_packet(&pkt, now_ns)
                };
                self.apply_dhcp_action(backend, &iface, metric, action)?;
            }
        }

        self.refresh_snapshot(backend)?;
        Ok(&self.last_snapshot)
    }

    fn apply_dhcp_action<B: NetBackend>(
        &mut self,
        backend: &mut B,
        iface: &str,
        metric: u32,
        action: DhcpAction,
    ) -> Result<()> {
        match action {
            DhcpAction::None => Ok(()),
            DhcpAction::Send(pkt) => backend.send_dhcp(iface, &pkt),
            DhcpAction::LeaseAcquired(lease) => self.install_lease(backend, iface, metric, &lease),
            DhcpAction::LeaseExpired { send_discover } => {
                backend.set_ipv4(iface, None)?;
                backend.set_default_route(None)?;
                self.dns = DnsConfig::default();
                backend.send_dhcp(iface, &send_discover)
            }
        }
    }

    fn install_lease<B: NetBackend>(
        &mut self,
        backend: &mut B,
        iface: &str,
        metric: u32,
        lease: &DhcpLease,
    ) -> Result<()> {
        backend.set_ipv4(iface, Some(lease.cidr))?;
        if let Some(gw) = lease.router {
            let route = RouteEntry::default_via(gw, iface, metric)?;
            backend.set_default_route(Some(route))?;
        } else {
            backend.set_default_route(None)?;
        }
        let mut dns = DnsConfig::default();
        for s in &lease.dns_servers {
            let _ = dns.add_server(*s);
        }
        self.dns = dns;
        Ok(())
    }

    fn refresh_snapshot<B: NetBackend>(&mut self, backend: &B) -> Result<()> {
        let links = backend.list_links()?;
        let routes = backend.routes();

        let default_route = routes
            .iter()
            .filter(|r| r.dst.prefix_len == 0)
            .min_by_key(|r| r.metric);

        let primary_link = default_route
            .and_then(|r| links.iter().find(|l| l.name == r.iface))
            .or_else(|| {
                links
                    .iter()
                    .find(|l| l.up && l.carrier && l.ipv4.is_some() && l.name != "lo")
            });

        let any_connecting = self.dhcp_clients.values().any(|c| {
            matches!(
                c.state(),
                DhcpState::Selecting
                    | DhcpState::Requesting
                    | DhcpState::Renewing
                    | DhcpState::Rebinding
            )
        });

        let status = if primary_link.is_some_and(|l| l.up && l.carrier && l.ipv4.is_some()) {
            NetStatus::Online
        } else if any_connecting {
            NetStatus::Connecting
        } else {
            NetStatus::Offline
        };

        self.last_snapshot = NetSnapshot {
            status,
            default_iface: primary_link.map(|l| l.name.clone()),
            ipv4: primary_link.and_then(|l| l.ipv4),
            gateway: default_route.and_then(|r| r.gateway),
            dns: self.dns.clone(),
            links,
            routes,
            wifi: self.wifi.clone(),
        };
        Ok(())
    }

    /// Persist the active DNS configuration atomically via `kest-pal::Storage`.
    pub fn write_resolv_conf<S: Storage>(&self, storage: &mut S) -> Result<()> {
        let rendered = self.dns.render_resolv_conf();
        storage.write_atomic(&self.resolv_conf_path, rendered.as_bytes())
    }

    /// Publish the current [`NetSnapshot`] into `kest-state` in a single atomic transaction.
    pub fn publish_state<P: Storage + Clock>(
        &self,
        pal: &mut P,
        store: &mut StateStore,
    ) -> Result<()> {
        let snap = &self.last_snapshot;
        let mut tx = store.begin();

        tx.set("net.status", OwnedStateValue::text(snap.status.as_str())?)?;
        match &snap.default_iface {
            Some(iface) => {
                tx.set("net.default_iface", OwnedStateValue::text(iface.clone())?)?;
            }
            None => {
                tx.delete("net.default_iface")?;
            }
        }
        match snap.ipv4 {
            Some(cidr) => {
                tx.set("net.ipv4", OwnedStateValue::text(cidr.to_string())?)?;
            }
            None => {
                tx.delete("net.ipv4")?;
            }
        }
        match snap.gateway {
            Some(gw) => {
                tx.set("net.gateway", OwnedStateValue::text(gw.to_string())?)?;
            }
            None => {
                tx.delete("net.gateway")?;
            }
        }
        let dns_list = snap
            .dns
            .servers
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(",");
        if dns_list.is_empty() {
            tx.delete("net.dns")?;
        } else {
            tx.set("net.dns", OwnedStateValue::text(dns_list)?)?;
        }

        for link in &snap.links {
            let prefix = format!("net.iface.{}", link.name);
            let k_up = format!("{prefix}.up");
            let k_carrier = format!("{prefix}.carrier");
            let k_mtu = format!("{prefix}.mtu");
            let k_ipv4 = format!("{prefix}.ipv4");
            tx.set(&k_up, OwnedStateValue::Bool(link.up))?;
            tx.set(&k_carrier, OwnedStateValue::Bool(link.carrier))?;
            tx.set(&k_mtu, OwnedStateValue::Int(i64::from(link.mtu)))?;
            match link.ipv4 {
                Some(cidr) => {
                    tx.set(&k_ipv4, OwnedStateValue::text(cidr.to_string())?)?;
                }
                None => {
                    tx.delete(&k_ipv4)?;
                }
            }
            if let Some(dhcp) = self.dhcp_clients.get(&link.name) {
                let k_dhcp = format!("{prefix}.dhcp_state");
                tx.set(&k_dhcp, OwnedStateValue::text(dhcp.state().as_str())?)?;
            }
        }

        let _ = store.commit(pal, tx)?;
        Ok(())
    }
}
