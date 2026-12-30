#![forbid(unsafe_code)]

//! Kest zero-dependency networking stack.
//!
//! Provides a pure-Rust RTNETLINK wire codec, RFC 2131 DHCPv4 client state
//! machine, atomic DNS resolver configuration, deterministic simulation
//! backend, and transactional `kest-state` network telemetry publishing.

pub mod backend;
pub mod dhcp;
pub mod linux;
pub mod manager;
pub mod netlink;
pub mod types;
pub mod wifi;

pub use backend::{NetBackend, PalNetBackend, SimDhcpServer, SimFaults, SimNetBackend};
pub use dhcp::{
    DhcpAction, DhcpClient, DhcpConfig, DhcpLease, DhcpMessageType, DhcpPacket, DhcpState,
    decode_dhcp_packet, encode_dhcp_packet,
};
pub use linux::LinuxNetBackend;
pub use manager::{AddressMode, DEFAULT_RESOLV_CONF_PATH, InterfacePolicy, NetManager};
pub use netlink::{
    AddrMessage, LinkMessage, NlMsgHeader, NlMsgType, RouteMessage, RtAttr,
    decode_netlink_messages, encode_getlink_dump, encode_newaddr_v4, encode_route_v4,
};
pub use types::{
    DnsConfig, Ipv4Addr, Ipv4Cidr, LinkInfo, LinkOperState, MAX_DNS_SERVERS, MAX_IFACE_NAME_LEN,
    MAX_SEARCH_DOMAINS, MacAddr, NetSnapshot, NetStatus, RouteEntry, WifiState,
};
pub use wifi::{
    MAX_SSID_LEN, MAX_WIFI_PROFILES, WifiManager, WifiProfile, WifiScanResult, WifiSecurity,
    validate_ssid,
};
