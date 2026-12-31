# `kest-net` Contract

## 1. Responsibility
Implements Kest's zero-dependency networking stack: pure-Rust RTNETLINK wire codec, RFC 2131 DHCPv4 client state machine, atomic DNS resolver configuration, link/route orchestration, and live `kest-state` network telemetry.

## 2. Public Interface & Invariants
- Public API:
  - Core types (`types`): `Ipv4Addr`, `Ipv4Cidr`, `MacAddr`, `LinkOperState`, `LinkInfo`, `RouteEntry`, `DnsConfig`, `WifiState`, `NetStatus`, `NetSnapshot`, `MAX_DNS_SERVERS`, `MAX_SEARCH_DOMAINS`, `MAX_IFACE_NAME_LEN`
  - RTNETLINK codec (`netlink`): `NlMsgHeader`, `NlMsgType`, `RtAttr`, `LinkMessage`, `AddrMessage`, `RouteMessage`, `encode_getlink_dump`, `encode_newaddr_v4`, `encode_route_v4`, `decode_netlink_messages`
  - DHCPv4 codec & state machine (`dhcp`): `DhcpMessageType`, `DhcpPacket`, `DhcpLease`, `DhcpState`, `DhcpAction`, `DhcpConfig`, `DhcpClient`, `encode_dhcp_packet`, `decode_dhcp_packet`
  - Backends (`backend`, `linux`): `NetBackend`, `SimFaults`, `SimDhcpServer`, `SimNetBackend`, `PalNetBackend`, `LinuxNetBackend`
  - Manager (`manager`): `AddressMode`, `InterfacePolicy`, `NetManager` (`reconcile`, `tick`, `apply_static`, `start_dhcp`, `set_link_up`, `publish_state`, `write_resolv_conf`, `snapshot`)
  - Wi-Fi 6 (`wifi`): `WifiSecurity`, `WifiProfile`, `WifiScanResult`, `WifiManager` (`add_profile`, `remove_profile`, `ingest_scan`, `connect`, `disconnect`, `publish_state`)
- Invariant 1 (Pure safe Rust & PAL purity): `#![forbid(unsafe_code)]`; zero third-party crates; zero `libc`/`rustix`/`nix`, raw syscalls, `/proc`, `/sys`, `std::fs`, or `std::time::Instant`: all time and storage cross `kest-pal` traits (`Clock`, `Storage`, `Net`).
- Invariant 2 (Strict wire safety): RTNETLINK and DHCPv4 decoders are strictly bounds-checked, reject truncated frames, misaligned/zero-length attributes, invalid magic cookies, and oversized options with `Error::CorruptFrame`, and never panic on arbitrary bytes.
- Invariant 3 (Deterministic DHCPv4 lifecycle): `DhcpClient` validates transaction ID (`xid`), client MAC, non-zero offered IP/subnet, and non-zero lease duration (`T1 < T2 < lease`); transitions (`Init` -> `Selecting` -> `Requesting` -> `Bound` -> `Renewing` -> `Rebinding` -> `Init`) are driven solely by `kest_pal::Clock::now_monotonic_ns()` with bounded exponential retry backoff.
- Invariant 4 (Fail-closed DNS & transactional `kest-state` sync): `DnsConfig` rejects invalid/empty/control-char domains and persists `resolv.conf` via `Storage::write_atomic`; `NetManager::publish_state` commits a consistent snapshot of `net.*` keys in a single `StateStore` transaction so readers never observe half-updated link/IP/DNS state.

## 3. Allowed Dependencies & PAL Traits Used
- Internal crates: `kest-proto`, `kest-pal`, `kest-state`
- Third-party crates: none (`0` direct, `0` transitive)
- PAL traits: `Clock`, `Storage`, `Net`

## 4. Explicit Non-Goals
- Direct Linux syscalls, raw sockets, or `/proc`/`/sys` access (owned by `kest-pal`).
- Full WPA3/802.11 supplicant, IPv6 SLAAC/DHCPv6, WireGuard, or firewall/NAT (deferred to later milestones).
- Async runtimes, D-Bus, NetworkManager, or shell scripts.

## 5. LOC Budget
LOC budget: 3000
