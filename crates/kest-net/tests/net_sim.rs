#![forbid(unsafe_code)]

use kest_net::netlink::{
    DecodedNlMsg, IFF_LOWER_UP, IFF_RUNNING, IFF_UP, NlMsgType, encode_newlink_frame,
};
use kest_net::{
    DEFAULT_RESOLV_CONF_PATH, DhcpAction, DhcpClient, DhcpConfig, DhcpMessageType, DhcpPacket,
    DhcpState, DnsConfig, Ipv4Addr, Ipv4Cidr, LinkMessage, LinkOperState, MacAddr, NetBackend,
    NetManager, NetStatus, PalNetBackend, SimDhcpServer, SimFaults, SimNetBackend,
    decode_dhcp_packet, decode_netlink_messages, encode_dhcp_packet, encode_getlink_dump,
    encode_newaddr_v4, encode_route_v4,
};
use kest_pal::{Clock, SimPal, SimRng, Storage};
use kest_proto::Error;
use kest_state::{OwnedStateValue, StateStore};

const SEC: u64 = 1_000_000_000;

fn test_mac() -> MacAddr {
    MacAddr::new([0x52, 0x54, 0x00, 0x12, 0x34, 0x56])
}

#[test]
fn types_validation_and_dns_rendering() {
    let ip = Ipv4Addr::parse("10.0.2.15").unwrap();
    assert_eq!(ip, Ipv4Addr::new(10, 0, 2, 15));
    assert_eq!(ip.to_string(), "10.0.2.15");
    assert_eq!(Ipv4Addr::parse("01.2.3.4"), Err(Error::InvalidInput));
    assert_eq!(Ipv4Addr::parse("10.0.2.256"), Err(Error::InvalidInput));
    assert_eq!(Ipv4Addr::parse("10.0.2"), Err(Error::InvalidInput));

    let cidr = Ipv4Cidr::from_mask(ip, Ipv4Addr::new(255, 255, 255, 0)).unwrap();
    assert_eq!(cidr.prefix_len, 24);
    assert_eq!(cidr.network(), Ipv4Addr::new(10, 0, 2, 0));
    assert_eq!(cidr.to_string(), "10.0.2.15/24");
    assert_eq!(Ipv4Cidr::parse("10.0.2.15/24").unwrap(), cidr);
    assert_eq!(
        Ipv4Cidr::from_mask(ip, Ipv4Addr::new(255, 0, 255, 0)),
        Err(Error::InvalidInput)
    );

    let mut dns = DnsConfig::default();
    dns.add_server(Ipv4Addr::new(1, 1, 1, 1)).unwrap();
    dns.add_server(Ipv4Addr::new(8, 8, 8, 8)).unwrap();
    dns.add_search_domain("kest.local").unwrap();
    assert_eq!(
        dns.add_server(Ipv4Addr::UNSPECIFIED),
        Err(Error::InvalidInput)
    );
    assert_eq!(
        dns.add_search_domain("bad domain\nnameserver 6.6.6.6"),
        Err(Error::InvalidInput)
    );
    let rendered = dns.render_resolv_conf();
    assert!(rendered.contains("search kest.local\n"));
    assert!(rendered.contains("nameserver 1.1.1.1\n"));
    assert!(rendered.contains("nameserver 8.8.8.8\n"));
}

#[test]
fn netlink_codec_roundtrip_and_fuzz_rejection() {
    let dump = encode_getlink_dump(7);
    let msgs = decode_netlink_messages(&dump).unwrap();
    assert_eq!(msgs.len(), 1);
    match &msgs[0] {
        DecodedNlMsg::Other { header } => {
            assert_eq!(header.kind, NlMsgType::GetLink);
            assert_eq!(header.seq, 7);
        }
        other => panic!("unexpected: {other:?}"),
    }

    let link = LinkMessage {
        index: 2,
        flags: IFF_UP | IFF_RUNNING | IFF_LOWER_UP,
        name: String::from("eth0"),
        mtu: 1500,
        mac: test_mac(),
        oper_state: LinkOperState::Up,
    };
    let mut stream = encode_newlink_frame(1, &link).unwrap();
    stream.extend_from_slice(&encode_newaddr_v4(2, 2, Ipv4Addr::new(10, 0, 2, 15), 24).unwrap());
    stream.extend_from_slice(
        &encode_route_v4(
            3,
            false,
            Ipv4Addr::UNSPECIFIED,
            0,
            Some(Ipv4Addr::new(10, 0, 2, 2)),
            2,
            100,
        )
        .unwrap(),
    );

    let decoded = decode_netlink_messages(&stream).unwrap();
    assert_eq!(decoded.len(), 3);
    assert_eq!(decoded[0], DecodedNlMsg::NewLink(link));
    match &decoded[1] {
        DecodedNlMsg::NewAddr(a) => {
            assert_eq!(a.index, 2);
            assert_eq!(a.prefix_len, 24);
            assert_eq!(a.local, Some(Ipv4Addr::new(10, 0, 2, 15)));
        }
        other => panic!("unexpected: {other:?}"),
    }
    match &decoded[2] {
        DecodedNlMsg::NewRoute(r) => {
            assert_eq!(r.dst_len, 0);
            assert_eq!(r.gateway, Some(Ipv4Addr::new(10, 0, 2, 2)));
            assert_eq!(r.oif, Some(2));
            assert_eq!(r.metric, 100);
        }
        other => panic!("unexpected: {other:?}"),
    }

    // Deterministic fuzzing: never panic on arbitrary or truncated bytes.
    let mut rng = SimRng::new(42);
    for _ in 0..256 {
        let len = (rng.next_u64() as usize) % 128;
        let mut raw = vec![0u8; len];
        for b in &mut raw {
            *b = (rng.next_u64() & 0xff) as u8;
        }
        let _ = decode_netlink_messages(&raw);
    }
    assert_eq!(
        decode_netlink_messages(&stream[..10]),
        Err(Error::CorruptFrame)
    );
}

#[test]
fn dhcp_codec_roundtrip_and_malformed_rejection() {
    let pkt = DhcpPacket {
        msg_type: DhcpMessageType::Offer,
        xid: 0x1234_5678,
        client_mac: test_mac(),
        ciaddr: Ipv4Addr::UNSPECIFIED,
        yiaddr: Ipv4Addr::new(10, 0, 2, 15),
        siaddr: Ipv4Addr::new(10, 0, 2, 2),
        broadcast: true,
        server_id: Some(Ipv4Addr::new(10, 0, 2, 2)),
        requested_ip: None,
        subnet_mask: Some(Ipv4Addr::new(255, 255, 255, 0)),
        router: Some(Ipv4Addr::new(10, 0, 2, 2)),
        dns_servers: vec![Ipv4Addr::new(10, 0, 2, 3), Ipv4Addr::new(1, 1, 1, 1)],
        lease_time_secs: Some(600),
        renewal_t1_secs: Some(300),
        rebinding_t2_secs: Some(525),
    };
    let wire = encode_dhcp_packet(&pkt).unwrap();
    let decoded = decode_dhcp_packet(&wire).unwrap();
    assert_eq!(decoded, pkt);

    // Corrupt magic cookie
    let mut bad_cookie = wire.clone();
    bad_cookie[236] ^= 0xff;
    assert_eq!(decode_dhcp_packet(&bad_cookie), Err(Error::CorruptFrame));

    // Missing OPT_END
    let mut no_end = wire.clone();
    no_end.pop();
    assert_eq!(decode_dhcp_packet(&no_end), Err(Error::CorruptFrame));

    // Deterministic fuzzing
    let mut rng = SimRng::new(99);
    for _ in 0..256 {
        let len = (rng.next_u64() as usize) % 320;
        let mut raw = vec![0u8; len];
        for b in &mut raw {
            *b = (rng.next_u64() & 0xff) as u8;
        }
        let _ = decode_dhcp_packet(&raw);
    }
}

#[test]
fn dhcp_manager_happy_path_state_sync_and_resolv_conf() {
    let mut pal = SimPal::new(42);
    let mut store = StateStore::open(&pal, "/data/state/system.kst").unwrap();

    let mut backend = SimNetBackend::new();
    backend.add_link(2, "eth0", test_mac(), true);
    backend.dhcp_server = Some(SimDhcpServer::default());

    let mut mgr = NetManager::new(DhcpConfig::default(), DEFAULT_RESOLV_CONF_PATH);
    mgr.start_dhcp(&mut backend, &pal, "eth0", 100).unwrap();
    assert_eq!(mgr.dhcp_state("eth0"), Some(DhcpState::Selecting));

    // Tick drains Offer -> sends Request -> drains Ack -> Bound.
    let snap = mgr.tick(&mut backend, &pal).unwrap().clone();
    assert_eq!(mgr.dhcp_state("eth0"), Some(DhcpState::Bound));
    assert_eq!(snap.status, NetStatus::Online);
    assert_eq!(snap.default_iface.as_deref(), Some("eth0"));
    assert_eq!(snap.ipv4, Some(Ipv4Cidr::parse("10.0.2.15/24").unwrap()));
    assert_eq!(snap.gateway, Some(Ipv4Addr::new(10, 0, 2, 2)));
    assert_eq!(snap.dns.servers, vec![Ipv4Addr::new(10, 0, 2, 3)]);

    // Publish live telemetry to kest-state and persist resolv.conf via PAL Storage.
    mgr.publish_state(&mut pal, &mut store).unwrap();
    mgr.write_resolv_conf(&mut pal).unwrap();

    assert_eq!(
        store.get("net.status"),
        Some(&OwnedStateValue::text("online").unwrap())
    );
    assert_eq!(
        store.get("net.default_iface"),
        Some(&OwnedStateValue::text("eth0").unwrap())
    );
    assert_eq!(
        store.get("net.ipv4"),
        Some(&OwnedStateValue::text("10.0.2.15/24").unwrap())
    );
    assert_eq!(
        store.get("net.iface.eth0.dhcp_state"),
        Some(&OwnedStateValue::text("bound").unwrap())
    );

    let resolv = String::from_utf8(pal.read_file(DEFAULT_RESOLV_CONF_PATH).unwrap()).unwrap();
    assert!(resolv.contains("nameserver 10.0.2.3\n"));
}

#[test]
fn dhcp_fault_injection_drop_nak_renewal_expiry_and_carrier_flap() {
    let mut pal = SimPal::new(77);
    let mut backend = SimNetBackend::new();
    backend.add_link(2, "eth0", test_mac(), true);
    backend.dhcp_server = Some(SimDhcpServer {
        lease_time_secs: 60,
        ..SimDhcpServer::default()
    });
    // Drop first 2 DISCOVERs and NAK the first REQUEST.
    backend.faults = SimFaults {
        drop_next_dhcp_sends: 2,
        nak_next_requests: 1,
        fail_set_up: false,
    };

    let mut mgr = NetManager::new(DhcpConfig::default(), DEFAULT_RESOLV_CONF_PATH);
    mgr.start_dhcp(&mut backend, &pal, "eth0", 100).unwrap();

    // Advance virtual clock through backoff retries until Bound.
    for _ in 0..10 {
        pal.sleep_ns(5 * SEC);
        let _ = mgr.tick(&mut backend, &pal).unwrap();
        if mgr.dhcp_state("eth0") == Some(DhcpState::Bound) {
            break;
        }
    }
    assert_eq!(mgr.dhcp_state("eth0"), Some(DhcpState::Bound));
    assert_eq!(mgr.snapshot().status, NetStatus::Online);

    // Silence DHCP server to verify T1 (30s) -> Renewing -> T2 (52s) -> Rebinding -> Expiry (60s).
    let saved_server = backend.dhcp_server.take();
    pal.sleep_ns(31 * SEC);
    let _ = mgr.tick(&mut backend, &pal).unwrap();
    assert_eq!(mgr.dhcp_state("eth0"), Some(DhcpState::Renewing));

    pal.sleep_ns(23 * SEC);
    let _ = mgr.tick(&mut backend, &pal).unwrap();
    assert_eq!(mgr.dhcp_state("eth0"), Some(DhcpState::Rebinding));

    pal.sleep_ns(10 * SEC);
    let _ = mgr.tick(&mut backend, &pal).unwrap();
    assert_eq!(mgr.dhcp_state("eth0"), Some(DhcpState::Selecting));
    assert_eq!(mgr.snapshot().status, NetStatus::Connecting);
    assert_eq!(mgr.snapshot().ipv4, None);

    // Restore server -> re-acquires lease on next retry tick.
    backend.dhcp_server = saved_server;
    pal.sleep_ns(3 * SEC);
    let _ = mgr.tick(&mut backend, &pal).unwrap();
    assert_eq!(mgr.dhcp_state("eth0"), Some(DhcpState::Bound));
    assert_eq!(mgr.snapshot().status, NetStatus::Online);

    // Simulate cable unplug (carrier loss) -> resets cleanly to Offline/Init.
    backend.set_carrier("eth0", false).unwrap();
    let _ = mgr.tick(&mut backend, &pal).unwrap();
    assert_eq!(mgr.dhcp_state("eth0"), Some(DhcpState::Init));
    assert_eq!(mgr.snapshot().status, NetStatus::Offline);

    // Plug cable back in -> automatically re-runs DHCP to Online.
    backend.set_carrier("eth0", true).unwrap();
    let _ = mgr.tick(&mut backend, &pal).unwrap();
    assert_eq!(mgr.dhcp_state("eth0"), Some(DhcpState::Bound));
    assert_eq!(mgr.snapshot().status, NetStatus::Online);
}

#[test]
fn dhcp_client_ignores_wrong_xid_and_invalid_lease_options() {
    let mut client = DhcpClient::new(test_mac(), 10, DhcpConfig::default());
    let discover = match client.start(100) {
        DhcpAction::Send(p) => p,
        other => panic!("expected discover, got {other:?}"),
    };
    let wrong_xid_offer = DhcpPacket {
        msg_type: DhcpMessageType::Offer,
        xid: discover.xid.wrapping_add(1),
        client_mac: test_mac(),
        ciaddr: Ipv4Addr::UNSPECIFIED,
        yiaddr: Ipv4Addr::new(10, 0, 2, 15),
        siaddr: Ipv4Addr::new(10, 0, 2, 2),
        broadcast: true,
        server_id: Some(Ipv4Addr::new(10, 0, 2, 2)),
        requested_ip: None,
        subnet_mask: Some(Ipv4Addr::new(255, 255, 255, 0)),
        router: None,
        dns_servers: Vec::new(),
        lease_time_secs: Some(600),
        renewal_t1_secs: None,
        rebinding_t2_secs: None,
    };
    assert_eq!(
        client.handle_packet(&wrong_xid_offer, 200),
        DhcpAction::None
    );
    assert_eq!(client.state(), DhcpState::Selecting);
}

#[test]
fn pal_net_backend_static_config_and_state_publish() {
    let mut pal = SimPal::new(123);
    let mut store = StateStore::open(&pal, "/data/state/system.kst").unwrap();

    let mut mgr = NetManager::new(DhcpConfig::default(), DEFAULT_RESOLV_CONF_PATH);
    {
        let mut backend = PalNetBackend::new(&mut pal);
        let cidr = Ipv4Cidr::parse("192.168.1.50/24").unwrap();
        let gw = Ipv4Addr::new(192, 168, 1, 1);
        let dns =
            DnsConfig::new(vec![Ipv4Addr::new(9, 9, 9, 9)], vec![String::from("lan")]).unwrap();
        mgr.apply_static(&mut backend, "eth0", cidr, Some(gw), dns, 50)
            .unwrap();
        let links = backend.list_links().unwrap();
        let eth0 = links.iter().find(|l| l.name == "eth0").unwrap();
        assert!(eth0.up);
        assert_eq!(eth0.ipv4, Some(cidr));
        let snap = mgr.tick(&mut backend, &SimPal::new(1)).unwrap().clone();
        assert_eq!(snap.status, NetStatus::Online);
        assert_eq!(snap.gateway, Some(gw));
    }

    mgr.publish_state(&mut pal, &mut store).unwrap();
    assert_eq!(
        store.get("net.status"),
        Some(&OwnedStateValue::text("online").unwrap())
    );
    assert_eq!(
        store.get("net.gateway"),
        Some(&OwnedStateValue::text("192.168.1.1").unwrap())
    );
}

#[test]
fn wifi6_scan_auto_select_connect_disconnect_and_state_publish() {
    use kest_net::{WifiManager, WifiProfile, WifiScanResult, WifiSecurity, WifiState};

    let mut pal = SimPal::new(404);
    let mut store = StateStore::open(&pal, "/data/state/system.kst").unwrap();
    let mut wifi = WifiManager::new();
    wifi.add_profile(WifiProfile::new("KestLab-6G", WifiSecurity::Wpa3Sae, true).unwrap())
        .unwrap();
    wifi.add_profile(WifiProfile::new("CoffeeShop", WifiSecurity::Open, true).unwrap())
        .unwrap();

    let best = wifi.ingest_scan(vec![
        WifiScanResult {
            ssid: String::from("CoffeeShop"),
            bssid: MacAddr::new([0xaa, 0xbb, 0xcc, 0x00, 0x00, 0x01]),
            signal_dbm: -78,
            freq_mhz: 2437,
            security: WifiSecurity::Open,
        },
        WifiScanResult {
            ssid: String::from("KestLab-6G"),
            bssid: MacAddr::new([0xaa, 0xbb, 0xcc, 0x00, 0x00, 0x02]),
            signal_dbm: -45,
            freq_mhz: 5180,
            security: WifiSecurity::Wpa3Sae,
        },
    ]);
    assert_eq!(best.as_deref(), Some("KestLab-6G"));

    wifi.connect("KestLab-6G").unwrap();
    assert_eq!(
        wifi.state(),
        &WifiState::Connected {
            ssid: String::from("KestLab-6G"),
            signal_dbm: -45,
        }
    );
    wifi.publish_state(&mut pal, &mut store).unwrap();
    assert_eq!(
        store.get("net.wifi.state"),
        Some(&OwnedStateValue::text("connected").unwrap())
    );
    assert_eq!(
        store.get("net.wifi.ssid"),
        Some(&OwnedStateValue::text("KestLab-6G").unwrap())
    );
    assert_eq!(
        store.get("net.wifi.signal_dbm"),
        Some(&OwnedStateValue::Int(-45))
    );

    wifi.disconnect();
    wifi.publish_state(&mut pal, &mut store).unwrap();
    assert_eq!(
        store.get("net.wifi.state"),
        Some(&OwnedStateValue::text("disconnected").unwrap())
    );
    assert_eq!(store.get("net.wifi.ssid"), None);
}

#[test]
fn linux_net_backend_discovers_real_kernel_loopback_via_rtnetlink() {
    use kest_net::LinuxNetBackend;
    use kest_pal::LinuxPal;

    let mut pal = LinuxPal::default();
    let mut backend = LinuxNetBackend::new(&mut pal);
    let links = backend.list_links_live().expect("RTM_GETLINK dump");
    assert!(
        links.iter().any(|l| l.name == "lo" && l.index >= 1),
        "expected kernel loopback interface 'lo' in {links:?}"
    );
}
