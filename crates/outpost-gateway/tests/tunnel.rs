//! End-to-end WireGuard handshake, bidirectional IPv4 forwarding, anti-spoofing,
//! overlapping-report revocation, and device eviction tests for `outpost-gateway`.
use boringtun::{
    noise::{Tunn, TunnResult},
    x25519::{PublicKey, StaticSecret},
};
use outpost_audit::policy::{GatewayPolicy, Scope};
use outpost_gateway::{
    policy::PolicySnapshot,
    router::{GatewayEngine, RouterAction},
};
use outpost_protocol::{Range, device::tunnel_ipv4};
use rand_core::OsRng;
use sqlx::{Connection, SqliteConnection, sqlite::SqliteConnectOptions};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};

fn build_ipv4_udp(src: Ipv4Addr, dst: Ipv4Addr, payload: &[u8]) -> Vec<u8> {
    let total = 20 + 8 + payload.len();
    let mut pkt = vec![0u8; total];
    pkt[0] = 0x45;
    pkt[2..4].copy_from_slice(&(total as u16).to_be_bytes());
    pkt[8] = 64;
    pkt[9] = 17; // UDP
    pkt[12..16].copy_from_slice(&src.octets());
    pkt[16..20].copy_from_slice(&dst.octets());
    // UDP header
    pkt[20..22].copy_from_slice(&12345u16.to_be_bytes());
    pkt[22..24].copy_from_slice(&443u16.to_be_bytes());
    pkt[24..26].copy_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
    pkt[28..].copy_from_slice(payload);
    pkt
}

fn handshake(client: &mut Tunn, gateway: &mut GatewayEngine, client_addr: SocketAddr, now: i64) {
    let mut buf = [0u8; 2048];
    let TunnResult::WriteToNetwork(init) = client.format_handshake_initiation(&mut buf, true)
    else {
        panic!("expected handshake initiation");
    };
    let responses = gateway.handle_udp(client_addr, init, now);
    assert_eq!(responses.len(), 1);
    let RouterAction::SendUdp(dst, resp) = &responses[0] else {
        panic!("expected handshake response UDP");
    };
    assert_eq!(*dst, client_addr);

    let TunnResult::WriteToNetwork(confirm) =
        client.decapsulate(Some(client_addr.ip()), resp, &mut buf)
    else {
        panic!("expected handshake confirmation keepalive");
    };
    let after = gateway.handle_udp(client_addr, confirm, now);
    assert!(after.is_empty());
    assert!(client.time_since_last_handshake().is_some());
}

async fn setup_db(path: &std::path::Path) -> SqliteConnection {
    let options = SqliteConnectOptions::new()
        .filename(path)
        .create_if_missing(true);
    let mut db = SqliteConnection::connect_with(&options).await.unwrap();
    sqlx::migrate!("../outpost-server/migrations")
        .run(&mut db)
        .await
        .unwrap();
    db
}

#[tokio::test]
async fn end_to_end_wireguard_forwarding_enforces_policy_spoofing_and_revocation() {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("outpost.db");
    let mut db = setup_db(&db_path).await;

    let gw_secret = StaticSecret::random_from_rng(OsRng);
    let gw_pub = PublicKey::from(&gw_secret);
    let client_secret = StaticSecret::random_from_rng(OsRng);
    let client_pub = PublicKey::from(&client_secret);
    let rogue_secret = StaticSecret::random_from_rng(OsRng);

    let now: i64 = sqlx::query_scalar("SELECT unixepoch()")
        .fetch_one(&mut db)
        .await
        .unwrap();

    sqlx::query("INSERT INTO auth_mode VALUES (1, 'https://idp.example', 'outpost')")
        .execute(&mut db)
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO users(id, issuer, subject) VALUES (1, 'https://idp.example', 'alice')",
    )
    .execute(&mut db)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO devices(id, user_id, name, platform, public_key, registered_at)
         VALUES (1, 1, 'laptop', 'macos', ?, ?)",
    )
    .bind(client_pub.as_bytes().as_slice())
    .bind(now - 10)
    .execute(&mut db)
    .await
    .unwrap();

    // Report 1: 198.51.100.0/24 valid for 600s
    let net_24 = Range::new("198.51.100.0/24".parse().unwrap());
    sqlx::query(
        "INSERT INTO applications(id, user_id, reason, agreement_version, accepted_at, submitted_at, expires_at)
         VALUES (10, 1, 'broad', 'v1', ?, ?, ?)",
    )
    .bind(now - 20)
    .bind(now - 20)
    .bind(now + 600)
    .execute(&mut db)
    .await
    .unwrap();
    sqlx::query("INSERT INTO application_targets VALUES (10, ?, ?, ?)")
        .bind(net_24.first_bytes().as_slice())
        .bind(net_24.last_bytes().as_slice())
        .bind(net_24.prefix())
        .execute(&mut db)
        .await
        .unwrap();

    // Report 2 (newer, narrower): 198.51.100.0/25 valid only for 60s
    let net_25 = Range::new("198.51.100.0/25".parse().unwrap());
    sqlx::query(
        "INSERT INTO applications(id, user_id, reason, agreement_version, accepted_at, submitted_at, expires_at)
         VALUES (11, 1, 'narrow', 'v1', ?, ?, ?)",
    )
    .bind(now - 10)
    .bind(now - 10)
    .bind(now + 60)
    .execute(&mut db)
    .await
    .unwrap();
    sqlx::query("INSERT INTO application_targets VALUES (11, ?, ?, ?)")
        .bind(net_25.first_bytes().as_slice())
        .bind(net_25.last_bytes().as_slice())
        .bind(net_25.prefix())
        .execute(&mut db)
        .await
        .unwrap();

    let mut gateway = GatewayEngine::new(gw_secret);
    // Merge deltas into the master snapshot before reconciling peers, as the
    // policy worker does. One engine owns all devices in this test.
    let mut master = PolicySnapshot::load(&mut db).await.unwrap();
    gateway.sync_policy(master.clone());
    let mut install = |gateway: &mut GatewayEngine, scope, delta| {
        master.replace(scope, delta);
        gateway.sync_policy(master.clone());
    };
    assert_eq!(gateway.peer_count(), 1);

    let client_addr: SocketAddr = "192.0.2.50:54321".parse().unwrap();
    let client_ip = tunnel_ipv4(1).unwrap();
    let allowed_narrow = Ipv4Addr::new(198, 51, 100, 42);
    let allowed_upper = Ipv4Addr::new(198, 51, 100, 200);
    let unreported = Ipv4Addr::new(203, 0, 113, 9);

    // 1. Unknown peer is rejected at handshake.
    let mut rogue = Tunn::new(rogue_secret, gw_pub, None, None, 2, None);
    let mut buf = [0u8; 2048];
    let TunnResult::WriteToNetwork(rogue_init) = rogue.format_handshake_initiation(&mut buf, true)
    else {
        panic!("expected rogue init");
    };
    assert!(gateway.handle_udp(client_addr, rogue_init, now).is_empty());
    assert_eq!(gateway.stats().dropped_unknown_peer, 1);

    // 2. Approved device completes WireGuard handshake.
    let mut client = Tunn::new(client_secret, gw_pub, None, Some(25), 1, None);
    handshake(&mut client, &mut gateway, client_addr, now);

    assert!(gateway.audit.take_activity().is_empty());

    // 3. Allowed outbound packet reaches gateway TUN intact.
    let outbound = build_ipv4_udp(client_ip, allowed_narrow, b"hello-outpost");
    let TunnResult::WriteToNetwork(enc) = client.encapsulate(&outbound, &mut buf) else {
        panic!("expected encrypted data packet");
    };
    let actions = gateway.handle_udp(client_addr, enc, now);
    assert_eq!(actions, vec![RouterAction::SendTun(outbound.clone())]);
    assert_eq!(gateway.stats().rx_packets, 1);

    // 4. Return packet from allowed destination encrypts and decrypts cleanly on client.
    let reply = build_ipv4_udp(allowed_narrow, client_ip, b"hello-back");
    let (dst_addr, enc_reply) = gateway
        .handle_tun(&reply, now)
        .expect("return packet allowed");
    assert_eq!(dst_addr, client_addr);
    let TunnResult::WriteToTunnelV4(dec_reply, _) =
        client.decapsulate(Some(IpAddr::V4(Ipv4Addr::LOCALHOST)), &enc_reply, &mut buf)
    else {
        panic!("expected decrypted IPv4 return packet");
    };
    assert_eq!(dec_reply, reply.as_slice());
    assert_eq!(gateway.stats().tx_packets, 1);

    assert_eq!(gateway.audit.take_activity(), vec![(1, now)]);

    // 5. Spoofed source IP is dropped even over an authenticated WireGuard session.
    let spoofed = build_ipv4_udp(tunnel_ipv4(98).unwrap(), allowed_narrow, b"spoof");
    let TunnResult::WriteToNetwork(enc_spoof) = client.encapsulate(&spoofed, &mut buf) else {
        panic!("expected encrypted spoof packet");
    };
    assert!(gateway.handle_udp(client_addr, enc_spoof, now).is_empty());
    assert_eq!(gateway.stats().dropped_spoof, 1);

    // 6. Unreported destination is dropped by policy.
    let denied = build_ipv4_udp(client_ip, unreported, b"denied");
    let TunnResult::WriteToNetwork(enc_denied) = client.encapsulate(&denied, &mut buf) else {
        panic!("expected encrypted denied packet");
    };
    assert!(gateway.handle_udp(client_addr, enc_denied, now).is_empty());
    assert_eq!(gateway.stats().dropped_policy, 1);

    // 7. After the narrower report expires (t = now + 61), 198.51.100.42 is denied
    //    (does NOT fall back to the older /24) in BOTH directions, while .200 still works!
    let after_narrow = now + 61;
    let TunnResult::WriteToNetwork(enc_exp) = client.encapsulate(&outbound, &mut buf) else {
        panic!("expected encrypted expired packet");
    };
    assert!(
        gateway
            .handle_udp(client_addr, enc_exp, after_narrow)
            .is_empty()
    );
    assert!(gateway.handle_tun(&reply, after_narrow).is_none());

    assert!(gateway.audit.take_activity().is_empty());
    let upper_pkt = build_ipv4_udp(client_ip, allowed_upper, b"still-valid");
    let TunnResult::WriteToNetwork(enc_upper) = client.encapsulate(&upper_pkt, &mut buf) else {
        panic!("expected encrypted upper packet");
    };
    assert_eq!(
        gateway.handle_udp(client_addr, enc_upper, after_narrow),
        vec![RouterAction::SendTun(upper_pkt.clone())]
    );

    assert_eq!(gateway.audit.take_activity(), vec![(1, after_narrow)]);
    let (rows, dropped) = gateway.audit.take();
    assert_eq!(dropped, 0);
    let count = |ip: Ipv4Addr, action| {
        rows.iter()
            .filter(|r| {
                r.bucket.user_id == 1
                    && r.bucket.destination == IpAddr::V4(ip)
                    && r.bucket.action == action
            })
            .map(|r| r.packets)
            .sum::<u64>()
    };
    use outpost_protocol::Action::{Allow, Deny};
    assert_eq!(count(allowed_narrow, Allow), 2);
    assert_eq!(count(allowed_narrow, Deny), 3); // spoof, expired outbound and return
    assert_eq!(count(unreported, Deny), 1);
    assert_eq!(count(allowed_upper, Allow), 1);

    // A user replacement changes both directions on the next packet without
    // tearing down the existing tunnel or affecting unrelated scopes.
    let reply_upper = build_ipv4_udp(allowed_upper, client_ip, b"reply");
    assert!(gateway.handle_tun(&reply_upper, after_narrow).is_some());
    install(&mut gateway, Scope::User(2), PolicySnapshot::default());
    assert!(gateway.handle_tun(&reply_upper, after_narrow).is_some());
    sqlx::query("UPDATE applications SET invalidated_at=? WHERE id=10")
        .bind(now)
        .execute(&mut db)
        .await
        .unwrap();
    let scope = Scope::User(1);
    let update = GatewayPolicy::load_scope(&mut db, scope).await.unwrap();
    install(&mut gateway, scope, PolicySnapshot::from_policy(update));
    assert_eq!(gateway.peer_count(), 1);
    assert!(gateway.handle_tun(&reply_upper, after_narrow).is_none());
    let TunnResult::WriteToNetwork(packet) = client.encapsulate(&upper_pkt, &mut buf) else {
        panic!("expected encrypted packet");
    };
    assert!(
        gateway
            .handle_udp(client_addr, packet, after_narrow)
            .is_empty()
    );

    // Revoking the device immediately evicts its WireGuard peer.
    sqlx::query("UPDATE devices SET revoked_at = ? WHERE id = 1")
        .bind(after_narrow)
        .execute(&mut db)
        .await
        .unwrap();
    let scope = Scope::Device(1);
    let update = GatewayPolicy::load_scope(&mut db, scope).await.unwrap();
    install(&mut gateway, scope, PolicySnapshot::from_policy(update));
    assert_eq!(gateway.peer_count(), 0);

    let TunnResult::WriteToNetwork(enc_after_revoke) = client.encapsulate(&outbound, &mut buf)
    else {
        panic!("expected encrypted packet");
    };
    assert!(
        gateway
            .handle_udp(client_addr, enc_after_revoke, after_narrow)
            .is_empty()
    );
    assert!(gateway.handle_tun(&reply, after_narrow).is_none());
}
