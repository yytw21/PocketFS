use anyhow::{Context, Result};
use hmac::{Hmac, Mac};
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use parking_lot::Mutex;
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream, UdpSocket};
use std::path::PathBuf;
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};
use x25519_dalek::{PublicKey, StaticSecret};

type HmacSha256 = Hmac<Sha256>;

pub const EDGELINK_UDP_PORT: u16 = 27204;
pub const EDGELINK_DISCOVER_V2: &[u8] = b"EDGELINK_DISCOVER_V2";
pub const DEFAULT_POCKETFS_PORT: u16 = 19600;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PairedPeer {
    pub device_id: String,
    pub name: String,
    pub pubkey_hex: String,
    pub shared_key_hex: String,
    #[serde(default)]
    pub last_known_ips: Vec<String>,
    #[serde(default = "default_auto_mount")]
    pub auto_mount: bool,
}

fn default_auto_mount() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EdgeLinkVault {
    pub pc_id: String,
    pub pc_name: String,
    pub pc_privkey_hex: String,
    pub pc_pubkey_hex: String,
    #[serde(default)]
    pub peers: Vec<PairedPeer>,
}

impl EdgeLinkVault {
    pub fn find_peer(&self, device_id: &str) -> Option<&PairedPeer> {
        self.peers.iter().find(|p| p.device_id == device_id)
    }

    pub fn find_peer_by_ip(&self, ip: &str) -> Option<&PairedPeer> {
        self.peers
            .iter()
            .find(|p| p.last_known_ips.iter().any(|x| x == ip))
    }

    pub fn upsert_peer(&mut self, peer: PairedPeer) {
        if let Some(existing) = self.peers.iter_mut().find(|p| p.device_id == peer.device_id) {
            existing.name = peer.name;
            existing.pubkey_hex = peer.pubkey_hex;
            existing.shared_key_hex = peer.shared_key_hex;
            existing.auto_mount = peer.auto_mount;
            for ip in peer.last_known_ips {
                if !existing.last_known_ips.contains(&ip) {
                    existing.last_known_ips.insert(0, ip);
                }
            }
            existing.last_known_ips.truncate(6);
        } else {
            self.peers.push(peer);
        }
    }

    pub fn record_peer_ip(&mut self, device_id: &str, ip: &str) {
        if let Some(existing) = self.peers.iter_mut().find(|p| p.device_id == device_id) {
            existing.last_known_ips.retain(|x| x != ip);
            existing.last_known_ips.insert(0, ip.to_string());
            existing.last_known_ips.truncate(6);
        }
    }

    pub fn remove_peer(&mut self, device_id: &str) -> bool {
        let before = self.peers.len();
        self.peers.retain(|p| p.device_id != device_id);
        self.peers.len() != before
    }
}

pub fn vault_path() -> PathBuf {
    let base = std::env::var_os("APPDATA")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."));
    base.join("EdgeLink").join("peers.json")
}

pub fn load_or_create_vault() -> Result<EdgeLinkVault> {
    let path = vault_path();
    if path.exists() {
        let raw = std::fs::read_to_string(&path)
            .with_context(|| format!("Failed to read {}", path.display()))?;
        if let Ok(vault) = serde_json::from_str::<EdgeLinkVault>(&raw) {
            if vault.pc_privkey_hex.len() == 64 && vault.pc_pubkey_hex.len() == 64 {
                return Ok(vault);
            }
        }
    }

    let secret = StaticSecret::random_from_rng(OsRng);
    let public = PublicKey::from(&secret);
    let priv_bytes = secret.to_bytes();
    let pub_bytes = public.to_bytes();

    let mut id_hasher = Sha256::new();
    id_hasher.update(pub_bytes);
    let id_digest = id_hasher.finalize();
    let pc_id = format!("pc_{}", hex::encode(&id_digest[..8]));
    let pc_name = std::env::var("COMPUTERNAME").unwrap_or_else(|_| "EdgeLink-PC".to_string());

    let vault = EdgeLinkVault {
        pc_id,
        pc_name,
        pc_privkey_hex: hex::encode(priv_bytes),
        pc_pubkey_hex: hex::encode(pub_bytes),
        peers: Vec::new(),
    };
    save_vault(&vault)?;
    Ok(vault)
}

pub fn save_vault(vault: &EdgeLinkVault) -> Result<()> {
    let path = vault_path();
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let tmp = path.with_extension("json.tmp");
    let json = serde_json::to_string_pretty(vault)?;
    std::fs::write(&tmp, json)?;
    if path.exists() {
        let _ = std::fs::remove_file(&path);
    }
    std::fs::rename(&tmp, &path)?;
    Ok(())
}

pub fn decode_hex_32(s: &str) -> Result<[u8; 32]> {
    let bytes = hex::decode(s.trim()).context("Invalid hex key")?;
    if bytes.len() != 32 {
        anyhow::bail!("Expected 32-byte key, got {}", bytes.len());
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    Ok(out)
}

pub fn derive_shared_key(local_priv_hex: &str, peer_pub_hex: &str) -> Result<[u8; 32]> {
    let priv_arr = decode_hex_32(local_priv_hex)?;
    let pub_arr = decode_hex_32(peer_pub_hex)?;
    let secret = StaticSecret::from(priv_arr);
    let peer_pub = PublicKey::from(pub_arr);
    let shared = secret.diffie_hellman(&peer_pub);

    let mut hasher = Sha256::new();
    hasher.update(shared.as_bytes());
    hasher.update(b"edgelink-v2-session");
    let digest = hasher.finalize();
    let mut key = [0u8; 32];
    key.copy_from_slice(&digest);
    Ok(key)
}

pub fn compute_sas_code(shared_key: &[u8; 32], pub_a: &[u8; 32], pub_b: &[u8; 32]) -> String {
    let (first, second) = if pub_a <= pub_b {
        (pub_a, pub_b)
    } else {
        (pub_b, pub_a)
    };
    let mut hasher = Sha256::new();
    hasher.update(shared_key);
    hasher.update(first);
    hasher.update(second);
    let digest = hasher.finalize();
    let val = u32::from_be_bytes([digest[0], digest[1], digest[2], digest[3]]) % 1_000_000;
    format!("{:03}-{:03}", val / 1000, val % 1000)
}

pub fn compute_auth_tag(shared_key: &[u8; 32], nonce: &[u8; 12], pc_id: &str) -> [u8; 32] {
    let mut mac = <HmacSha256 as Mac>::new_from_slice(shared_key).expect("HMAC key length valid");
    mac.update(nonce);
    mac.update(pc_id.as_bytes());
    mac.update(b"edgelink-v2-auth");
    let result = mac.finalize().into_bytes();
    let mut tag = [0u8; 32];
    tag.copy_from_slice(&result);
    tag
}

#[derive(Debug, Clone, Deserialize)]
struct DiscoverRespV2 {
    #[serde(default)]
    proto: String,
    #[serde(default)]
    device_id: String,
    #[serde(default)]
    name: String,
    #[serde(default)]
    pubkey: String,
    #[serde(default = "default_fs_port")]
    pocketfs_port: u16,
    #[serde(default)]
    edgeflow_ctrl_port: u16,
    #[serde(default)]
    edgeflow_udp_port: u16,
}

fn default_fs_port() -> u16 {
    DEFAULT_POCKETFS_PORT
}

#[derive(Debug, Clone)]
pub struct DiscoveredPeer {
    pub device_id: String,
    pub name: String,
    pub display_name: String,
    pub pubkey_hex: String,
    pub addr: SocketAddr,
    pub edgeflow_ctrl_port: u16,
    pub edgeflow_udp_port: u16,
    pub paired: bool,
    pub channel: String,
}

pub fn sanitize_device_name(name: &str) -> String {
    let clean: String = name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect();
    if clean.is_empty() {
        "Android".to_string()
    } else {
        clean
    }
}

fn is_virtual_adapter(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    const VIRTUAL_KEYWORDS: &[&str] = &[
        "clash",
        "tun",
        "tap",
        "wireguard",
        "wintun",
        "utun",
        "tailscale",
        "zerotier",
        "vethernet",
        "vmware",
        "vbox",
        "virtualbox",
        "hyper-v",
        "loopback",
        "wsl",
        "sing-box",
        "mihomo",
        "nekoray",
    ];
    VIRTUAL_KEYWORDS.iter().any(|kw| lower.contains(kw))
}

struct PhysicalNic {
    ip: Ipv4Addr,
    broadcast: Ipv4Addr,
    name: String,
}

fn physical_ipv4_nics() -> Vec<PhysicalNic> {
    let mut out = Vec::new();
    let Ok(addrs) = if_addrs::get_if_addrs() else {
        return out;
    };
    for iface in addrs {
        if iface.is_loopback() || is_virtual_adapter(&iface.name) {
            continue;
        }
        if let if_addrs::IfAddr::V4(v4) = iface.addr {
            let ip = v4.ip;
            if ip.is_loopback() || ip.is_link_local() || ip.is_unspecified() {
                continue;
            }
            let ip_u32 = u32::from(ip);
            let mask_u32 = u32::from(v4.netmask);
            let bcast = Ipv4Addr::from(ip_u32 | !mask_u32);
            out.push(PhysicalNic {
                ip,
                broadcast: bcast,
                name: iface.name,
            });
        }
    }
    out
}

#[cfg(windows)]
fn set_windows_unicast_if(sock: &UdpSocket, ip: Ipv4Addr) {
    use std::os::windows::io::AsRawSocket;
    use windows_sys::Win32::Networking::WinSock::{setsockopt, IPPROTO_IP, IP_UNICAST_IF};

    // On Windows, IP_UNICAST_IF takes the interface index in network byte order,
    // or when bound to the interface IP, we can look up its interface index via GetBestInterface.
    use windows_sys::Win32::NetworkManagement::IpHelper::GetBestInterface;
    let mut if_idx: u32 = 0;
    let dest = u32::from(ip).to_be();
    unsafe {
        if GetBestInterface(dest, &mut if_idx) == 0 && if_idx != 0 {
            let val = if_idx.to_be();
            let _ = setsockopt(
                sock.as_raw_socket() as usize,
                IPPROTO_IP as i32,
                IP_UNICAST_IF as i32,
                (&val as *const u32) as *const u8,
                std::mem::size_of::<u32>() as i32,
            );
        }
    }
}

#[cfg(not(windows))]
fn set_windows_unicast_if(_sock: &UdpSocket, _ip: Ipv4Addr) {}

#[cfg(windows)]
fn usb_rndis_and_hotspot_candidates() -> Vec<Ipv4Addr> {
    use windows_sys::Win32::NetworkManagement::IpHelper::{GetIpNetTable, MIB_IPNETTABLE};

    let mut ips = Vec::new();
    // Always include common Windows Mobile Hotspot / USB RNDIS / iPhone hotspot subnets
    let mut size: u32 = 0;
    unsafe {
        GetIpNetTable(std::ptr::null_mut(), &mut size, 0);
        if size > 0 {
            let mut buf = vec![0u8; size as usize];
            let table = buf.as_mut_ptr() as *mut MIB_IPNETTABLE;
            if GetIpNetTable(table, &mut size, 0) == 0 {
                let count = (*table).dwNumEntries as usize;
                let rows = std::slice::from_raw_parts((*table).table.as_ptr(), count);
                for row in rows {
                    // dwType: 3 = dynamic, 4 = static
                    if row.Anonymous.dwType == 3 || row.Anonymous.dwType == 4 {
                        let ip = Ipv4Addr::from(u32::from_be(row.dwAddr));
                        let octets = ip.octets();
                        // Skip multicast / broadcast / loopback
                        if octets[0] >= 224 || octets[0] == 127 || octets[3] == 255 || octets[3] == 0 {
                            continue;
                        }
                        // Prioritize hotspot (192.168.137.x) and USB RNDIS (192.168.42.x, 192.168.43.x, 172.20.10.x)
                        if (octets[0] == 192 && octets[1] == 168 && (octets[2] == 137 || octets[2] == 42 || octets[2] == 43))
                            || (octets[0] == 172 && octets[1] == 20 && octets[2] == 10)
                        {
                            ips.push(ip);
                        }
                    }
                }
            }
        }
    }
    ips
}

#[cfg(not(windows))]
fn usb_rndis_and_hotspot_candidates() -> Vec<Ipv4Addr> {
    Vec::new()
}

fn build_mdns_ptr_query(service: &str) -> Vec<u8> {
    let mut pkt = Vec::with_capacity(64);
    // Header: ID=0, Flags=0, QDCOUNT=1, ANCOUNT=0, NSCOUNT=0, ARCOUNT=0
    pkt.extend_from_slice(&[0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);
    for label in service.trim_end_matches('.').split('.') {
        let b = label.as_bytes();
        pkt.push(b.len() as u8);
        pkt.extend_from_slice(b);
    }
    pkt.push(0); // root
    pkt.extend_from_slice(&12u16.to_be_bytes()); // QTYPE = PTR (12)
    pkt.extend_from_slice(&1u16.to_be_bytes()); // QCLASS = IN (1)
    pkt
}

/// Four-channel zero-config EdgeLink v2 discovery:
/// - Channel C: 0ms speculative TCP probe to `last_known_ips` from `peers.json`
/// - Channel A: Multi-NIC `IP_UNICAST_IF` directed subnet broadcast `UDP :27204`
/// - Channel B: mDNS `_edgelink._tcp.local.` PTR query (`224.0.0.251:5353`)
/// - Channel D: USB RNDIS / Windows Mobile Hotspot (`192.168.137.x`) ARP neighbor unicast probe
pub fn discover_edgelink_v2(
    vault: &EdgeLinkVault,
    timeout: Duration,
) -> Result<Vec<DiscoveredPeer>> {
    let found_map: Arc<Mutex<HashMap<String, DiscoveredPeer>>> =
        Arc::new(Mutex::new(HashMap::new()));

    // Channel C: 0ms speculative TCP fast-probe to known peer IPs
    let mut fast_handles = Vec::new();
    for peer in &vault.peers {
        for ip_str in &peer.last_known_ips {
            if let Ok(ip) = ip_str.parse::<IpAddr>() {
                let addr = SocketAddr::new(ip, DEFAULT_POCKETFS_PORT);
                let peer_clone = peer.clone();
                let map_clone = Arc::clone(&found_map);
                fast_handles.push(thread::spawn(move || {
                    if TcpStream::connect_timeout(&addr, Duration::from_millis(300)).is_ok() {
                        let mut guard = map_clone.lock();
                        guard.entry(peer_clone.device_id.clone()).or_insert_with(|| {
                            DiscoveredPeer {
                                device_id: peer_clone.device_id.clone(),
                                name: peer_clone.name.clone(),
                                display_name: sanitize_device_name(&peer_clone.name),
                                pubkey_hex: peer_clone.pubkey_hex.clone(),
                                addr,
                                edgeflow_ctrl_port: 27210,
                                edgeflow_udp_port: 27212,
                                paired: true,
                                channel: "cache_ip".to_string(),
                            }
                        });
                    }
                }));
            }
        }
    }

    // Channel A + D: Multi-NIC IP_UNICAST_IF directed broadcast + USB RNDIS/Hotspot ARP unicast
    let nics = physical_ipv4_nics();
    let rndis_ips = usb_rndis_and_hotspot_candidates();
    let mut sockets: Vec<(UdpSocket, String)> = Vec::new();

    for nic in &nics {
        if let Ok(sock) = UdpSocket::bind(SocketAddr::new(IpAddr::V4(nic.ip), 0)) {
            let _ = sock.set_broadcast(true);
            let _ = sock.set_read_timeout(Some(Duration::from_millis(120)));
            set_windows_unicast_if(&sock, nic.ip);
            let _ = sock.send_to(
                EDGELINK_DISCOVER_V2,
                SocketAddr::new(IpAddr::V4(nic.broadcast), EDGELINK_UDP_PORT),
            );
            let _ = sock.send_to(
                EDGELINK_DISCOVER_V2,
                SocketAddr::new(IpAddr::V4(Ipv4Addr::BROADCAST), EDGELINK_UDP_PORT),
            );
            // Probe .1 gateway on RNDIS / Hotspot subnets
            let octets = nic.ip.octets();
            if octets[0] == 192 && octets[1] == 168 && (octets[2] == 42 || octets[2] == 137) {
                let gw = Ipv4Addr::new(octets[0], octets[1], octets[2], 1);
                if gw != nic.ip {
                    let _ = sock.send_to(
                        EDGELINK_DISCOVER_V2,
                        SocketAddr::new(IpAddr::V4(gw), EDGELINK_UDP_PORT),
                    );
                }
            }
            sockets.push((sock, format!("unicast_if:{}", nic.name)));
        }
    }

    // Fallback global UDP socket for Channel D ARP neighbors & general broadcast
    if let Ok(sock) = UdpSocket::bind("0.0.0.0:0") {
        let _ = sock.set_broadcast(true);
        let _ = sock.set_read_timeout(Some(Duration::from_millis(120)));
        let _ = sock.send_to(
            EDGELINK_DISCOVER_V2,
            SocketAddr::new(IpAddr::V4(Ipv4Addr::BROADCAST), EDGELINK_UDP_PORT),
        );
        for ip in &rndis_ips {
            let _ = sock.send_to(
                EDGELINK_DISCOVER_V2,
                SocketAddr::new(IpAddr::V4(*ip), EDGELINK_UDP_PORT),
            );
        }
        sockets.push((sock, "usb_rndis_arp".to_string()));
    }

    // Channel B: mDNS PTR query for _edgelink._tcp.local.
    if let Ok(mdns_sock) = UdpSocket::bind("0.0.0.0:0") {
        let query = build_mdns_ptr_query("_edgelink._tcp.local.");
        let _ = mdns_sock.send_to(&query, "224.0.0.251:5353");
    }

    let deadline = Instant::now() + timeout;
    let mut buf = [0u8; 4096];
    let mut seen_ips: HashSet<IpAddr> = HashSet::new();

    while Instant::now() < deadline {
        for (sock, ch_name) in &sockets {
            while let Ok((n, src)) = sock.recv_from(&mut buf) {
                let text = String::from_utf8_lossy(&buf[..n]);
                if let Ok(resp) = serde_json::from_str::<DiscoverRespV2>(&text) {
                    if resp.proto == "edgelink/2" && !resp.device_id.is_empty() {
                        seen_ips.insert(src.ip());
                        let paired = vault.find_peer(&resp.device_id).is_some();
                        let addr = SocketAddr::new(src.ip(), resp.pocketfs_port);
                        let mut guard = found_map.lock();
                        guard.insert(
                            resp.device_id.clone(),
                            DiscoveredPeer {
                                device_id: resp.device_id,
                                name: resp.name.clone(),
                                display_name: sanitize_device_name(&resp.name),
                                pubkey_hex: resp.pubkey,
                                addr,
                                edgeflow_ctrl_port: resp.edgeflow_ctrl_port,
                                edgeflow_udp_port: resp.edgeflow_udp_port,
                                paired,
                                channel: ch_name.clone(),
                            },
                        );
                    }
                }
            }
        }
        thread::sleep(Duration::from_millis(25));
    }

    for h in fast_handles {
        let _ = h.join();
    }

    let mut result: Vec<DiscoveredPeer> = found_map.lock().values().cloned().collect();
    result.sort_by(|a, b| b.paired.cmp(&a.paired).then_with(|| a.name.cmp(&b.name)));
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_ecdh_and_sas_symmetry() {
        let sec_a = StaticSecret::random_from_rng(OsRng);
        let pub_a = PublicKey::from(&sec_a);
        let sec_b = StaticSecret::random_from_rng(OsRng);
        let pub_b = PublicKey::from(&sec_b);

        let key_ab = derive_shared_key(&hex::encode(sec_a.to_bytes()), &hex::encode(pub_b.to_bytes())).unwrap();
        let key_ba = derive_shared_key(&hex::encode(sec_b.to_bytes()), &hex::encode(pub_a.to_bytes())).unwrap();
        assert_eq!(key_ab, key_ba);

        let sas_ab = compute_sas_code(&key_ab, &pub_a.to_bytes(), &pub_b.to_bytes());
        let sas_ba = compute_sas_code(&key_ba, &pub_b.to_bytes(), &pub_a.to_bytes());
        assert_eq!(sas_ab, sas_ba);
        assert_eq!(sas_ab.len(), 7);
        assert_eq!(&sas_ab[3..4], "-");
    }

    #[test]
    fn test_auth_tag_deterministic() {
        let key = [0x42u8; 32];
        let nonce = [0x11u8; 12];
        let tag1 = compute_auth_tag(&key, &nonce, "pc_test123");
        let tag2 = compute_auth_tag(&key, &nonce, "pc_test123");
        let tag3 = compute_auth_tag(&key, &nonce, "pc_other");
        assert_eq!(tag1, tag2);
        assert_ne!(tag1, tag3);
    }

    #[test]
    fn test_virtual_adapter_filter() {
        assert!(is_virtual_adapter("Clash Meta TUN"));
        assert!(is_virtual_adapter("vEthernet (Default Switch)"));
        assert!(is_virtual_adapter("WireGuard Tunnel"));
        assert!(!is_virtual_adapter("WLAN"));
        assert!(!is_virtual_adapter("以太网"));
    }
}
