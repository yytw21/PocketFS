use crate::adb::AdbDevice;
use anyhow::Result;
use std::net::{IpAddr, SocketAddr, UdpSocket};
use std::time::{Duration, Instant};

pub fn discover_lan_peers(timeout: Duration) -> Result<Vec<(AdbDevice, SocketAddr)>> {
    let sock = UdpSocket::bind("0.0.0.0:0")?;
    sock.set_broadcast(true)?;
    sock.set_read_timeout(Some(Duration::from_millis(250)))?;
    let _ = sock.send_to(b"POCKETFS_DISCOVER_V1", "255.255.255.255:19681");

    let mut found = Vec::new();
    let mut seen_ips = std::collections::HashSet::new();
    let mut buf = [0u8; 2048];
    let deadline = Instant::now() + timeout;

    while Instant::now() < deadline {
        match sock.recv_from(&mut buf) {
            Ok((n, src)) => {
                let text = String::from_utf8_lossy(&buf[..n]);
                let ip = src.ip();
                if !seen_ips.insert(ip) {
                    continue;
                }
                let name = extract_json_str(&text, "name").unwrap_or_else(|| ip.to_string());
                let fs_port = extract_json_u16(&text, "fsPort").unwrap_or(19600);
                let clean_model: String = name
                    .chars()
                    .map(|c| {
                        if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                            c
                        } else {
                            '_'
                        }
                    })
                    .collect();
                let addr = SocketAddr::new(ip, fs_port);
                let dev = AdbDevice {
                    serial: addr.to_string(),
                    model: name,
                    display_name: format!("{clean_model}_{}", ip.to_string().replace('.', "_")),
                };
                found.push((dev, addr));
            }
            Err(_) => {
                if Instant::now() >= deadline {
                    break;
                }
            }
        }
    }
    Ok(found)
}

pub fn make_peer_device(ip: IpAddr, port: u16, label: Option<&str>) -> (AdbDevice, SocketAddr) {
    let addr = SocketAddr::new(ip, port);
    let model = label.unwrap_or("Android").to_string();
    let clean: String = model
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect();
    let dev = AdbDevice {
        serial: addr.to_string(),
        model,
        display_name: format!("{clean}_{}", ip.to_string().replace('.', "_")),
    };
    (dev, addr)
}

fn extract_json_str(json: &str, key: &str) -> Option<String> {
    let needle = format!("\"{key}\":\"");
    let start = json.find(&needle)? + needle.len();
    let rest = &json[start..];
    let end = rest.find('"')?;
    Some(rest[..end].to_string())
}

fn extract_json_u16(json: &str, key: &str) -> Option<u16> {
    let needle = format!("\"{key}\":");
    let start = json.find(&needle)? + needle.len();
    let rest = json[start..].trim_start();
    let digits: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
    digits.parse().ok()
}
