mod gui;
mod winfsp_fs;

use anyhow::{bail, Context, Result};
use clap::{Parser, Subcommand};
use gui::GuiState;
use pocketfs_core::adb::{deploy_and_start_agent, find_adb, list_devices, AdbDevice, DeviceAgentGuard};
use pocketfs_core::cache::CacheConfig;
use pocketfs_core::edgelink::{
    compute_sas_code, decode_hex_32, derive_shared_key, discover_edgelink_v2,
    load_or_create_vault, sanitize_device_name, save_vault, PairedPeer,
};
use pocketfs_core::lan::make_peer_device;
use pocketfs_core::{AuthCreds, CachedRemoteFs, PocketFsClient};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use winfsp_fs::{DeviceMount, PocketFsRouter, WinFspMountHandle};

#[derive(Parser)]
#[command(name = "pocketfs", about = "Mount Android phones as a Windows drive via WinFsp")]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// List EdgeLink v2 LAN/Hotspot peers (no ADB) and ADB devices
    Devices,
    /// Pair with an EdgeLink v2 phone using 6-digit SAS code and save to %APPDATA%\EdgeLink\peers.json
    Pair {
        /// Optional direct IP:port (e.g. 192.168.137.247:19600)
        #[arg(long)]
        peer: Option<SocketAddr>,
    },
    /// Mount connected Android device(s) as a local Windows virtual drive (e.g. Z:\<DeviceName>\)
    Mount {
        #[arg(short, long, default_value = "Z:")]
        drive: String,
        #[arg(short, long)]
        serial: Option<String>,
        /// Direct LAN peer IP:port (no ADB required, e.g. 192.168.137.247:19600)
        #[arg(long)]
        peer: Option<SocketAddr>,
        /// Prefer ADB-free EdgeLink v2 discovery (falls back to ADB if none paired)
        #[arg(long)]
        direct: bool,
        #[arg(long, default_value = "/sdcard")]
        remote_root: String,
        #[arg(long)]
        apk: Option<PathBuf>,
        #[arg(long, default_value_t = 512)]
        chunk_kb: usize,
        #[arg(long, default_value_t = 128)]
        cache_mb: usize,
        #[arg(long, default_value_t = 3)]
        prefetch: usize,
        #[arg(long, default_value_t = 6)]
        pool: usize,
    },
    /// Launch dark-mode File Manager GUI (with EdgeLink v2 pairing, Export Mirror & Z: drive)
    Gui {
        #[arg(short, long, default_value = "Z:")]
        drive: String,
        #[arg(long)]
        peer: Option<SocketAddr>,
        #[arg(long)]
        direct: bool,
        #[arg(long)]
        apk: Option<PathBuf>,
    },
    /// Benchmark directory tree cache + WriteHandleCache + LRU read-ahead + random seek
    Bench {
        #[arg(short, long)]
        serial: Option<String>,
        /// Direct EdgeLink v2 LAN peer IP:port (no ADB required)
        #[arg(long)]
        peer: Option<SocketAddr>,
        #[arg(short, long)]
        file: Option<String>,
        #[arg(long)]
        apk: Option<PathBuf>,
        /// Write benchmark size in MiB (default 16)
        #[arg(long, default_value_t = 16)]
        write_mb: usize,
    },
}

fn default_apk_path() -> PathBuf {
    let candidates = [
        PathBuf::from(r"android\app\build\outputs\apk\debug\app-debug.apk"),
        PathBuf::from(
            r"android\app\build\outputs\apk\debug\app-debug.apk",
        ),
    ];
    for c in candidates {
        if c.exists() {
            return c;
        }
    }
    PathBuf::from(r"android\app\build\outputs\apk\debug\app-debug.apk")
}

pub fn make_reconnect_hook(device_id: String) -> pocketfs_core::client::ReconnectHook {
    Arc::new(move || {
        let Ok(vault) = load_or_create_vault() else {
            return None;
        };
        let Ok(peers) = discover_edgelink_v2(&vault, Duration::from_millis(900)) else {
            return None;
        };
        peers
            .into_iter()
            .find(|p| p.device_id == device_id)
            .map(|p| p.addr)
    })
}

fn connect_devices(
    adb: &std::path::Path,
    serial: Option<&str>,
    peer: Option<SocketAddr>,
    direct: bool,
    remote_root: &str,
    apk_path: &PathBuf,
    cache_cfg: &CacheConfig,
    pool: usize,
) -> Result<(Vec<DeviceAgentGuard>, Vec<DeviceMount>)> {
    let mut guards = Vec::new();
    let mut mounts = Vec::new();
    let mut vault = load_or_create_vault()?;

    if let Some(addr) = peer {
        let ip_str = addr.ip().to_string();
        let matched_peer = vault.find_peer_by_ip(&ip_str).cloned();
        let auth = matched_peer.as_ref().and_then(|p| {
            decode_hex_32(&p.shared_key_hex).ok().map(|sk| AuthCreds {
                pc_id: vault.pc_id.clone(),
                shared_key: sk,
            })
        });
        let client = Arc::new(PocketFsClient::with_auth(addr, pool, auth));
        if let Some(ref p) = matched_peer {
            client.set_reconnect_hook(make_reconnect_hook(p.device_id.clone()));
        }
        let pong = client.ping().context("Direct TCP ping failed")?;
        let dev = if let Some(p) = matched_peer {
            AdbDevice {
                serial: p.device_id,
                model: p.name.clone(),
                display_name: sanitize_device_name(&p.name),
            }
        } else {
            make_peer_device(addr.ip(), addr.port(), None).0
        };
        println!("Direct LAN connected: {addr} ({pong})");
        mounts.push(DeviceMount {
            device: dev,
            fs: CachedRemoteFs::new(client, cache_cfg.clone()),
        });
        return Ok((guards, mounts));
    }

    // Try EdgeLink v2 ADB-free discovery
    if direct || serial.is_none() {
        let peers = discover_edgelink_v2(&vault, Duration::from_millis(1200)).unwrap_or_default();
        let mut vault_dirty = false;
        for p in peers {
            if let Some(paired) = vault.find_peer(&p.device_id).cloned() {
                if let Ok(sk) = decode_hex_32(&paired.shared_key_hex) {
                    let client = Arc::new(PocketFsClient::with_auth(
                        p.addr,
                        pool,
                        Some(AuthCreds {
                            pc_id: vault.pc_id.clone(),
                            shared_key: sk,
                        }),
                    ));
                    client.set_reconnect_hook(make_reconnect_hook(p.device_id.clone()));
                    if let Ok(pong) = client.ping() {
                        println!(
                            "EdgeLink v2 connected [{}]: {} at {} ({})",
                            p.channel, p.name, p.addr, pong
                        );
                        vault.record_peer_ip(&p.device_id, &p.addr.ip().to_string());
                        vault_dirty = true;
                        mounts.push(DeviceMount {
                            device: AdbDevice {
                                serial: p.device_id,
                                model: p.name.clone(),
                                display_name: sanitize_device_name(&p.name),
                            },
                            fs: CachedRemoteFs::new(client, cache_cfg.clone()),
                        });
                    }
                }
            } else {
                println!(
                    "Discovered unpaired EdgeLink v2 device: {} at {} (run `pocketfs pair` to trust)",
                    p.name, p.addr
                );
            }
        }
        if vault_dirty {
            let _ = save_vault(&vault);
        }
        if !mounts.is_empty() {
            return Ok((guards, mounts));
        }
        if direct {
            println!("No paired EdgeLink v2 peers reachable, falling back to ADB...");
        }
    }

    let mut devs = list_devices(adb)?;
    if let Some(s) = serial {
        devs.retain(|d| d.serial == s);
    }
    if devs.is_empty() {
        bail!("No matching paired EdgeLink v2 peers or ADB devices connected");
    }

    for (idx, dev) in devs.iter().enumerate() {
        let remote_port = 19600 + idx as u16;
        println!("Starting PocketFS agent on {} ({})...", dev.serial, dev.model);
        let guard = deploy_and_start_agent(adb, dev, apk_path, remote_port, remote_root)?;
        let client = Arc::new(PocketFsClient::new(guard.addr(), pool));
        mounts.push(DeviceMount {
            device: dev.clone(),
            fs: CachedRemoteFs::new(client, cache_cfg.clone()),
        });
        guards.push(guard);
    }
    Ok((guards, mounts))
}

fn run_cli_pair(peer_addr: Option<SocketAddr>) -> Result<()> {
    let mut vault = load_or_create_vault()?;
    let target_addr = if let Some(addr) = peer_addr {
        addr
    } else {
        println!("Scanning via EdgeLink v2 (UDP :27204 / mDNS / USB RNDIS)...");
        let peers = discover_edgelink_v2(&vault, Duration::from_millis(1500))?;
        if peers.is_empty() {
            bail!("No EdgeLink v2 devices found on LAN/Hotspot");
        }
        for (i, p) in peers.iter().enumerate() {
            println!(
                "  [{}] {} ({}) at {} via {} [{}]",
                i,
                p.name,
                p.device_id,
                p.addr,
                p.channel,
                if p.paired { "已配对" } else { "未配对" }
            );
        }
        peers[0].addr
    };

    let pc_pub = decode_hex_32(&vault.pc_pubkey_hex)?;
    let client = PocketFsClient::new(target_addr, 2);
    let init = client.pair_init(&vault.pc_id, &vault.pc_name, &pc_pub)?;
    let phone_pub_hex = hex::encode(init.phone_pubkey);
    let shared_key = derive_shared_key(&vault.pc_privkey_hex, &phone_pub_hex)?;
    let sas = compute_sas_code(&shared_key, &pc_pub, &init.phone_pubkey);

    println!(
        "\n=== EdgeLink v2 6位安全校验码: {} ===\n请在手机「{}」上核对校验码并点击「允许挂载 / 信任此电脑」...",
        sas, init.device_name
    );

    let deadline = Instant::now() + Duration::from_secs(60);
    let mut approved = init.status == 1;
    while !approved && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(500));
        match client.pair_status(&vault.pc_id)? {
            1 => {
                approved = true;
                break;
            }
            2 => bail!("Pairing rejected on phone"),
            _ => {}
        }
    }
    if !approved {
        bail!("Pairing timed out");
    }

    vault.upsert_peer(PairedPeer {
        device_id: init.device_id.clone(),
        name: init.device_name.clone(),
        pubkey_hex: phone_pub_hex,
        shared_key_hex: hex::encode(shared_key),
        last_known_ips: vec![target_addr.ip().to_string()],
        auto_mount: true,
    });
    save_vault(&vault)?;
    println!(
        "配对成功！已写入共享信任库 ({})。",
        pocketfs_core::edgelink::vault_path().display()
    );
    Ok(())
}

fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "pocketfs=info,pocketfs_core=info".into()),
        )
        .init();

    let cli = Cli::parse();
    let adb = find_adb();

    match cli.command {
        Commands::Devices => {
            let vault = load_or_create_vault()?;
            println!("=== EdgeLink v2 Peers (No ADB needed) ===");
            for p in discover_edgelink_v2(&vault, Duration::from_millis(1200)).unwrap_or_default() {
                println!(
                    "  {}\tname={}\tid={}\tpaired={}\tvia={}",
                    p.addr, p.name, p.device_id, p.paired, p.channel
                );
            }
            println!("=== ADB Devices ===");
            for d in list_devices(&adb).unwrap_or_default() {
                println!("  {}\tmodel={}\tfolder={}", d.serial, d.model, d.display_name);
            }
        }
        Commands::Pair { peer } => {
            run_cli_pair(peer)?;
        }
        Commands::Mount {
            drive,
            serial,
            peer,
            direct,
            remote_root,
            apk,
            chunk_kb,
            cache_mb,
            prefetch,
            pool,
        } => {
            let apk_path = apk.unwrap_or_else(default_apk_path);
            let chunk_size = chunk_kb.max(64) * 1024;
            let max_cached_chunks = ((cache_mb.max(8) * 1024 * 1024) / chunk_size).max(16);
            let cache_cfg = CacheConfig {
                chunk_size,
                max_cached_chunks,
                prefetch_chunks: prefetch,
                ..Default::default()
            };

            let (guards, mounts) = connect_devices(
                &adb,
                serial.as_deref(),
                peer,
                direct,
                &remote_root,
                &apk_path,
                &cache_cfg,
                pool,
            )?;

            // Always organize as Z:\<DeviceName>\ so video editor export paths stay fixed
            let router = Arc::new(PocketFsRouter::new(mounts, false));
            let mount_handle = WinFspMountHandle::start(&drive, "PocketFS", router)?;

            println!("PocketFS mounted at {drive}! Press Ctrl+C to unmount.");
            let running = Arc::new(AtomicBool::new(true));
            let r = Arc::clone(&running);
            ctrlc::set_handler(move || {
                r.store(false, Ordering::SeqCst);
            })?;
            while running.load(Ordering::SeqCst) {
                std::thread::sleep(Duration::from_millis(200));
            }
            drop(mount_handle);
            drop(guards);
        }
        Commands::Gui {
            drive,
            peer,
            direct,
            apk,
        } => {
            let apk_path = apk.unwrap_or_else(default_apk_path);
            let state = GuiState::new(drive, apk_path.clone());
            if let Some(addr) = peer {
                let (guards, mounts) = connect_devices(
                    &adb,
                    None,
                    Some(addr),
                    direct,
                    "/sdcard",
                    &apk_path,
                    &CacheConfig::default(),
                    6,
                )?;
                *state.devices.lock() = mounts
                    .iter()
                    .map(|m| {
                        (
                            m.device.display_name.clone(),
                            m.device.model.clone(),
                            Arc::clone(&m.fs),
                        )
                    })
                    .collect();
                *state.guards.lock() = guards;
                state.mount_now();
            } else {
                let st_bg = Arc::clone(&state);
                std::thread::spawn(move || st_bg.scan_and_connect());
            }
            gui::run_gui(state)?;
        }
        Commands::Bench {
            serial,
            peer,
            file,
            apk,
            write_mb,
        } => {
            let apk_path = apk.unwrap_or_else(default_apk_path);
            let (_guards, mounts) = connect_devices(
                &adb,
                serial.as_deref(),
                peer,
                peer.is_none() && serial.is_none(),
                "/sdcard",
                &apk_path,
                &CacheConfig::default(),
                6,
            )?;
            let mount = mounts.first().context("No device connected for bench")?;
            let fs = &mount.fs;

            let t0 = Instant::now();
            let root_entries = fs.list("")?;
            let t_list_cold = t0.elapsed();
            let t1 = Instant::now();
            let _ = fs.list("")?;
            let t_list_hot = t1.elapsed();
            println!(
                "Device {} ({}): root entries={}, cold list={:?}, cached list={:?}",
                mount.device.model,
                mount.device.serial,
                root_entries.len(),
                t_list_cold,
                t_list_hot
            );

            // Sequential Write Benchmark (WriteHandleCache + OP_COMMIT_CLOSE)
            let bench_path = "Download/pocketfs_bench_write.bin";
            let total_bytes = write_mb.max(1) * 1024 * 1024;
            let chunk = vec![0xA5u8; 512 * 1024];
            fs.create(bench_path, false, true)?;
            let tw0 = Instant::now();
            let mut off = 0u64;
            while (off as usize) < total_bytes {
                let len = (total_bytes - off as usize).min(chunk.len());
                fs.write_at(bench_path, off, &chunk[..len])?;
                off += len as u64;
            }
            fs.commit_close(bench_path)?;
            let tw_elapsed = tw0.elapsed();
            let mb_per_sec = (total_bytes as f64 / (1024.0 * 1024.0)) / tw_elapsed.as_secs_f64().max(0.0001);
            println!(
                "Sequential Write ({} MiB in 512KiB chunks + OP_COMMIT_CLOSE): {:?} ({:.2} MB/s)",
                write_mb.max(1),
                tw_elapsed,
                mb_per_sec
            );
            let _ = fs.delete(bench_path);

            if let Some(f) = file {
                let st = fs.stat(&f)?;
                let mut buf = vec![0u8; 256 * 1024];
                let t_head = Instant::now();
                let n0 = fs.read_at(&f, 0, &mut buf)?;
                let d_head = t_head.elapsed();
                let mid_off = st.size / 2;
                let t_mid = Instant::now();
                let n1 = fs.read_at(&f, mid_off, &mut buf)?;
                let d_mid = t_mid.elapsed();
                let tail_off = st.size.saturating_sub(256 * 1024);
                let t_tail = Instant::now();
                let n2 = fs.read_at(&f, tail_off, &mut buf)?;
                let d_tail = t_tail.elapsed();
                let t_hit = Instant::now();
                let _ = fs.read_at(&f, mid_off, &mut buf)?;
                let d_hit = t_hit.elapsed();
                println!(
                    "Seek test on {} (size={} bytes): head({}B)={:?}, mid({}B)={:?}, tail({}B)={:?}, LRU hit={:?}, stats={:?}",
                    f, st.size, n0, d_head, n1, d_mid, n2, d_tail, d_hit, fs.stats()
                );
            }
        }
    }

    Ok(())
}
