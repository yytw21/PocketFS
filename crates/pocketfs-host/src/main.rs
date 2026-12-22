mod bench_format;
mod gui;
mod transfer;
mod winfsp_fs;

use anyhow::{bail, Context, Result};
use clap::{Parser, Subcommand};
use gui::GuiState;
use pocketfs_core::adb::{
    deploy_and_start_agent, find_adb, list_devices, AdbDevice, DeviceAgentGuard, ADB_AGENT_BASE_PORT,
};
use pocketfs_core::cache::CacheConfig;
use pocketfs_core::edgelink::{
    discover_edgelink_v2, load_or_create_vault, local_pc_identity, sanitize_device_name, save_vault,
    PairedPeer,
};
use pocketfs_core::{
    begin_handshake, AuthCreds, CachedRemoteFs, CodeCheck, PeerInfo, PhoneState, PocketFsClient,
};
use std::io::{BufRead, Write};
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
    /// Mount connected Android device(s) as a local Windows virtual drive (e.g. Z:\<DeviceName>\)
    Mount {
        #[arg(short, long, default_value = "Z:")]
        drive: String,
        #[arg(short, long)]
        serial: Option<String>,
        /// Direct LAN peer IP:port (no ADB required, e.g. 192.168.1.20:19600)
        #[arg(long)]
        peer: Option<SocketAddr>,
        /// Prefer ADB-free EdgeLink v2 discovery (falls back to ADB if no phone is found)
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
    /// A/B benchmark of format-aware prefetch (image-folder heads + MP4 moov index)
    BenchFormat {
        #[arg(short, long)]
        serial: Option<String>,
        #[arg(long)]
        peer: Option<SocketAddr>,
        #[arg(long)]
        apk: Option<PathBuf>,
        /// Phone folder with photos/videos
        #[arg(long, default_value = "DCIM/Camera")]
        dir: String,
        /// How many images to open
        #[arg(long, default_value_t = 40)]
        images: usize,
        /// Bytes read from each image head, in KiB
        #[arg(long, default_value_t = 64)]
        head_kb: usize,
        /// Video to open (default: largest MP4/MOV in --dir)
        #[arg(long)]
        video: Option<String>,
        #[arg(long, default_value_t = 3)]
        rounds: usize,
    },
}

fn default_apk_path() -> PathBuf {
    let mut candidates = Vec::new();
    if let Some(dir) = std::env::current_exe().ok().and_then(|p| p.parent().map(|d| d.to_path_buf())) {
        candidates.push(dir.join("pocketfs-agent.apk"));
    }
    candidates.push(PathBuf::from(r"android\app\build\outputs\apk\debug\app-debug.apk"));
    for c in &candidates {
        if c.exists() {
            return c.clone();
        }
    }
    candidates.pop().unwrap()
}

/// Interactive dual one-time-code handshake in the terminal.
fn cli_handshake(addr: SocketAddr) -> Result<(AuthCreds, PeerInfo)> {
    let (pc_name, pc_info) = local_pc_identity();
    println!("正在向 {addr} 发起连接请求...");
    let mut hs = match begin_handshake(addr, &pc_name, &pc_info) {
        Ok(h) => h,
        Err(e) => {
            let hint = e.handshake_hint();
            return Err(anyhow::Error::new(e).context(hint));
        }
    };
    println!();
    println!("手机「{}」({}) 已弹出验证窗口", hs.peer.name, hs.peer.info);
    println!("  ① 请在手机上输入本机验证码:  {}", hs.local_code);
    // Read stdin on a helper thread so the phone can be polled while the user types:
    // a rejection on the phone then ends this prompt within a second.
    let (line_tx, line_rx) = std::sync::mpsc::channel::<String>();
    std::thread::spawn(move || {
        let stdin = std::io::stdin();
        loop {
            let mut line = String::new();
            match stdin.lock().read_line(&mut line) {
                Ok(0) | Err(_) => return,
                Ok(_) => {
                    if line_tx.send(line).is_err() {
                        return;
                    }
                }
            }
        }
    });
    let prompt = || {
        print!("  ② 请输入手机屏幕上显示的 6 位验证码（直接回车 = 拒绝）: ");
        std::io::stdout().flush().ok();
    };
    prompt();
    let mut told_phone_confirmed = false;
    loop {
        let line = match line_rx.recv_timeout(Duration::from_secs(1)) {
            Ok(l) => l,
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                match hs.poll_phone() {
                    PhoneState::Rejected => {
                        println!();
                        bail!("手机端已拒绝连接（或验证超时、验证码输错次数过多）");
                    }
                    PhoneState::Confirmed if !told_phone_confirmed => {
                        told_phone_confirmed = true;
                        println!();
                        println!("  手机端已确认，只差电脑端输入验证码。");
                        prompt();
                    }
                    _ => {}
                }
                continue;
            }
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => String::new(),
        };
        if line.trim().is_empty() {
            hs.reject();
            bail!("已拒绝连接");
        }
        match hs.check_code(&line) {
            CodeCheck::Correct => break,
            CodeCheck::Wrong { attempts_left } => {
                println!("  验证码不正确，还可尝试 {attempts_left} 次");
                prompt();
            }
            CodeCheck::Exhausted => {
                hs.reject();
                bail!("验证码错误次数过多，已取消连接");
            }
        }
    }
    println!("电脑端已确认，等待手机端输入验证码并确认...");
    let peer = hs.peer.clone();
    let creds = hs.confirm().context("手机端拒绝或超时未确认")?;
    println!("双端验证通过，已建立加密连接。");
    Ok((creds, peer))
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

    // LAN / hotspot: every connection is confirmed with the dual one-time code.
    let lan_target: Option<(SocketAddr, Option<String>)> = if let Some(addr) = peer {
        Some((addr, None))
    } else if direct || serial.is_none() {
        let peers = discover_edgelink_v2(&vault, Duration::from_millis(1200)).unwrap_or_default();
        match peers.len() {
            0 => None,
            1 => Some((peers[0].addr, Some(peers[0].device_id.clone()))),
            _ => {
                println!("发现多台手机:");
                for (i, p) in peers.iter().enumerate() {
                    println!("  [{i}] {} at {} via {}", p.name, p.addr, p.channel);
                }
                print!("选择要连接的序号: ");
                std::io::stdout().flush().ok();
                let mut line = String::new();
                std::io::stdin().lock().read_line(&mut line)?;
                let idx: usize = line.trim().parse().context("无效序号")?;
                let p = peers.get(idx).context("无效序号")?;
                Some((p.addr, Some(p.device_id.clone())))
            }
        }
    } else {
        None
    };

    if let Some((addr, device_id)) = lan_target {
        // Try saved session first so previously verified phones reconnect without dual-code prompt.
        let saved_peer = device_id
            .as_deref()
            .and_then(|id| vault.find_peer(id))
            .or_else(|| vault.find_peer_by_ip(&addr.ip().to_string()))
            .cloned();
        let saved_creds = saved_peer.as_ref().and_then(|p| {
            if p.session_id.is_empty() || p.session_key_hex.len() != 64 {
                return None;
            }
            let bytes = hex::decode(&p.session_key_hex).ok()?;
            if bytes.len() != 32 {
                return None;
            }
            let mut key = [0u8; 32];
            key.copy_from_slice(&bytes);
            Some((AuthCreds { session_id: p.session_id.clone(), key }, p.name.clone()))
        });

        let (client, dev_name) = if let Some((creds, name)) = saved_creds {
            let c = Arc::new(PocketFsClient::with_auth(addr, pool, Some(creds)));
            if c.ping().is_ok() {
                (c, name)
            } else {
                let (new_creds, info) = cli_handshake(addr)?;
                let sid = new_creds.session_id.clone();
                let sk_hex = hex::encode(new_creds.key);
                let c2 = Arc::new(PocketFsClient::with_auth(addr, pool, Some(new_creds)));
                if let Some(id) = &device_id {
                    vault.upsert_peer(PairedPeer {
                        device_id: id.clone(),
                        name: info.name.clone(),
                        pubkey_hex: String::new(),
                        shared_key_hex: String::new(),
                        session_id: sid,
                        session_key_hex: sk_hex,
                        last_known_ips: vec![addr.ip().to_string()],
                        auto_mount: true,
                    });
                    let _ = save_vault(&vault);
                }
                (c2, info.name)
            }
        } else {
            let (creds, info) = cli_handshake(addr)?;
            let sid = creds.session_id.clone();
            let sk_hex = hex::encode(creds.key);
            let c = Arc::new(PocketFsClient::with_auth(addr, pool, Some(creds)));
            if let Some(id) = &device_id {
                vault.upsert_peer(PairedPeer {
                    device_id: id.clone(),
                    name: info.name.clone(),
                    pubkey_hex: String::new(),
                    shared_key_hex: String::new(),
                    session_id: sid,
                    session_key_hex: sk_hex,
                    last_known_ips: vec![addr.ip().to_string()],
                    auto_mount: true,
                });
                let _ = save_vault(&vault);
            }
            (c, info.name)
        };
        if let Some(id) = &device_id {
            client.set_reconnect_hook(make_reconnect_hook(id.clone()));
        }
        let pong = client.ping().context("加密通道建立后 PING 失败")?;
        println!("已连接: {addr} ({pong})");
        mounts.push(DeviceMount {
            device: AdbDevice {
                serial: device_id.unwrap_or_else(|| addr.to_string()),
                model: dev_name.clone(),
                display_name: sanitize_device_name(&dev_name),
            },
            fs: CachedRemoteFs::new(client, cache_cfg.clone()),
        });
        return Ok((guards, mounts));
    }
    if direct {
        println!("未发现局域网手机，回退到 ADB...");
    }

    let mut devs = list_devices(adb)?;
    if let Some(s) = serial {
        devs.retain(|d| d.serial == s);
    }
    if devs.is_empty() {
        bail!("No reachable EdgeLink v2 phones or ADB devices");
    }

    for (idx, dev) in devs.iter().enumerate() {
        let remote_port = ADB_AGENT_BASE_PORT + idx as u16;
        println!("Starting PocketFS agent on {} ({})...", dev.serial, dev.model);
        let guard = deploy_and_start_agent(adb, dev, apk_path, remote_port, remote_root)?;
        let client = Arc::new(PocketFsClient::with_auth(guard.addr(), pool, Some(guard.creds.clone())));
        client.ping().context("ADB agent rejected the session token")?;
        mounts.push(DeviceMount {
            device: dev.clone(),
            fs: CachedRemoteFs::new(client, cache_cfg.clone()),
        });
        guards.push(guard);
    }
    Ok((guards, mounts))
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
                    "  {}\tname={}\tid={}\tknown={}\tvia={}",
                    p.addr, p.name, p.device_id, p.paired, p.channel
                );
            }
            println!("=== ADB Devices ===");
            for d in list_devices(&adb).unwrap_or_default() {
                println!("  {}\tmodel={}\tfolder={}", d.serial, d.model, d.display_name);
            }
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

            // Also receive phone -> PC sends while mounted from CLI
            let transfer_hub = transfer::TransferHub::new(true, false);
            let dev_list: Vec<(String, String, Arc<CachedRemoteFs>)> = mounts
                .iter()
                .map(|m| (m.device.display_name.clone(), m.device.model.clone(), Arc::clone(&m.fs)))
                .collect();
            transfer_hub.sync_devices(&dev_list);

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
            transfer_hub.shutdown();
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
                let dev_list: Vec<(String, String, Arc<CachedRemoteFs>)> = mounts
                    .iter()
                    .map(|m| {
                        (
                            m.device.display_name.clone(),
                            m.device.model.clone(),
                            Arc::clone(&m.fs),
                        )
                    })
                    .collect();
                state.transfer.sync_devices(&dev_list);
                *state.devices.lock() = dev_list;
                *state.guards.lock() = guards;
                state.mount_now();
            } else {
                let st_bg = Arc::clone(&state);
                std::thread::spawn(move || st_bg.scan_and_connect());
            }
            gui::run_gui(state)?;
        }
        Commands::BenchFormat { serial, peer, apk, dir, images, head_kb, video, rounds } => {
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
            eprintln!("设备: {} ({})", mount.device.model, mount.device.serial);
            bench_format::run(
                Arc::clone(mount.fs.client()),
                bench_format::Options { dir, images, head_kb, video, rounds: rounds.max(1) },
            )?;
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
