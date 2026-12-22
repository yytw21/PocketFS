use crate::transfer::{TransferDir, TransferHub};
use crate::winfsp_fs::{DeviceMount, PocketFsRouter, WinFspMountHandle};
use anyhow::Result;
use eframe::egui::{self, Color32, ColorImage, CornerRadius, FontData, FontDefinitions, FontFamily, RichText, Stroke, TextureHandle, Vec2};
use parking_lot::Mutex;
use pocketfs_core::adb::{
    deploy_and_start_agent, find_adb, list_devices, AdbDevice, DeviceAgentGuard, ADB_AGENT_BASE_PORT,
};
use pocketfs_core::cache::CacheConfig;
use pocketfs_core::edgelink::{
    discover_edgelink_v2, load_or_create_vault, local_pc_identity, sanitize_device_name, save_vault,
    DiscoveredPeer, PairedPeer,
};
use pocketfs_core::{
    begin_handshake, AuthCreds, CachedRemoteFs, CodeCheck, FsError, PhoneState, PocketFsClient,
};
use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::os::windows::process::CommandExt;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc};
use std::time::{Duration, Instant};

const CREATE_NO_WINDOW: u32 = 0x0800_0000;

fn shell_open(path: &str) -> bool {
    use windows_sys::Win32::UI::Shell::ShellExecuteW;
    use windows_sys::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;
    let wide = |s: &str| s.encode_utf16().chain(std::iter::once(0)).collect::<Vec<u16>>();
    let op = wide("open");
    let file = wide(path);
    let r = unsafe {
        ShellExecuteW(
            std::ptr::null_mut(),
            op.as_ptr(),
            file.as_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            SW_SHOWNORMAL,
        )
    };
    r as isize > 32
}

#[derive(Clone)]
pub struct PairingUiState {
    pub device_name: String,
    pub device_info: String,
    pub addr: SocketAddr,
    /// Code shown on the PC; the phone user types it on the phone.
    pub local_code: String,
    pub status_msg: String,
    /// True while the PC user still has to type the code shown on the phone.
    pub awaiting_code: bool,
}

pub enum PairAction {
    Submit(String),
    Reject,
}

pub struct GuiState {
    pub drive: String,
    pub apk_path: PathBuf,
    pub devices: Mutex<Vec<(String, String, Arc<CachedRemoteFs>)>>,
    pub discovered_peers: Mutex<Vec<DiscoveredPeer>>,
    pub pairing: Mutex<Option<PairingUiState>>,
    pub pair_tx: Mutex<Option<mpsc::Sender<PairAction>>>,
    /// Trusted sessions (device_id -> creds, name), loaded from peers.json on startup
    /// so previously verified phones reconnect silently without repeating dual-code verification.
    pub sessions: Mutex<HashMap<String, (AuthCreds, String)>>,
    pub mount_handle: Mutex<Option<WinFspMountHandle>>,
    pub is_mounted: AtomicBool,
    pub router: Mutex<Option<Arc<PocketFsRouter>>>,
    pub guards: Mutex<Vec<DeviceAgentGuard>>,
    pub transfer: Arc<TransferHub>,
    pub should_quit: AtomicBool,
    pub scanning: AtomicBool,
    pub last_error: Mutex<String>,
}

impl GuiState {
    pub fn new(drive: String, apk_path: PathBuf) -> Arc<Self> {
        let mut initial_sessions = HashMap::new();
        if let Ok(vault) = load_or_create_vault() {
            for p in vault.peers {
                if !p.session_id.is_empty() && p.session_key_hex.len() == 64 {
                    if let Ok(bytes) = hex::decode(&p.session_key_hex) {
                        if bytes.len() == 32 {
                            let mut key = [0u8; 32];
                            key.copy_from_slice(&bytes);
                            initial_sessions.insert(
                                p.device_id,
                                (
                                    AuthCreds {
                                        session_id: p.session_id,
                                        key,
                                    },
                                    p.name,
                                ),
                            );
                        }
                    }
                }
            }
        }
        Arc::new(Self {
            drive,
            apk_path,
            devices: Mutex::new(Vec::new()),
            discovered_peers: Mutex::new(Vec::new()),
            pairing: Mutex::new(None),
            pair_tx: Mutex::new(None),
            sessions: Mutex::new(initial_sessions),
            mount_handle: Mutex::new(None),
            is_mounted: AtomicBool::new(false),
            router: Mutex::new(None),
            guards: Mutex::new(Vec::new()),
            transfer: TransferHub::new(true, true),
            should_quit: AtomicBool::new(false),
            scanning: AtomicBool::new(false),
            last_error: Mutex::new(String::new()),
        })
    }

    fn reconnect_hook(dev_id: String) -> pocketfs_core::client::ReconnectHook {
        Arc::new(move || {
            let v = load_or_create_vault().ok()?;
            discover_edgelink_v2(&v, Duration::from_millis(900))
                .ok()?
                .into_iter()
                .find(|x| x.device_id == dev_id)
                .map(|x| x.addr)
        })
    }

    pub fn scan_and_connect(&self) {
        if self.scanning.swap(true, Ordering::SeqCst) {
            return;
        }
        let old_mh = self.mount_handle.lock().take();
        self.is_mounted.store(false, Ordering::SeqCst);
        drop(old_mh);
        *self.router.lock() = None;
        self.devices.lock().clear();
        let old_guards = std::mem::take(&mut *self.guards.lock());
        drop(old_guards);

        let cache_cfg = CacheConfig::default();
        let mut new_devs = Vec::new();
        let mut new_guards = Vec::new();

        if let Ok(vault) = load_or_create_vault() {
            if let Ok(peers) = discover_edgelink_v2(&vault, Duration::from_millis(1000)) {
                *self.discovered_peers.lock() = peers.clone();
                // Only phones verified earlier in this run reconnect silently (session resume).
                for p in peers {
                    let known = self.sessions.lock().get(&p.device_id).cloned();
                    let Some((creds, name)) = known else { continue };
                    let client = Arc::new(PocketFsClient::with_auth(p.addr, 6, Some(creds)));
                    client.set_reconnect_hook(Self::reconnect_hook(p.device_id.clone()));
                    match client.ping() {
                        Ok(_) => {
                            let fs = CachedRemoteFs::new(client, cache_cfg.clone());
                            new_devs.push((sanitize_device_name(&name), name, fs));
                        }
                        Err(FsError::PermissionDenied) => {
                            // User revoked this PC on the phone: clear saved session so it asks to verify again.
                            self.sessions.lock().remove(&p.device_id);
                            if let Ok(mut v) = load_or_create_vault() {
                                v.clear_peer_session(&p.device_id);
                                let _ = save_vault(&v);
                            }
                        }
                        Err(_) => {}
                    }
                }
            }
        }

        // Only fall back to headless ADB mode when no EdgeLink v2 LAN peers were found.
        // If LAN peers are present, prefer the encrypted LAN session (auto-resumed above
        // or initiated via the "连接（双端验证）" button) so phone<->PC features work.
        let has_lan_peers = !self.discovered_peers.lock().is_empty();
        if new_devs.is_empty() && !has_lan_peers {
            let adb = find_adb();
            if let Ok(adb_devs) = list_devices(&adb) {
                for (idx, dev) in adb_devs.iter().enumerate() {
                    let remote_port = ADB_AGENT_BASE_PORT + idx as u16;
                    match deploy_and_start_agent(&adb, dev, &self.apk_path, remote_port, "/sdcard") {
                        Ok(guard) => {
                            let client = Arc::new(PocketFsClient::with_auth(
                                guard.addr(),
                                6,
                                Some(guard.creds.clone()),
                            ));
                            let fs = CachedRemoteFs::new(client, cache_cfg.clone());
                            new_devs.push((dev.display_name.clone(), dev.model.clone(), fs));
                            new_guards.push(guard);
                        }
                        Err(e) => *self.last_error.lock() = format!("ADB 启动失败 ({}): {e}", dev.model),
                    }
                }
            }
        }

        self.transfer.sync_devices(&new_devs);
        *self.devices.lock() = new_devs;
        *self.guards.lock() = new_guards;

        if !self.devices.lock().is_empty() {
            self.mount_now();
        }
        self.scanning.store(false, Ordering::SeqCst);
    }

    fn set_pair_status(&self, msg: &str, awaiting: bool) {
        if let Some(p) = self.pairing.lock().as_mut() {
            p.status_msg = msg.to_string();
            p.awaiting_code = awaiting;
        }
    }

    /// Dual one-time-code handshake driven by the GUI pairing card.
    pub fn start_pairing(self: &Arc<Self>, peer: DiscoveredPeer) {
        if self.pair_tx.lock().is_some() {
            return;
        }
        let st = Arc::clone(self);
        let (tx, rx) = mpsc::channel::<PairAction>();
        *self.pair_tx.lock() = Some(tx);
        *self.pairing.lock() = Some(PairingUiState {
            device_name: peer.name.clone(),
            device_info: String::new(),
            addr: peer.addr,
            local_code: "------".into(),
            status_msg: "正在发起连接请求...".into(),
            awaiting_code: false,
        });
        std::thread::spawn(move || {
            let (pc_name, pc_info) = local_pc_identity();
            let mut hs = match begin_handshake(peer.addr, &pc_name, &pc_info) {
                Ok(h) => h,
                Err(e) => {
                    st.set_pair_status(&format!("{}（{e}）", e.handshake_hint()), false);
                    *st.pair_tx.lock() = None;
                    return;
                }
            };
            if let Some(p) = st.pairing.lock().as_mut() {
                p.device_name = hs.peer.name.clone();
                p.device_info = hs.peer.info.clone();
                p.local_code = hs.local_code.clone();
                p.status_msg = "请在手机上输入上方验证码，并在下方输入手机屏幕上的验证码".into();
                p.awaiting_code = true;
            }
            let deadline = Instant::now() + Duration::from_secs(185);
            let mut told_phone_confirmed = false;
            loop {
                if Instant::now() > deadline {
                    hs.reject();
                    st.set_pair_status("验证超时，已取消本次连接", false);
                    *st.pair_tx.lock() = None;
                    return;
                }
                match rx.recv_timeout(Duration::from_secs(1)) {
                    Err(mpsc::RecvTimeoutError::Timeout) => match hs.poll_phone() {
                        PhoneState::Rejected => {
                            st.set_pair_status("手机端已拒绝连接（或验证超时、验证码输错次数过多）", false);
                            *st.pair_tx.lock() = None;
                            return;
                        }
                        PhoneState::Confirmed if !told_phone_confirmed => {
                            told_phone_confirmed = true;
                            st.set_pair_status("手机端已确认，请在下方输入手机上显示的验证码", true);
                        }
                        _ => {}
                    },
                    Ok(PairAction::Submit(code)) => match hs.check_code(&code) {
                        CodeCheck::Correct => break,
                        CodeCheck::Wrong { attempts_left } => {
                            st.set_pair_status(&format!("验证码不正确，还可尝试 {attempts_left} 次"), true)
                        }
                        CodeCheck::Exhausted => {
                            hs.reject();
                            st.set_pair_status("验证码错误次数过多，已取消本次连接", false);
                            *st.pair_tx.lock() = None;
                            return;
                        }
                    },
                    Ok(PairAction::Reject) | Err(mpsc::RecvTimeoutError::Disconnected) => {
                        hs.reject();
                        *st.pairing.lock() = None;
                        *st.pair_tx.lock() = None;
                        return;
                    }
                }
            }
            st.set_pair_status("电脑端已确认，等待手机端输入验证码并确认...", false);
            let info = hs.peer.clone();
            match hs.confirm() {
                Ok(creds) => {
                    let sid = creds.session_id.clone();
                    let sk_hex = hex::encode(creds.key);
                    st.sessions
                        .lock()
                        .insert(peer.device_id.clone(), (creds, info.name.clone()));
                    if let Ok(mut vault) = load_or_create_vault() {
                        vault.upsert_peer(PairedPeer {
                            device_id: peer.device_id.clone(),
                            name: info.name,
                            pubkey_hex: String::new(),
                            shared_key_hex: String::new(),
                            session_id: sid,
                            session_key_hex: sk_hex,
                            last_known_ips: vec![peer.addr.ip().to_string()],
                            auto_mount: true,
                        });
                        let _ = save_vault(&vault);
                    }
                    *st.pairing.lock() = None;
                    *st.pair_tx.lock() = None;
                    st.scan_and_connect();
                }
                Err(e) => {
                    st.set_pair_status(&format!("手机端拒绝或超时未确认：{e}"), false);
                    *st.pair_tx.lock() = None;
                }
            }
        });
    }

    pub fn mount_now(&self) {
        let mut mh = self.mount_handle.lock();
        if mh.is_some() {
            return;
        }
        let devs = self.devices.lock();
        if devs.is_empty() {
            return;
        }
        let mounts: Vec<DeviceMount> = devs
            .iter()
            .map(|(dn, model, fs)| DeviceMount {
                device: AdbDevice {
                    serial: dn.clone(),
                    model: model.clone(),
                    display_name: dn.clone(),
                },
                fs: Arc::clone(fs),
            })
            .collect();
        let router = Arc::new(PocketFsRouter::new(mounts, false));
        match WinFspMountHandle::start(&self.drive, "PocketFS", Arc::clone(&router)) {
            Ok(h) => {
                *mh = Some(h);
                self.is_mounted.store(true, Ordering::SeqCst);
                *self.router.lock() = Some(router);
            }
            Err(e) => *self.last_error.lock() = format!("挂载 {} 失败: {e}（是否已安装 WinFsp？盘符是否被占用？）", self.drive),
        }
    }
}

#[derive(Clone)]
struct UiItem {
    rel: String,
    name: String,
    is_dir: bool,
    size: u64,
}

#[derive(PartialEq, Eq, Clone, Copy)]
enum Tab {
    Home,
    Files,
    List,
}

struct ThumbResult {
    key: (usize, String),
    img: ColorImage,
}

struct QueryResult {
    title: String,
    items: Vec<UiItem>,
}

fn make_app_icon() -> egui::IconData {
    let size = 64usize;
    let mut rgba = vec![0u8; size * size * 4];
    for y in 0..size {
        for x in 0..size {
            let fx = x as f32 / (size - 1) as f32;
            let fy = y as f32 / (size - 1) as f32;
            // Rounded square mask (radius ~14px)
            let dx = (x as f32 - 31.5).abs() - 18.0;
            let dy = (y as f32 - 31.5).abs() - 18.0;
            let dist = dx.max(0.0).hypot(dy.max(0.0)) + dx.max(dy).min(0.0) - 13.5;
            if dist > 0.5 {
                continue;
            }
            // Blue (#2563EB) to Cyan (#06B6D4) diagonal gradient
            let t = ((fx + fy) * 0.5).clamp(0.0, 1.0);
            let mut r = (37.0 + (6.0 - 37.0) * t) as u8;
            let mut g = (99.0 + (182.0 - 99.0) * t) as u8;
            let mut b = (235.0 + (212.0 - 235.0) * t) as u8;

            // White folder silhouette inside (x in 15..49, y in 18..47)
            let in_tab = x >= 15 && x <= 30 && y >= 17 && y <= 23;
            let in_body = x >= 15 && x <= 49 && y >= 22 && y <= 47;
            if in_tab || in_body {
                r = 255;
                g = 255;
                b = 255;
                // Top blue arrow (y ~ 30, x in 23..41)
                if (y as i32 - 30).abs() <= 1 && x >= 23 && x <= 41 {
                    r = 37; g = 99; b = 235;
                }
                if x >= 37 && x <= 42 && (x as i32 - 37 - (y as i32 - 30).abs()).abs() <= 1 && (y as i32 - 30).abs() <= 4 {
                    r = 37; g = 99; b = 235;
                }
                // Bottom cyan arrow (y ~ 38, x in 23..41)
                if (y as i32 - 38).abs() <= 1 && x >= 23 && x <= 41 {
                    r = 8; g = 145; b = 178;
                }
                if x >= 22 && x <= 27 && (27 - x as i32 - (y as i32 - 38).abs()).abs() <= 1 && (y as i32 - 38).abs() <= 4 {
                    r = 8; g = 145; b = 178;
                }
            }

            let idx = (y * size + x) * 4;
            rgba[idx] = r;
            rgba[idx + 1] = g;
            rgba[idx + 2] = b;
            rgba[idx + 3] = 255;
        }
    }
    egui::IconData {
        rgba,
        width: size as u32,
        height: size as u32,
    }
}

pub fn run_gui(state: Arc<GuiState>) -> Result<()> {
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title("PocketFS 无线虚拟盘")
            .with_icon(Arc::new(make_app_icon()))
            .with_inner_size([620.0, 820.0])
            .with_min_inner_size([480.0, 580.0]),
        ..Default::default()
    };

    let cleanup_state = Arc::clone(&state);
    let res = eframe::run_native(
        "PocketFS",
        options,
        Box::new(move |cc| {
            setup_fonts(&cc.egui_ctx);
            setup_light_style(&cc.egui_ctx);
            Ok(Box::new(PocketFsApp::new(state)))
        }),
    )
    .map_err(|e| anyhow::anyhow!("eframe error: {e}"));

    // Clean up WinFsp mount, transfer receivers/SendTo shortcuts & ADB guards AFTER window closes.
    // Cap cleanup wait at 1.2s so closing the window never hangs on a stalled WinFsp or ADB call.
    cleanup_state.transfer.shutdown();
    let (done_tx, done_rx) = mpsc::channel();
    std::thread::spawn(move || {
        let old_mh = cleanup_state.mount_handle.lock().take();
        cleanup_state.is_mounted.store(false, Ordering::SeqCst);
        drop(old_mh);
        let old_guards = std::mem::take(&mut *cleanup_state.guards.lock());
        drop(old_guards);
        let _ = done_tx.send(());
    });
    let _ = done_rx.recv_timeout(Duration::from_millis(1200));
    if res.is_ok() {
        std::process::exit(0);
    }
    res
}

fn setup_fonts(ctx: &egui::Context) {
    let font_paths = [
        r"C:\Windows\Fonts\msyh.ttc",
        r"C:\Windows\Fonts\msyh.ttf",
        r"C:\Windows\Fonts\simhei.ttf",
        r"C:\Windows\Fonts\simsun.ttc",
    ];
    for p in font_paths {
        if let Ok(bytes) = std::fs::read(p) {
            let mut fonts = FontDefinitions::default();
            fonts
                .font_data
                .insert("cjk".to_owned(), Arc::new(FontData::from_owned(bytes)));
            fonts
                .families
                .entry(FontFamily::Proportional)
                .or_default()
                .insert(0, "cjk".to_owned());
            fonts
                .families
                .entry(FontFamily::Monospace)
                .or_default()
                .insert(0, "cjk".to_owned());
            ctx.set_fonts(fonts);
            break;
        }
    }
}

fn setup_light_style(ctx: &egui::Context) {
    let mut visuals = egui::Visuals::light();
    visuals.panel_fill = Color32::from_rgb(245, 246, 250);
    visuals.window_fill = Color32::from_rgb(255, 255, 255);
    visuals.widgets.noninteractive.bg_fill = Color32::from_rgb(255, 255, 255);
    visuals.widgets.noninteractive.fg_stroke = Stroke::new(1.0_f32, Color32::from_rgb(17, 24, 39));
    visuals.widgets.inactive.bg_fill = Color32::from_rgb(241, 245, 249);
    visuals.widgets.inactive.fg_stroke = Stroke::new(1.0_f32, Color32::from_rgb(30, 41, 59));
    visuals.widgets.hovered.bg_fill = Color32::from_rgb(226, 232, 240);
    visuals.widgets.active.bg_fill = Color32::from_rgb(219, 234, 254);
    ctx.set_visuals(visuals);
}

struct PocketFsApp {
    state: Arc<GuiState>,
    selected_dev: usize,
    tab: Tab,
    list_title: String,
    items: Vec<UiItem>,
    loading: bool,
    dir_stack: Vec<(String, String)>,
    search_input: String,
    status_note: String,
    thumbs: HashMap<(usize, String), TextureHandle>,
    thumb_pending: HashSet<(usize, String)>,
    thumb_tx: mpsc::Sender<ThumbResult>,
    thumb_rx: mpsc::Receiver<ThumbResult>,
    query_tx: mpsc::Sender<QueryResult>,
    query_rx: mpsc::Receiver<QueryResult>,
    last_sample_at: Instant,
    last_read_bytes: u64,
    last_write_bytes: u64,
    read_mb_s: f64,
    write_mb_s: f64,
    pair_input: String,
}

impl PocketFsApp {
    fn new(state: Arc<GuiState>) -> Self {
        let (thumb_tx, thumb_rx) = mpsc::channel();
        let (query_tx, query_rx) = mpsc::channel();
        Self {
            state,
            selected_dev: 0,
            tab: Tab::Home,
            list_title: String::new(),
            items: Vec::new(),
            loading: false,
            dir_stack: Vec::new(),
            search_input: String::new(),
            status_note: String::new(),
            thumbs: HashMap::new(),
            thumb_pending: HashSet::new(),
            thumb_tx,
            thumb_rx,
            query_tx,
            query_rx,
            last_sample_at: Instant::now(),
            last_read_bytes: 0,
            last_write_bytes: 0,
            read_mb_s: 0.0,
            write_mb_s: 0.0,
            pair_input: String::new(),
        }
    }

    fn is_image(name: &str) -> bool {
        let lower = name.to_ascii_lowercase();
        lower.ends_with(".jpg")
            || lower.ends_with(".jpeg")
            || lower.ends_with(".png")
            || lower.ends_with(".webp")
            || lower.ends_with(".gif")
            || lower.ends_with(".bmp")
    }

    fn fmt_size(bytes: u64) -> String {
        if bytes >= 1_048_576 {
            format!("{:.2} MB", bytes as f64 / 1_048_576.0)
        } else {
            format!("{:.1} KB", bytes as f64 / 1024.0)
        }
    }

    fn trigger_query(&mut self, kind: u8, arg: &str, title: &str, target_tab: Tab) {
        self.tab = target_tab;
        self.list_title = title.to_string();
        self.items.clear();
        self.loading = true;
        if target_tab != Tab::List {
            self.dir_stack.clear();
        }
        let dev_idx = self.selected_dev;
        let fs_opt = self
            .state
            .devices
            .lock()
            .get(dev_idx)
            .map(|x| Arc::clone(&x.2));
        let tx = self.query_tx.clone();
        let arg_s = arg.to_string();
        let title_s = title.to_string();
        std::thread::spawn(move || {
            let items = if let Some(fs) = fs_opt {
                fs.query(kind, &arg_s)
                    .unwrap_or_default()
                    .into_iter()
                    .map(|it| UiItem {
                        rel: it.rel_path,
                        name: it.name,
                        is_dir: it.is_dir,
                        size: it.size,
                    })
                    .collect()
            } else {
                Vec::new()
            };
            let _ = tx.send(QueryResult {
                title: title_s,
                items,
            });
        });
    }

    fn trigger_dir(&mut self, path: &str, title: &str, push_stack: bool) {
        if push_stack {
            self.dir_stack.push((path.to_string(), title.to_string()));
        }
        self.tab = Tab::List;
        self.list_title = title.to_string();
        self.items.clear();
        self.loading = true;

        let dev_idx = self.selected_dev;
        let fs_opt = self
            .state
            .devices
            .lock()
            .get(dev_idx)
            .map(|x| Arc::clone(&x.2));
        let tx = self.query_tx.clone();
        let path_s = path.to_string();
        let title_s = title.to_string();
        std::thread::spawn(move || {
            let mut items = Vec::new();
            if let Some(fs) = fs_opt {
                if let Ok(entries) = fs.list(&path_s) {
                    for it in entries.iter() {
                        if it.name.starts_with('.') {
                            continue;
                        }
                        let rel = if path_s.is_empty() {
                            it.name.clone()
                        } else {
                            format!("{}/{}", path_s.trim_matches('/'), it.name)
                        };
                        items.push(UiItem {
                            rel,
                            name: it.name.clone(),
                            is_dir: it.is_dir,
                            size: it.size,
                        });
                    }
                    items.sort_by(|a, b| b.is_dir.cmp(&a.is_dir).then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase())));
                }
            }
            let _ = tx.send(QueryResult {
                title: title_s,
                items,
            });
        });
    }

    fn ensure_thumb(&mut self, rel: &str, ctx: &egui::Context) {
        let key = (self.selected_dev, rel.to_string());
        if self.thumbs.contains_key(&key) || self.thumb_pending.contains(&key) {
            return;
        }
        if self.thumb_pending.len() > 24 {
            return;
        }
        let fs_opt = self
            .state
            .devices
            .lock()
            .get(self.selected_dev)
            .map(|x| Arc::clone(&x.2));
        let Some(fs) = fs_opt else { return };
        self.thumb_pending.insert(key.clone());
        let tx = self.thumb_tx.clone();
        let rel_s = rel.to_string();
        let ctx_c = ctx.clone();
        std::thread::spawn(move || {
            if let Ok(bytes) = fs.thumb(&rel_s, 220) {
                if let Ok(dyn_img) = image::load_from_memory(&bytes) {
                    let rgba = dyn_img.to_rgba8();
                    let size = [rgba.width() as usize, rgba.height() as usize];
                    let ci = ColorImage::from_rgba_unmultiplied(size, rgba.as_raw());
                    let _ = tx.send(ThumbResult { key, img: ci });
                    ctx_c.request_repaint();
                }
            }
        });
    }

    fn open_file(&mut self, rel: &str) {
        let mounted = self.state.is_mounted.load(Ordering::Relaxed);
        if !mounted {
            self.state.mount_now();
        }
        let devs = self.state.devices.lock();
        if let Some((dn, _, _)) = devs.get(self.selected_dev) {
            let win_path = format!("{}\\{}\\{}", self.state.drive, dn, rel.replace('/', "\\"));
            // ShellExecuteW instead of `cmd /c start`: a phone-side file name such as
            // "a&calc.exe" must never be parsed by cmd.exe as a second command.
            self.status_note = if shell_open(&win_path) {
                format!("已打开: {rel}")
            } else {
                format!("无法打开: {rel}")
            };
        } else {
            self.status_note = "请先连接手机并挂载 Z: 盘".to_string();
        }
    }

    fn draw_vector_glyph(painter: &egui::Painter, rect: egui::Rect, kind: &str, col: Color32, bg_col: Color32) {
        let c = rect.center();
        let s = rect.width() * 0.27;
        let st = Stroke::new(1.8_f32, col);
        match kind {
            "DOC" => {
                let r = egui::Rect::from_center_size(c, Vec2::new(s * 1.65, s * 1.95));
                painter.rect_filled(r, CornerRadius::same(3), col);
                let line_st = Stroke::new(1.6_f32, bg_col);
                painter.line_segment([c + Vec2::new(-s * 0.42, -s * 0.35), c + Vec2::new(s * 0.42, -s * 0.35)], line_st);
                painter.line_segment([c + Vec2::new(-s * 0.42, 0.0), c + Vec2::new(s * 0.42, 0.0)], line_st);
                painter.line_segment([c + Vec2::new(-s * 0.42, s * 0.35), c + Vec2::new(s * 0.18, s * 0.35)], line_st);
            }
            "IMG" => {
                let r = egui::Rect::from_center_size(c, Vec2::new(s * 1.9, s * 1.6));
                painter.rect_stroke(r, CornerRadius::same(3), st, egui::StrokeKind::Inside);
                painter.circle_filled(c + Vec2::new(-s * 0.38, -s * 0.28), s * 0.16, col);
                painter.line_segment([c + Vec2::new(-s * 0.72, s * 0.5), c + Vec2::new(-s * 0.15, -s * 0.05)], st);
                painter.line_segment([c + Vec2::new(-s * 0.15, -s * 0.05), c + Vec2::new(s * 0.22, s * 0.32)], st);
                painter.line_segment([c + Vec2::new(s * 0.22, s * 0.32), c + Vec2::new(s * 0.48, s * 0.05)], st);
                painter.line_segment([c + Vec2::new(s * 0.48, s * 0.05), c + Vec2::new(s * 0.76, s * 0.5)], st);
            }
            "VID" => {
                let r = egui::Rect::from_center_size(c + Vec2::new(-s * 0.28, 0.0), Vec2::new(s * 1.25, s * 1.22));
                painter.rect_filled(r, CornerRadius::same(3), col);
                painter.add(egui::Shape::convex_polygon(
                    vec![
                        c + Vec2::new(s * 0.44, -s * 0.18),
                        c + Vec2::new(s * 0.94, -s * 0.46),
                        c + Vec2::new(s * 0.94, s * 0.46),
                        c + Vec2::new(s * 0.44, s * 0.18),
                    ],
                    col,
                    Stroke::NONE,
                ));
            }
            "AUD" => {
                painter.circle_filled(c + Vec2::new(-s * 0.28, s * 0.48), s * 0.32, col);
                painter.line_segment([c + Vec2::new(s * 0.02, s * 0.45), c + Vec2::new(s * 0.02, -s * 0.76)], st);
                painter.line_segment([c + Vec2::new(s * 0.02, -s * 0.76), c + Vec2::new(s * 0.62, -s * 0.46)], st);
            }
            "ZIP" => {
                let r = egui::Rect::from_center_size(c, Vec2::new(s * 1.48, s * 1.88));
                painter.rect_stroke(r, CornerRadius::same(3), st, egui::StrokeKind::Inside);
                for i in -2..=1 {
                    let y = c.y + i as f32 * s * 0.34;
                    let dx = if i % 2 == 0 { -s * 0.18 } else { s * 0.02 };
                    painter.line_segment([egui::pos2(c.x + dx, y), egui::pos2(c.x + dx + s * 0.2, y)], st);
                }
                let tab = egui::Rect::from_center_size(c + Vec2::new(0.0, s * 0.48), Vec2::new(s * 0.44, s * 0.38));
                painter.rect_filled(tab, CornerRadius::same(1), col);
            }
            "APK" => {
                // Half-circle dome + antennas + eyes matching Android PocketIcons
                let dome = egui::Rect::from_center_size(c + Vec2::new(0.0, s * 0.25), Vec2::new(s * 1.42, s * 1.1));
                painter.rect_filled(dome, CornerRadius { nw: 8, ne: 8, sw: 2, se: 2 }, col);
                painter.line_segment([c + Vec2::new(-s * 0.4, -s * 0.28), c + Vec2::new(-s * 0.65, -s * 0.72)], st);
                painter.line_segment([c + Vec2::new(s * 0.4, -s * 0.28), c + Vec2::new(s * 0.65, -s * 0.72)], st);
                painter.circle_filled(c + Vec2::new(-s * 0.26, s * 0.05), s * 0.1, bg_col);
                painter.circle_filled(c + Vec2::new(s * 0.26, s * 0.05), s * 0.1, bg_col);
            }
            "DL" => {
                painter.line_segment([c + Vec2::new(0.0, -s * 0.75), c + Vec2::new(0.0, s * 0.35)], st);
                painter.line_segment([c + Vec2::new(-s * 0.42, 0.0), c + Vec2::new(0.0, s * 0.42)], st);
                painter.line_segment([c + Vec2::new(s * 0.42, 0.0), c + Vec2::new(0.0, s * 0.42)], st);
                painter.line_segment([c + Vec2::new(-s * 0.78, s * 0.32), c + Vec2::new(-s * 0.78, s * 0.76)], st);
                painter.line_segment([c + Vec2::new(-s * 0.78, s * 0.76), c + Vec2::new(s * 0.78, s * 0.76)], st);
                painter.line_segment([c + Vec2::new(s * 0.78, s * 0.76), c + Vec2::new(s * 0.78, s * 0.32)], st);
            }
            "SD" => {
                let r = egui::Rect::from_center_size(c, Vec2::new(s * 1.12, s * 1.84));
                painter.rect_stroke(r, CornerRadius::same(3), st, egui::StrokeKind::Inside);
                painter.line_segment([c + Vec2::new(-s * 0.22, s * 0.62), c + Vec2::new(s * 0.22, s * 0.62)], st);
            }
            "CAM" => {
                let top = egui::Rect::from_center_size(c + Vec2::new(0.0, -s * 0.6), Vec2::new(s * 0.72, s * 0.32));
                painter.rect_filled(top, CornerRadius::same(2), col);
                let body = egui::Rect::from_center_size(c + Vec2::new(0.0, s * 0.1), Vec2::new(s * 1.82, s * 1.28));
                painter.rect_filled(body, CornerRadius::same(3), col);
                painter.circle_filled(c + Vec2::new(0.0, s * 0.1), s * 0.34, bg_col);
            }
            "SCR" => {
                painter.circle_filled(c, s * 0.22, col);
                painter.rect_stroke(egui::Rect::from_center_size(c, Vec2::new(s * 1.55, s * 1.55)), CornerRadius::same(3), st, egui::StrokeKind::Inside);
            }
            "REC" => {
                for (i, h) in [0.32f32, 0.72, 0.95, 0.58, 0.32].iter().enumerate() {
                    let x = (i as f32 - 2.0) * s * 0.4;
                    painter.line_segment([c + Vec2::new(x, -s * h), c + Vec2::new(x, s * h)], st);
                }
            }
            "QQ" => {
                let body = egui::Rect::from_center_size(c, Vec2::new(s * 1.44, s * 1.5));
                painter.rect_filled(body, CornerRadius::same(9), col);
                painter.circle_filled(c + Vec2::new(-s * 0.24, -s * 0.15), s * 0.13, bg_col);
                painter.circle_filled(c + Vec2::new(s * 0.24, -s * 0.15), s * 0.13, bg_col);
            }
            "WX" => {
                painter.circle_filled(c + Vec2::new(-s * 0.22, -s * 0.16), s * 0.52, col);
                painter.circle_filled(c + Vec2::new(s * 0.28, s * 0.24), s * 0.42, col);
            }
            "DIR" => {
                let r = egui::Rect::from_center_size(c + Vec2::new(0.0, s * 0.1), Vec2::new(s * 1.7, s * 1.25));
                painter.rect_filled(r, CornerRadius::same(3), col);
                let tab = egui::Rect::from_min_size(r.min - Vec2::new(0.0, s * 0.28), Vec2::new(s * 0.75, s * 0.35));
                painter.rect_filled(tab, CornerRadius::same(2), col);
            }
            _ => {
                let r = egui::Rect::from_center_size(c, Vec2::new(s * 1.35, s * 1.7));
                painter.rect_stroke(r, CornerRadius::same(2), st, egui::StrokeKind::Inside);
                painter.line_segment([c + Vec2::new(-s * 0.35, -s * 0.2), c + Vec2::new(s * 0.35, -s * 0.2)], st);
                painter.line_segment([c + Vec2::new(-s * 0.35, s * 0.2), c + Vec2::new(s * 0.2, s * 0.2)], st);
            }
        }
    }

    fn draw_card_btn(ui: &mut egui::Ui, label: &str, badge: &str, badge_col: Color32, width: f32) -> bool {
        let (rect, resp) = ui.allocate_exact_size(Vec2::new(width, 56.0), egui::Sense::click());
        let fill = if resp.hovered() {
            Color32::from_rgb(248, 250, 252)
        } else {
            Color32::WHITE
        };
        ui.painter().rect_filled(rect, CornerRadius::same(16), fill);
        ui.painter().rect_stroke(rect, CornerRadius::same(16), Stroke::new(1.0_f32, Color32::from_rgb(229, 231, 235)), egui::StrokeKind::Inside);
        let badge_rect = egui::Rect::from_min_size(
            rect.min + Vec2::new(12.0, 11.0),
            Vec2::new(34.0, 34.0),
        );
        ui.painter().rect_filled(badge_rect, CornerRadius::same(10), badge_col);
        Self::draw_vector_glyph(ui.painter(), badge_rect, badge, Color32::WHITE, badge_col);
        ui.painter().text(
            rect.min + Vec2::new(56.0, 28.0),
            egui::Align2::LEFT_CENTER,
            label,
            egui::FontId::proportional(15.0),
            Color32::from_rgb(17, 24, 39),
        );
        resp.clicked()
    }

    fn draw_source_row(ui: &mut egui::Ui, label: &str, badge: &str, badge_col: Option<Color32>) -> bool {
        let w = ui.available_width();
        let (rect, resp) = ui.allocate_exact_size(Vec2::new(w, 48.0), egui::Sense::click());
        let fill = if resp.hovered() {
            Color32::from_rgb(248, 250, 252)
        } else {
            Color32::WHITE
        };
        ui.painter().rect_filled(rect, CornerRadius::same(14), fill);
        ui.painter().rect_stroke(rect, CornerRadius::same(14), Stroke::new(1.0_f32, Color32::from_rgb(229, 231, 235)), egui::StrokeKind::Inside);
        let badge_rect = egui::Rect::from_min_size(
            rect.min + Vec2::new(12.0, 9.0),
            Vec2::new(30.0, 30.0),
        );
        if let Some(bg) = badge_col {
            ui.painter().rect_filled(badge_rect, CornerRadius::same(9), bg);
            Self::draw_vector_glyph(ui.painter(), badge_rect, badge, Color32::WHITE, bg);
        } else {
            Self::draw_vector_glyph(ui.painter(), badge_rect, badge, Color32::from_rgb(55, 65, 81), fill);
        }
        ui.painter().text(
            rect.min + Vec2::new(52.0, 24.0),
            egui::Align2::LEFT_CENTER,
            label,
            egui::FontId::proportional(14.5),
            Color32::from_rgb(17, 24, 39),
        );
        ui.painter().text(
            rect.max - Vec2::new(16.0, 24.0),
            egui::Align2::RIGHT_CENTER,
            "›",
            egui::FontId::proportional(18.0),
            Color32::from_rgb(156, 163, 175),
        );
        resp.clicked()
    }

    fn render_items(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        if self.loading {
            ui.label(RichText::new("正在索引手机文件...").color(Color32::from_rgb(142, 142, 147)));
            return;
        }
        if self.items.is_empty() {
            ui.label(RichText::new("没有文件").color(Color32::from_rgb(142, 142, 147)));
            return;
        }

        let items_snapshot = self.items.clone();
        let imgs: Vec<UiItem> = items_snapshot
            .iter()
            .filter(|it| !it.is_dir && Self::is_image(&it.name))
            .cloned()
            .collect();
        let others: Vec<UiItem> = items_snapshot
            .iter()
            .filter(|it| it.is_dir || !Self::is_image(&it.name))
            .cloned()
            .collect();

        if !imgs.is_empty() {
            let cols = 3usize;
            let spacing = 8.0;
            let cell_w = ((ui.available_width() - spacing * (cols as f32 - 1.0)) / cols as f32).max(80.0);
            for chunk in imgs.chunks(cols) {
                ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = spacing;
                    for it in chunk {
                        self.ensure_thumb(&it.rel, ctx);
                        let key = (self.selected_dev, it.rel.clone());
                        let (rect, resp) = ui.allocate_exact_size(Vec2::new(cell_w, cell_w + 26.0), egui::Sense::click());
                        let bg = if resp.hovered() {
                            Color32::from_rgb(44, 44, 50)
                        } else {
                            Color32::from_rgb(28, 28, 30)
                        };
                        ui.painter().rect_filled(rect, CornerRadius::same(10), bg);
                        let img_rect = egui::Rect::from_min_size(rect.min, Vec2::new(cell_w, cell_w));
                        if let Some(tex) = self.thumbs.get(&key) {
                            ui.painter().image(
                                tex.id(),
                                img_rect,
                                egui::Rect::from_min_max(egui::pos2(0.0, 0.0), egui::pos2(1.0, 1.0)),
                                Color32::WHITE,
                            );
                        } else {
                            ui.painter().text(
                                img_rect.center(),
                                egui::Align2::CENTER_CENTER,
                                "加载中...",
                                egui::FontId::proportional(11.0),
                                Color32::GRAY,
                            );
                        }
                        let mut short_name = it.name.clone();
                        if short_name.chars().count() > 14 {
                            short_name = short_name.chars().take(12).collect::<String>() + "..";
                        }
                        ui.painter().text(
                            rect.min + Vec2::new(6.0, cell_w + 13.0),
                            egui::Align2::LEFT_CENTER,
                            short_name,
                            egui::FontId::proportional(11.0),
                            Color32::from_rgb(220, 220, 225),
                        );
                        if resp.clicked() {
                            self.open_file(&it.rel);
                        }
                    }
                });
                ui.add_space(6.0);
            }
        }

        for it in others {
            let w = ui.available_width();
            let (rect, resp) = ui.allocate_exact_size(Vec2::new(w, 50.0), egui::Sense::click());
            let fill = if resp.hovered() {
                Color32::from_rgb(248, 250, 252)
            } else {
                Color32::WHITE
            };
            ui.painter().rect_filled(rect, CornerRadius::same(12), fill);
            ui.painter().rect_stroke(rect, CornerRadius::same(12), Stroke::new(1.0_f32, Color32::from_rgb(229, 231, 235)), egui::StrokeKind::Inside);
            let tag = if it.is_dir { "DIR" } else { "FILE" };
            let col = if it.is_dir {
                Color32::from_rgb(59, 130, 246)
            } else {
                Color32::from_rgb(99, 102, 241)
            };
            let b_rect = egui::Rect::from_min_size(rect.min + Vec2::new(10.0, 11.0), Vec2::new(32.0, 28.0));
            ui.painter().rect_filled(b_rect, CornerRadius::same(8), col);
            Self::draw_vector_glyph(ui.painter(), b_rect, tag, Color32::WHITE, col);

            ui.painter().text(
                rect.min + Vec2::new(52.0, 17.0),
                egui::Align2::LEFT_CENTER,
                &it.name,
                egui::FontId::proportional(13.5),
                Color32::from_rgb(17, 24, 39),
            );
            let sub = if it.is_dir {
                "文件夹".to_string()
            } else {
                format!("{} · {}", Self::fmt_size(it.size), it.rel)
            };
            ui.painter().text(
                rect.min + Vec2::new(56.0, 35.0),
                egui::Align2::LEFT_CENTER,
                sub,
                egui::FontId::proportional(10.5),
                Color32::from_rgb(142, 142, 147),
            );
            if resp.clicked() {
                if it.is_dir {
                    self.trigger_dir(&it.rel, &it.name, true);
                } else {
                    self.open_file(&it.rel);
                }
            }
            ui.add_space(5.0);
        }
    }

    fn render_home_tab(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        ui.label(RichText::new("设备与连接").size(22.0).strong().color(Color32::from_rgb(17, 24, 39)));
        ui.add_space(8.0);

        // 1. Hero Status & Telemetry Card
        let now = Instant::now();
        let dt = now.duration_since(self.last_sample_at).as_secs_f64();
        let (dev_count, total_r, total_w, hits, misses, reconnecting) = {
            let devs = self.state.devices.lock();
            if let Some((_, _, fs)) = devs.get(self.selected_dev) {
                let st = fs.stats();
                (
                    devs.len(),
                    fs.client().bytes_read_remote(),
                    fs.client().bytes_written_remote(),
                    st.chunk_hits + st.dir_hits + st.stat_hits,
                    st.chunk_misses + st.dir_misses + st.stat_misses,
                    fs.client().is_reconnecting(),
                )
            } else {
                (devs.len(), 0, 0, 0, 0, false)
            }
        };
        if dt >= 0.8 {
            self.read_mb_s = (total_r.saturating_sub(self.last_read_bytes) as f64 / 1_048_576.0) / dt;
            self.write_mb_s = (total_w.saturating_sub(self.last_write_bytes) as f64 / 1_048_576.0) / dt;
            self.last_read_bytes = total_r;
            self.last_write_bytes = total_w;
            self.last_sample_at = now;
        }
        let hit_rate = if hits + misses > 0 {
            (hits as f64 / (hits + misses) as f64) * 100.0
        } else {
            0.0
        };
        let mounted = self.state.is_mounted.load(Ordering::Relaxed);

        let dev_names: Vec<String> = self
            .state
            .devices
            .lock()
            .iter()
            .map(|(_, m, _)| m.clone())
            .collect();
        if self.selected_dev >= dev_names.len() {
            self.selected_dev = 0;
        }

        // Visual 3-card Device Topology (Left Phone — Center Windows PC — Right Phone)
        let card_spacing = 10.0;
        let card_w = ((ui.available_width() - card_spacing * 2.0) / 3.0).max(120.0);
        let card_h = 152.0;

        ui.horizontal(|ui| {
            ui.spacing_mut().item_spacing.x = card_spacing;

            // Helper closure to paint a phone slot card
            let mut draw_phone_card = |ui: &mut egui::Ui, slot_idx: usize| {
                let connected_name = dev_names.get(slot_idx).cloned();
                let is_connected = connected_name.is_some();
                let is_selected = is_connected && self.selected_dev == slot_idx;

                let (rect, resp) = ui.allocate_exact_size(Vec2::new(card_w, card_h), egui::Sense::click());
                let bg = if is_selected {
                    Color32::from_rgb(239, 246, 255)
                } else if resp.hovered() {
                    Color32::from_rgb(248, 250, 252)
                } else {
                    Color32::WHITE
                };
                let border = if is_selected {
                    Stroke::new(2.0_f32, Color32::from_rgb(37, 99, 235))
                } else {
                    Stroke::new(1.0_f32, Color32::from_rgb(229, 231, 235))
                };
                ui.painter().rect_filled(rect, CornerRadius::same(16), bg);
                ui.painter().rect_stroke(rect, CornerRadius::same(16), border, egui::StrokeKind::Inside);

                // Top-left status dot
                let dot_col = if is_connected {
                    Color32::from_rgb(34, 197, 94)
                } else {
                    Color32::from_rgb(203, 213, 225)
                };
                ui.painter().circle_filled(rect.min + Vec2::new(14.0, 16.0), 4.0, dot_col);

                // Top-right selected badge
                if is_selected {
                    let pill = egui::Rect::from_min_size(
                        egui::pos2(rect.max.x - 58.0, rect.min.y + 9.0),
                        Vec2::new(48.0, 20.0),
                    );
                    ui.painter().rect_filled(pill, CornerRadius::same(10), Color32::from_rgb(37, 99, 235));
                    ui.painter().text(
                        pill.center(),
                        egui::Align2::CENTER_CENTER,
                        "✓ 已选",
                        egui::FontId::proportional(10.5),
                        Color32::WHITE,
                    );
                }

                // Phone vector outline
                let phone_rect = egui::Rect::from_center_size(
                    egui::pos2(rect.center().x, rect.min.y + 62.0),
                    Vec2::new(34.0, 56.0),
                );
                let phone_stroke = Stroke::new(
                    2.0_f32,
                    if is_connected {
                        Color32::from_rgb(37, 99, 235)
                    } else {
                        Color32::from_rgb(148, 163, 184)
                    },
                );
                ui.painter().rect_stroke(phone_rect, CornerRadius::same(7), phone_stroke, egui::StrokeKind::Inside);
                ui.painter().line_segment(
                    [
                        egui::pos2(phone_rect.center().x - 6.0, phone_rect.max.y - 6.0),
                        egui::pos2(phone_rect.center().x + 6.0, phone_rect.max.y - 6.0),
                    ],
                    phone_stroke,
                );

                // Device Name & Status
                if let Some(name) = connected_name.as_deref() {
                    ui.painter().text(
                        egui::pos2(rect.center().x, rect.max.y - 36.0),
                        egui::Align2::CENTER_CENTER,
                        name,
                        egui::FontId::proportional(13.5),
                        Color32::from_rgb(17, 24, 39),
                    );
                    ui.painter().text(
                        egui::pos2(rect.center().x, rect.max.y - 18.0),
                        egui::Align2::CENTER_CENTER,
                        "已连接",
                        egui::FontId::proportional(11.0),
                        Color32::from_rgb(22, 163, 74),
                    );
                } else {
                    ui.painter().text(
                        egui::pos2(rect.center().x, rect.max.y - 26.0),
                        egui::Align2::CENTER_CENTER,
                        "等待连接",
                        egui::FontId::proportional(12.5),
                        Color32::from_rgb(148, 163, 184),
                    );
                }

                if resp.clicked() && is_connected {
                    self.selected_dev = slot_idx;
                }
            };

            // 1. Left Phone Card
            draw_phone_card(ui, 0);

            // 2. Center Windows PC Card
            let (pc_rect, _) = ui.allocate_exact_size(Vec2::new(card_w, card_h), egui::Sense::hover());
            ui.painter().rect_filled(pc_rect, CornerRadius::same(16), Color32::from_rgb(239, 246, 255));
            ui.painter().rect_stroke(
                pc_rect,
                CornerRadius::same(16),
                Stroke::new(1.5_f32, Color32::from_rgb(147, 197, 253)),
                egui::StrokeKind::Inside,
            );
            // Monitor vector icon
            let mon_rect = egui::Rect::from_center_size(
                egui::pos2(pc_rect.center().x, pc_rect.min.y + 56.0),
                Vec2::new(58.0, 38.0),
            );
            let mon_st = Stroke::new(2.2_f32, Color32::from_rgb(37, 99, 235));
            ui.painter().rect_stroke(mon_rect, CornerRadius::same(6), mon_st, egui::StrokeKind::Inside);
            ui.painter().line_segment(
                [
                    egui::pos2(pc_rect.center().x - 14.0, mon_rect.max.y + 7.0),
                    egui::pos2(pc_rect.center().x + 14.0, mon_rect.max.y + 7.0),
                ],
                Stroke::new(3.0_f32, Color32::from_rgb(37, 99, 235)),
            );
            ui.painter().text(
                egui::pos2(pc_rect.center().x, pc_rect.max.y - 36.0),
                egui::Align2::CENTER_CENTER,
                "本机 Windows",
                egui::FontId::proportional(13.5),
                Color32::from_rgb(17, 24, 39),
            );
            ui.painter().text(
                egui::pos2(pc_rect.center().x, pc_rect.max.y - 18.0),
                egui::Align2::CENTER_CENTER,
                if mounted { "Z 盘已挂载" } else { "Z 盘未挂载" },
                egui::FontId::proportional(11.5),
                if mounted {
                    Color32::from_rgb(22, 163, 74)
                } else {
                    Color32::from_rgb(107, 114, 128)
                },
            );

            // 3. Right Phone Card
            draw_phone_card(ui, 1);
        });

        ui.add_space(10.0);

        // Action Buttons Row (刷新连接设备 | 挂载 Z 盘 | 打开 Z 盘)
        let btn_w = ((ui.available_width() - 16.0) / 3.0).max(110.0);
        ui.horizontal(|ui| {
            ui.spacing_mut().item_spacing.x = 8.0;
            let scanning = self.state.scanning.load(Ordering::Relaxed);
            let scan_btn = egui::Button::new(
                RichText::new(if scanning { "正在扫描..." } else { "刷新连接设备" })
                    .strong()
                    .color(Color32::WHITE),
            )
            .corner_radius(12)
            .fill(Color32::from_rgb(37, 99, 235));
            if ui.add_sized([btn_w, 36.0], scan_btn).clicked() && !scanning {
                let st = Arc::clone(&self.state);
                std::thread::spawn(move || st.scan_and_connect());
            }

            let m_btn = egui::Button::new(
                RichText::new(if mounted { "已挂载 Z 盘" } else { "挂载 Z 盘" })
                    .strong()
                    .color(Color32::WHITE),
            )
            .corner_radius(12)
            .fill(if mounted {
                Color32::from_rgb(22, 163, 74)
            } else {
                Color32::from_rgb(14, 165, 233)
            });
            if ui.add_sized([btn_w, 36.0], m_btn).clicked() {
                if mounted {
                    let st = Arc::clone(&self.state);
                    std::thread::spawn(move || {
                        let old_mh = st.mount_handle.lock().take();
                        st.is_mounted.store(false, Ordering::SeqCst);
                        drop(old_mh);
                    });
                } else {
                    let st = Arc::clone(&self.state);
                    std::thread::spawn(move || st.mount_now());
                }
            }

            let open_btn = egui::Button::new(
                RichText::new("打开 Z 盘")
                    .strong()
                    .color(Color32::from_rgb(37, 99, 235)),
            )
            .corner_radius(12)
            .fill(Color32::WHITE)
            .stroke(Stroke::new(1.0_f32, Color32::from_rgb(191, 219, 254)));
            if ui.add_sized([btn_w, 36.0], open_btn).clicked() && mounted {
                let _ = Command::new("explorer.exe")
                    .arg(format!("{}\\", self.state.drive))
                    .creation_flags(CREATE_NO_WINDOW)
                    .spawn();
            }
        });

        ui.add_space(8.0);
        egui::Frame::NONE
            .fill(Color32::WHITE)
            .stroke(Stroke::new(1.0_f32, Color32::from_rgb(229, 231, 235)))
            .corner_radius(12)
            .inner_margin(egui::Margin::symmetric(14, 8))
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.label(
                        RichText::new(format!(
                            "已连接 {} 台  ·  读取 {:.2} MB/s  ·  写入 {:.2} MB/s  ·  缓存命中 {:.1}%",
                            dev_count, self.read_mb_s, self.write_mb_s, hit_rate
                        ))
                        .size(12.0)
                        .color(Color32::from_rgb(75, 85, 99)),
                    );
                    if reconnecting {
                        ui.label(RichText::new(" · 自愈重连中...").size(12.0).color(Color32::from_rgb(217, 119, 6)));
                    }
                });
            });
        ctx.request_repaint_after(Duration::from_millis(600));

        ui.add_space(10.0);

        // 2. Discovered Devices & EdgeLink v2 Pairing Card
        egui::Frame::NONE
            .fill(Color32::WHITE)
            .stroke(Stroke::new(1.0_f32, Color32::from_rgb(229, 231, 235)))
            .corner_radius(16)
            .inner_margin(14)
            .show(ui, |ui| {
                ui.label(RichText::new("手机设备 · 双端验证码连接").size(14.5).strong().color(Color32::from_rgb(17, 24, 39)));

                let last_err = self.state.last_error.lock().clone();
                if !last_err.is_empty() {
                    ui.add_space(6.0);
                    ui.horizontal(|ui| {
                        ui.label(RichText::new(&last_err).size(12.0).color(Color32::from_rgb(220, 38, 38)));
                        if ui.small_button("知道了").clicked() {
                            self.state.last_error.lock().clear();
                        }
                    });
                }
                if let Some(router) = self.state.router.lock().clone() {
                    for e in router.take_errors() {
                        *self.state.last_error.lock() = e;
                    }
                }

                if let Some(pstate) = self.state.pairing.lock().clone() {
                    ui.add_space(8.0);
                    egui::Frame::NONE
                        .fill(Color32::from_rgb(239, 246, 255))
                        .stroke(Stroke::new(1.0_f32, Color32::from_rgb(147, 197, 253)))
                        .corner_radius(12)
                        .inner_margin(12)
                        .show(ui, |ui| {
                            ui.label(RichText::new("有手机请求连接，请核对设备信息").strong().color(Color32::from_rgb(30, 58, 138)));
                            ui.label(RichText::new(format!("设备: {}  ·  {}", pstate.device_name, pstate.addr.ip())).color(Color32::from_rgb(30, 58, 138)));
                            if !pstate.device_info.is_empty() {
                                ui.label(RichText::new(&pstate.device_info).size(12.0).color(Color32::from_rgb(59, 130, 246)));
                            }
                            ui.add_space(6.0);
                            ui.label(RichText::new("① 在手机上输入本机验证码:").size(12.5).color(Color32::from_rgb(30, 64, 175)));
                            ui.label(RichText::new(&pstate.local_code).size(26.0).strong().monospace().color(Color32::from_rgb(37, 99, 235)));
                            let busy = self.state.pair_tx.lock().is_some();
                            if pstate.awaiting_code {
                                ui.add_space(4.0);
                                ui.label(RichText::new("② 输入手机屏幕上显示的 6 位验证码:").size(12.5).color(Color32::from_rgb(30, 64, 175)));
                                ui.horizontal(|ui| {
                                    ui.add(egui::TextEdit::singleline(&mut self.pair_input).desired_width(110.0).char_limit(6).hint_text("000000"));
                                    let ready = self.pair_input.trim().len() == 6;
                                    if ui.add_enabled(ready, egui::Button::new("确认设备")).clicked() {
                                        if let Some(tx) = self.state.pair_tx.lock().as_ref() {
                                            let _ = tx.send(PairAction::Submit(self.pair_input.trim().to_string()));
                                        }
                                        self.pair_input.clear();
                                    }
                                    if ui.button("拒绝").clicked() {
                                        if let Some(tx) = self.state.pair_tx.lock().as_ref() {
                                            let _ = tx.send(PairAction::Reject);
                                        }
                                        self.pair_input.clear();
                                    }
                                });
                            }
                            ui.label(RichText::new(&pstate.status_msg).size(12.0).color(Color32::from_rgb(30, 64, 175)));
                            if !busy {
                                if ui.small_button("关闭").clicked() {
                                    *self.state.pairing.lock() = None;
                                }
                            } else if !pstate.awaiting_code && ui.small_button("取消").clicked() {
                                if let Some(tx) = self.state.pair_tx.lock().as_ref() {
                                    let _ = tx.send(PairAction::Reject);
                                }
                                *self.state.pairing.lock() = None;
                            }
                        });
                }

                ui.add_space(8.0);
                let peers = self.state.discovered_peers.lock().clone();
                if peers.is_empty() {
                    ui.label(RichText::new("暂未发现局域网/热点手机，请确保手机已打开 PocketFS 并点击顶部「重扫」").size(12.0).color(Color32::from_rgb(107, 114, 128)));
                } else {
                    let active_models: HashSet<String> = self
                        .state
                        .devices
                        .lock()
                        .iter()
                        .map(|(_, m, _)| m.to_ascii_lowercase())
                        .collect();
                    for p in peers {
                        ui.horizontal(|ui| {
                            let lan_authed = self.state.sessions.lock().contains_key(&p.device_id);
                            let adb_active = !lan_authed && active_models.contains(&p.name.to_ascii_lowercase());
                            let (tag, col) = if lan_authed {
                                ("已连接", Color32::from_rgb(22, 163, 74))
                            } else if adb_active {
                                ("ADB模式", Color32::from_rgb(37, 99, 235))
                            } else {
                                ("未连接", Color32::from_rgb(217, 119, 6))
                            };
                            ui.label(RichText::new(format!("[{tag}]")).color(col).strong().size(12.0));
                            ui.label(RichText::new(format!("{} ({}) · {}", p.name, p.addr.ip(), p.channel)).size(12.5).color(Color32::from_rgb(31, 41, 55)));
                            if !lan_authed && ui.button("连接（双端验证）").clicked() {
                                self.state.start_pairing(p.clone());
                            }
                        });
                    }
                }
            });

        ui.add_space(12.0);

        // 3. One-click Phone <-> PC Transfer Card
        egui::Frame::NONE
            .fill(Color32::WHITE)
            .stroke(Stroke::new(1.0_f32, Color32::from_rgb(229, 231, 235)))
            .corner_radius(16)
            .inner_margin(14)
            .show(ui, |ui| {
                let settings = self.state.transfer.settings();
                ui.horizontal(|ui| {
                    ui.label(
                        RichText::new("一键互传 · 手机 ⇄ 电脑")
                            .size(14.5)
                            .strong()
                            .color(Color32::from_rgb(17, 24, 39)),
                    );
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        let sel = self.state.devices.lock().get(self.selected_dev).cloned();
                        let can_send = sel.is_some();
                        let send_btn = egui::Button::new(
                            RichText::new("发送文件到手机").color(if can_send {
                                Color32::WHITE
                            } else {
                                Color32::from_rgb(156, 163, 175)
                            }),
                        )
                        .corner_radius(10)
                        .fill(if can_send {
                            Color32::from_rgb(37, 99, 235)
                        } else {
                            Color32::from_rgb(243, 244, 246)
                        });
                        if ui.add_enabled(can_send, send_btn).clicked() {
                            if let Some((_, model, fs)) = sel {
                                if let Some(files) = rfd::FileDialog::new().pick_files() {
                                    let hub = Arc::clone(&self.state.transfer);
                                    let err_slot = Arc::clone(&self.state);
                                    std::thread::spawn(move || {
                                        if let Err(e) = hub.send_files_to_device(&model, &fs, &files) {
                                            *err_slot.last_error.lock() = format!("发送到 {model} 失败: {e}");
                                        }
                                    });
                                }
                            }
                        }
                    });
                });

                ui.add_space(6.0);
                ui.horizontal(|ui| {
                    ui.label(
                        RichText::new(format!("手机发来的文件保存到: {}", settings.receive_dir.display()))
                            .size(12.0)
                            .color(Color32::from_rgb(75, 85, 99)),
                    );
                    if ui.small_button("更改目录").clicked() {
                        if let Some(dir) = rfd::FileDialog::new()
                            .set_directory(&settings.receive_dir)
                            .pick_folder()
                        {
                            self.state.transfer.set_receive_dir(dir);
                        }
                    }
                    if ui.small_button("打开目录").clicked() {
                        let _ = shell_open(&settings.receive_dir.to_string_lossy());
                    }
                });

                let mut open_after = settings.open_after_receive;
                if ui
                    .checkbox(&mut open_after, RichText::new("收到文件后自动在资源管理器中定位").size(12.0))
                    .changed()
                {
                    self.state.transfer.set_open_after_receive(open_after);
                }
                ui.label(
                    RichText::new("提示：手机相册点「分享」可直接选本电脑；电脑文件右键「发送到 → PocketFS - 手机名」即可发到手机。")
                        .size(11.5)
                        .color(Color32::from_rgb(107, 114, 128)),
                );

                let records = self.state.transfer.records();
                if !records.is_empty() {
                    ui.add_space(8.0);
                    ui.label(RichText::new("最近收发记录").size(12.0).strong().color(Color32::from_rgb(75, 85, 99)));
                    for rec in records.iter().take(5) {
                        ui.horizontal(|ui| {
                            let (arrow, col) = match (rec.dir, rec.ok) {
                                (_, false) => ("✕", Color32::from_rgb(220, 38, 38)),
                                (TransferDir::PhoneToPc, true) => ("←", Color32::from_rgb(22, 163, 74)),
                                (TransferDir::PcToPhone, true) => ("→", Color32::from_rgb(37, 99, 235)),
                            };
                            ui.label(RichText::new(arrow).strong().color(col).size(12.0));
                            ui.label(
                                RichText::new(format!("{} · {}", rec.peer, rec.summary))
                                    .size(12.0)
                                    .color(Color32::from_rgb(31, 41, 55)),
                            );
                            if let Some(ref saved) = rec.saved_path {
                                if ui.small_button("打开").clicked() {
                                    let _ = shell_open(&saved.to_string_lossy());
                                }
                            }
                            if let Some(ref err) = rec.error {
                                ui.label(RichText::new(err).size(11.0).color(Color32::from_rgb(220, 38, 38)));
                            }
                        });
                    }
                }
            });

        ui.add_space(12.0);
        ui.label(RichText::new("支持的连接方式").size(13.0).color(Color32::from_rgb(107, 114, 128)));
        ui.add_space(6.0);

        for (title, desc, badge, col) in [
            ("EdgeLink v2 局域网 / 热点免 ADB 直连", "UDP :27204 多网卡发现 · 双端一次性验证码 + AES-GCM 加密", "SD", Color32::from_rgb(37, 99, 235)),
            ("USB 网络共享 (RNDIS) 零配置快连", "免开发者选项，插线开共享即自动握手", "DL", Color32::from_rgb(5, 150, 105)),
            ("WinFsp 虚拟磁盘 (Z:\\<设备名>\\)", "固定路径直通手机相册与全部存储", "DIR", Color32::from_rgb(99, 102, 241)),
        ] {
            egui::Frame::NONE
                .fill(Color32::WHITE)
                .stroke(Stroke::new(1.0_f32, Color32::from_rgb(229, 231, 235)))
                .corner_radius(14)
                .inner_margin(12)
                .show(ui, |ui| {
                    ui.horizontal(|ui| {
                        let (brect, _) = ui.allocate_exact_size(Vec2::new(32.0, 32.0), egui::Sense::hover());
                        ui.painter().rect_filled(brect, CornerRadius::same(9), col);
                        Self::draw_vector_glyph(ui.painter(), brect, badge, Color32::WHITE, col);
                        ui.vertical(|ui| {
                            ui.label(RichText::new(title).size(13.5).strong().color(Color32::from_rgb(17, 24, 39)));
                            ui.label(RichText::new(desc).size(11.5).color(Color32::from_rgb(107, 114, 128)));
                        });
                    });
                });
            ui.add_space(6.0);
        }
    }

    fn render_files_tab(&mut self, ui: &mut egui::Ui) {
        ui.add_space(4.0);
        ui.horizontal(|ui| {
            ui.label(RichText::new("文件").size(24.0).strong().color(Color32::from_rgb(17, 24, 39)));
            let dev_names: Vec<String> = self
                .state
                .devices
                .lock()
                .iter()
                .map(|(_, m, _)| m.clone())
                .collect();
            if self.selected_dev >= dev_names.len() {
                self.selected_dev = 0;
            }
            if let Some(cur) = dev_names.get(self.selected_dev).cloned() {
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if dev_names.len() > 1 {
                        egui::ComboBox::from_id_salt("files_dev_pill")
                            .selected_text(cur)
                            .width(120.0)
                            .show_ui(ui, |ui| {
                                for (i, name) in dev_names.iter().enumerate() {
                                    ui.selectable_value(&mut self.selected_dev, i, name);
                                }
                            });
                    } else {
                        egui::Frame::NONE
                            .fill(Color32::from_rgb(239, 246, 255))
                            .corner_radius(12)
                            .inner_margin(egui::Margin::symmetric(10, 4))
                            .show(ui, |ui| {
                                ui.label(RichText::new(cur).size(12.0).strong().color(Color32::from_rgb(37, 99, 235)));
                            });
                    }
                });
            }
        });
        ui.add_space(10.0);

        // Merged Search Bar at top (clean white rounded pill)
        egui::Frame::NONE
            .fill(Color32::WHITE)
            .stroke(Stroke::new(1.0_f32, Color32::from_rgb(229, 231, 235)))
            .corner_radius(16)
            .inner_margin(egui::Margin::symmetric(12, 8))
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    let resp = ui.add(
                        egui::TextEdit::singleline(&mut self.search_input)
                            .frame(false)
                            .hint_text("搜索手机文件 (如 mp4 / 剪映 / docx)...")
                            .desired_width(ui.available_width() - 64.0),
                    );
                    let enter = resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
                    let sbtn = egui::Button::new(RichText::new("搜索").color(Color32::WHITE))
                        .corner_radius(10)
                        .fill(Color32::from_rgb(37, 99, 235));
                    if ui.add_sized([54.0, 26.0], sbtn).clicked() || enter {
                        let q = self.search_input.trim().to_string();
                        if !q.is_empty() {
                            self.trigger_query(4, &q, &format!("搜索: {q}"), Tab::List);
                        }
                    }
                });
            });

        ui.add_space(10.0);
        if Self::draw_source_row(ui, "最近文件", "REC", Some(Color32::from_rgb(37, 99, 235))) {
            self.trigger_query(3, "recent", "最近文件", Tab::List);
        }
        ui.add_space(10.0);

        let half = ((ui.available_width() - 10.0) / 2.0).max(120.0);
        ui.horizontal(|ui| {
            if Self::draw_card_btn(ui, "文档", "DOC", Color32::from_rgb(245, 158, 11), half) {
                self.trigger_query(1, "docs", "文档", Tab::List);
            }
            if Self::draw_card_btn(ui, "图片", "IMG", Color32::from_rgb(124, 58, 237), half) {
                self.trigger_query(1, "images", "图片", Tab::List);
            }
        });
        ui.add_space(8.0);
        ui.horizontal(|ui| {
            if Self::draw_card_btn(ui, "视频", "VID", Color32::from_rgb(99, 102, 241), half) {
                self.trigger_query(1, "videos", "视频", Tab::List);
            }
            if Self::draw_card_btn(ui, "音乐", "AUD", Color32::from_rgb(239, 68, 68), half) {
                self.trigger_query(1, "audio", "音乐", Tab::List);
            }
        });
        ui.add_space(8.0);
        ui.horizontal(|ui| {
            if Self::draw_card_btn(ui, "压缩包", "ZIP", Color32::from_rgb(59, 130, 246), half) {
                self.trigger_query(1, "archives", "压缩包", Tab::List);
            }
            if Self::draw_card_btn(ui, "安装包", "APK", Color32::from_rgb(34, 197, 94), half) {
                self.trigger_query(1, "apks", "安装包", Tab::List);
            }
        });

        ui.add_space(12.0);
        if Self::draw_source_row(ui, "下载", "DL", None) {
            self.trigger_query(2, "downloads", "下载", Tab::List);
        }
        ui.add_space(6.0);
        if Self::draw_source_row(ui, "我的手机", "SD", None) {
            self.dir_stack.clear();
            self.trigger_dir("", "我的手机", true);
        }

        ui.add_space(12.0);
        ui.label(RichText::new("来源").size(13.0).color(Color32::from_rgb(107, 114, 128)));
        ui.add_space(6.0);
        for (lbl, key, tag, col) in [
            ("相机", "camera", "CAM", Color32::from_rgb(100, 116, 139)),
            ("截屏录屏", "screenshots", "SCR", Color32::from_rgb(139, 92, 246)),
            ("录音机", "recordings", "REC", Color32::from_rgb(244, 63, 94)),
            ("QQ", "qq", "QQ", Color32::from_rgb(14, 165, 233)),
            ("微信", "wechat", "WX", Color32::from_rgb(16, 185, 129)),
        ] {
            if Self::draw_source_row(ui, lbl, tag, Some(col)) {
                self.trigger_query(2, key, lbl, Tab::List);
            }
            ui.add_space(5.0);
        }
    }
}

impl eframe::App for PocketFsApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        if ctx.input(|i| i.viewport().close_requested()) {
            ctx.send_viewport_cmd(egui::ViewportCommand::Visible(false));
        }
        while let Ok(tr) = self.thumb_rx.try_recv() {
            self.thumb_pending.remove(&tr.key);
            let tex = ctx.load_texture(
                format!("thumb_{}_{}", tr.key.0, tr.key.1),
                tr.img,
                egui::TextureOptions::LINEAR,
            );
            self.thumbs.insert(tr.key, tex);
        }
        while let Ok(qr) = self.query_rx.try_recv() {
            self.loading = false;
            self.list_title = qr.title;
            self.items = qr.items;
        }

        // Bottom Navigation Pill (2 clean tabs: 设备与连接 | 文件)
        egui::TopBottomPanel::bottom("bottom_nav")
            .frame(egui::Frame::NONE.fill(Color32::WHITE).stroke(Stroke::new(1.0_f32, Color32::from_rgb(229, 231, 235))).inner_margin(egui::Margin::symmetric(16, 10)))
            .show(ctx, |ui| {
                let half_w = ((ui.available_width() - 12.0) / 2.0).max(120.0);
                ui.horizontal(|ui| {
                    let home_active = self.tab == Tab::Home;
                    let b1 = egui::Button::new(
                        RichText::new("设备与连接")
                            .size(14.0)
                            .strong()
                            .color(if home_active { Color32::WHITE } else { Color32::from_rgb(75, 85, 99) }),
                    )
                    .corner_radius(18)
                    .fill(if home_active { Color32::from_rgb(37, 99, 235) } else { Color32::from_rgb(243, 244, 246) });
                    if ui.add_sized([half_w, 38.0], b1).clicked() {
                        self.tab = Tab::Home;
                    }
                    ui.add_space(12.0);
                    let files_active = self.tab == Tab::Files || self.tab == Tab::List;
                    let b2 = egui::Button::new(
                        RichText::new("文件")
                            .size(14.0)
                            .strong()
                            .color(if files_active { Color32::WHITE } else { Color32::from_rgb(75, 85, 99) }),
                    )
                    .corner_radius(18)
                    .fill(if files_active { Color32::from_rgb(37, 99, 235) } else { Color32::from_rgb(243, 244, 246) });
                    if ui.add_sized([half_w, 38.0], b2).clicked() {
                        self.tab = Tab::Files;
                    }
                });
            });

        // Main Body
        egui::CentralPanel::default()
            .frame(egui::Frame::NONE.fill(Color32::from_rgb(245, 246, 250)).inner_margin(egui::Margin::symmetric(16, 12)))
            .show(ctx, |ui| {
                egui::ScrollArea::vertical().show(ui, |ui| {
                    match self.tab {
                        Tab::Home => {
                            self.render_home_tab(ui, ctx);
                        }
                        Tab::Files => {
                            self.render_files_tab(ui);
                        }
                        Tab::List => {
                            ui.horizontal(|ui| {
                                if ui.button("← 返回文件").clicked() {
                                    if self.dir_stack.len() > 1 {
                                        self.dir_stack.pop();
                                        if let Some((p, t)) = self.dir_stack.last().cloned() {
                                            self.trigger_dir(&p, &t, false);
                                        }
                                    } else {
                                        self.dir_stack.clear();
                                        self.tab = Tab::Files;
                                    }
                                }
                                ui.label(RichText::new(&self.list_title).size(18.0).strong().color(Color32::from_rgb(17, 24, 39)));
                            });
                            ui.add_space(8.0);
                            self.render_items(ui, ctx);
                        }
                    }
                });
            });
    }

    fn on_exit(&mut self, _gl: Option<&eframe::glow::Context>) {
        self.state.should_quit.store(true, Ordering::SeqCst);
    }
}
