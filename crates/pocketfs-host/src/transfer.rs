use anyhow::{anyhow, bail, Context, Result};
use parking_lot::Mutex;
use pocketfs_core::edgelink::local_pc_identity;
use pocketfs_core::{CachedRemoteFs, FsError};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet, VecDeque};
use std::fs::{self, File};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, UNIX_EPOCH};

const CREATE_NO_WINDOW: u32 = 0x0800_0000;
const SENDTO_PREFIX: &str = "PocketFS - ";
const MAX_RECORDS: usize = 50;
const MAX_SEEN_IDS: usize = 512;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TransferSettings {
    pub receive_dir: PathBuf,
    #[serde(default = "default_open_after")]
    pub open_after_receive: bool,
}

fn default_open_after() -> bool {
    true
}

impl Default for TransferSettings {
    fn default() -> Self {
        Self {
            receive_dir: default_downloads_dir(),
            open_after_receive: true,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransferDir {
    PhoneToPc,
    PcToPhone,
}

#[derive(Debug, Clone)]
pub struct TransferRecord {
    pub dir: TransferDir,
    pub peer: String,
    pub summary: String,
    pub saved_path: Option<PathBuf>,
    pub ok: bool,
    pub error: Option<String>,
}

#[derive(Debug, Deserialize)]
struct OutboxBatch {
    #[serde(default)]
    r#type: String,
    id: String,
    #[serde(default)]
    from: String,
    #[serde(default)]
    files: Vec<OutboxFile>,
}

#[derive(Debug, Deserialize)]
struct OutboxFile {
    path: String,
    name: String,
    #[serde(default)]
    #[allow(dead_code)]
    size: u64,
    #[serde(default)]
    mtime: u64,
}

#[derive(Debug, Serialize)]
struct EventAckPayload<'a> {
    id: &'a str,
    ok: bool,
    dir: &'a str,
    error: &'a str,
}

#[derive(Debug, Deserialize)]
struct InboxInfoResp {
    #[serde(default)]
    dir: String,
}

#[derive(Debug, Serialize)]
struct InboxDonePayload<'a> {
    from: &'a str,
    files: &'a [String],
}

#[derive(Debug, Serialize, Deserialize)]
struct IpcInfo {
    port: u16,
    token: String,
}

#[derive(Debug, Serialize, Deserialize)]
struct IpcSendReq {
    token: String,
    device: String,
    files: Vec<String>,
}

#[derive(Debug, Serialize, Deserialize)]
struct IpcSendResp {
    ok: bool,
    message: String,
}

pub fn default_downloads_dir() -> PathBuf {
    #[cfg(windows)]
    {
        use windows_sys::Win32::System::Com::CoTaskMemFree;
        use windows_sys::Win32::UI::Shell::{FOLDERID_Downloads, SHGetKnownFolderPath};
        let mut ptr: *mut u16 = std::ptr::null_mut();
        let hr = unsafe { SHGetKnownFolderPath(&FOLDERID_Downloads, 0, std::ptr::null_mut(), &mut ptr) };
        if hr == 0 && !ptr.is_null() {
            let mut len = 0usize;
            unsafe {
                while *ptr.add(len) != 0 {
                    len += 1;
                }
                let slice = std::slice::from_raw_parts(ptr, len);
                let s = String::from_utf16_lossy(slice);
                CoTaskMemFree(ptr as *const _);
                if !s.is_empty() {
                    return PathBuf::from(s);
                }
            }
        }
    }
    if let Ok(profile) = std::env::var("USERPROFILE") {
        return PathBuf::from(profile).join("Downloads");
    }
    PathBuf::from(".")
}

fn settings_path() -> PathBuf {
    let base = std::env::var_os("APPDATA")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."));
    base.join("PocketFS").join("transfer.json")
}

fn ipc_path() -> PathBuf {
    let base = std::env::var_os("LOCALAPPDATA")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."));
    base.join("PocketFS").join("ipc.json")
}

fn sendto_dir() -> Option<PathBuf> {
    std::env::var_os("APPDATA").map(|p| PathBuf::from(p).join("Microsoft").join("Windows").join("SendTo"))
}

pub fn load_settings() -> TransferSettings {
    let path = settings_path();
    if let Ok(raw) = fs::read_to_string(&path) {
        if let Ok(s) = serde_json::from_str::<TransferSettings>(&raw) {
            if !s.receive_dir.as_os_str().is_empty() {
                return s;
            }
        }
    }
    TransferSettings::default()
}

pub fn save_settings(settings: &TransferSettings) -> Result<()> {
    let path = settings_path();
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let tmp = path.with_extension("json.tmp");
    fs::write(&tmp, serde_json::to_string_pretty(settings)?)?;
    if path.exists() {
        let _ = fs::remove_file(&path);
    }
    fs::rename(&tmp, &path)?;
    Ok(())
}

pub fn sanitize_filename(name: &str) -> String {
    let base = name
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or("file")
        .trim();
    let cleaned: String = base
        .chars()
        .map(|c| {
            if matches!(c, '<' | '>' | ':' | '"' | '/' | '\\' | '|' | '?' | '*') || c.is_control() {
                '_'
            } else {
                c
            }
        })
        .collect();
    let trimmed = cleaned.trim_matches([' ', '.']);
    if trimmed.is_empty() || trimmed == "." || trimmed == ".." {
        "file".to_string()
    } else {
        trimmed.to_string()
    }
}

fn unique_local_path(dir: &Path, fname: &str) -> Result<PathBuf> {
    let first = dir.join(fname);
    if !first.exists() {
        return Ok(first);
    }
    let (stem, ext) = match fname.rfind('.') {
        Some(i) if i > 0 => (&fname[..i], &fname[i..]),
        _ => (fname, ""),
    };
    for n in 1..10_000 {
        let cand = dir.join(format!("{stem} ({n}){ext}"));
        if !cand.exists() {
            return Ok(cand);
        }
    }
    bail!("目录中同名文件过多: {fname}")
}

fn unique_remote_path(fs: &CachedRemoteFs, dir: &str, fname: &str) -> Result<String> {
    let first = if dir.is_empty() {
        fname.to_string()
    } else {
        format!("{dir}/{fname}")
    };
    if fs.stat(&first).is_err() {
        return Ok(first);
    }
    let (stem, ext) = match fname.rfind('.') {
        Some(i) if i > 0 => (&fname[..i], &fname[i..]),
        _ => (fname, ""),
    };
    for n in 1..1000 {
        let cand = if dir.is_empty() {
            format!("{stem} ({n}){ext}")
        } else {
            format!("{dir}/{stem} ({n}){ext}")
        };
        if fs.stat(&cand).is_err() {
            return Ok(cand);
        }
    }
    bail!("手机目录中同名文件过多: {fname}")
}

fn ensure_remote_dir(fs: &CachedRemoteFs, dir: &str) {
    let clean = dir.replace('\\', "/");
    let mut cur = String::new();
    for seg in clean.split('/').filter(|s| !s.is_empty() && *s != "." && *s != "..") {
        if !cur.is_empty() {
            cur.push('/');
        }
        cur.push_str(seg);
        let _ = fs.create(&cur, true, false);
    }
}

fn open_explorer_select(path: &Path) {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        let _ = Command::new("explorer.exe")
            .raw_arg(format!("/select,\"{}\"", path.display()))
            .spawn();
    }
    #[cfg(not(windows))]
    {
        let _ = path;
    }
}

fn sleep_interruptible(total: Duration, stop: &AtomicBool) {
    let step = Duration::from_millis(250);
    let mut elapsed = Duration::ZERO;
    while elapsed < total && !stop.load(Ordering::Relaxed) {
        let s = (total - elapsed).min(step);
        thread::sleep(s);
        elapsed += s;
    }
}

/// Manages phone -> PC background receivers, PC -> phone uploads, local IPC, and SendTo shortcuts.
pub struct TransferHub {
    settings: Mutex<TransferSettings>,
    devices: Mutex<Vec<(String, String, Arc<CachedRemoteFs>)>>,
    receivers: Mutex<HashMap<String, Arc<AtomicBool>>>,
    seen_ids: Mutex<(HashSet<String>, VecDeque<String>)>,
    records: Mutex<VecDeque<TransferRecord>>,
    ipc_stop: AtomicBool,
    ipc_port: Mutex<Option<u16>>,
    enable_ipc: bool,
    manage_sendto: bool,
}

impl TransferHub {
    pub fn new(enable_ipc: bool, manage_sendto: bool) -> Arc<Self> {
        let hub = Arc::new(Self {
            settings: Mutex::new(load_settings()),
            devices: Mutex::new(Vec::new()),
            receivers: Mutex::new(HashMap::new()),
            seen_ids: Mutex::new((HashSet::new(), VecDeque::new())),
            records: Mutex::new(VecDeque::new()),
            ipc_stop: AtomicBool::new(false),
            ipc_port: Mutex::new(None),
            enable_ipc,
            manage_sendto,
        });
        if enable_ipc {
            hub.start_ipc_server();
        }
        hub
    }

    pub fn settings(&self) -> TransferSettings {
        self.settings.lock().clone()
    }

    pub fn set_receive_dir(&self, dir: PathBuf) {
        let mut s = self.settings.lock();
        s.receive_dir = dir;
        let _ = save_settings(&s);
    }

    pub fn set_open_after_receive(&self, open: bool) {
        let mut s = self.settings.lock();
        s.open_after_receive = open;
        let _ = save_settings(&s);
    }

    pub fn records(&self) -> Vec<TransferRecord> {
        self.records.lock().iter().cloned().collect()
    }

    fn push_record(&self, rec: TransferRecord) {
        let mut guard = self.records.lock();
        guard.push_front(rec);
        while guard.len() > MAX_RECORDS {
            guard.pop_back();
        }
    }

    fn mark_seen_id(&self, id: &str) -> bool {
        let mut guard = self.seen_ids.lock();
        if guard.0.contains(id) {
            return false;
        }
        guard.0.insert(id.to_string());
        guard.1.push_back(id.to_string());
        while guard.1.len() > MAX_SEEN_IDS {
            if let Some(old) = guard.1.pop_front() {
                guard.0.remove(&old);
            }
        }
        true
    }

    /// Synchronize active phone receivers and Windows "SendTo" shortcuts with the current device list.
    pub fn sync_devices(self: &Arc<Self>, devs: &[(String, String, Arc<CachedRemoteFs>)]) {
        *self.devices.lock() = devs.to_vec();

        let active_keys: HashSet<String> = devs.iter().map(|(dn, _, _)| dn.clone()).collect();
        {
            let mut rx_map = self.receivers.lock();
            // Stop receivers for disconnected devices
            rx_map.retain(|k, stop| {
                if !active_keys.contains(k) {
                    stop.store(true, Ordering::SeqCst);
                    false
                } else {
                    true
                }
            });
            // Spawn receiver for newly connected devices
            for (dn, model, fs) in devs {
                if !rx_map.contains_key(dn) {
                    let stop = Arc::new(AtomicBool::new(false));
                    rx_map.insert(dn.clone(), Arc::clone(&stop));
                    let hub = Arc::clone(self);
                    let dev_label = model.clone();
                    let fs_c = Arc::clone(fs);
                    let _ = thread::Builder::new()
                        .name(format!("pocketfs-rx-{dn}"))
                        .spawn(move || hub.receiver_loop(dev_label, fs_c, stop));
                }
            }
        }

        if self.manage_sendto {
            let names: Vec<String> = devs.iter().map(|(dn, _, _)| dn.clone()).collect();
            thread::spawn(move || {
                sync_sendto_shortcuts(&names);
                sync_explorer_context_menu(&names);
            });
        }
    }

    fn receiver_loop(self: Arc<Self>, dev_label: String, fs: Arc<CachedRemoteFs>, stop: Arc<AtomicBool>) {
        while !stop.load(Ordering::Relaxed) {
            match fs.client().wait_event(10_000) {
                Ok(None) => continue,
                Ok(Some(json)) => {
                    self.handle_outbox_batch(&dev_label, &fs, &json);
                }
                Err(FsError::InvalidArgument) | Err(FsError::Protocol(_)) => {
                    // Older APK without EVENT_WAIT support: back off 60s
                    sleep_interruptible(Duration::from_secs(60), &stop);
                }
                Err(FsError::PermissionDenied) => {
                    break;
                }
                Err(_) => {
                    sleep_interruptible(Duration::from_secs(3), &stop);
                }
            }
        }
    }

    fn handle_outbox_batch(&self, dev_label: &str, fs: &CachedRemoteFs, raw_json: &str) {
        let batch: OutboxBatch = match serde_json::from_str(raw_json) {
            Ok(b) => b,
            Err(e) => {
                tracing::warn!("Invalid outbox batch JSON from {dev_label}: {e}");
                return;
            }
        };
        if !batch.r#type.is_empty() && batch.r#type != "send" {
            return;
        }
        let settings = self.settings();
        let recv_dir_str = settings.receive_dir.to_string_lossy().into_owned();

        // Deduplicate redelivered batches
        if !self.mark_seen_id(&batch.id) {
            let ack = serde_json::to_string(&EventAckPayload {
                id: &batch.id,
                ok: true,
                dir: &recv_dir_str,
                error: "",
            })
            .unwrap_or_default();
            let _ = fs.client().ack_event(&ack);
            return;
        }

        let peer = if batch.from.is_empty() {
            dev_label.to_string()
        } else {
            batch.from.clone()
        };

        let result = self.download_batch(fs, &settings.receive_dir, &batch.files);
        match result {
            Ok(saved) => {
                let ack = serde_json::to_string(&EventAckPayload {
                    id: &batch.id,
                    ok: true,
                    dir: &recv_dir_str,
                    error: "",
                })
                .unwrap_or_default();
                let _ = fs.client().ack_event(&ack);

                let first = saved.first().cloned();
                let summary = if saved.len() == 1 {
                    saved[0]
                        .file_name()
                        .and_then(|n| n.to_str())
                        .unwrap_or("1 个文件")
                        .to_string()
                } else {
                    format!("{} 个文件", saved.len())
                };
                self.push_record(TransferRecord {
                    dir: TransferDir::PhoneToPc,
                    peer,
                    summary,
                    saved_path: first.clone(),
                    ok: true,
                    error: None,
                });

                if settings.open_after_receive {
                    if let Some(ref p) = first {
                        open_explorer_select(p);
                    }
                }
            }
            Err(e) => {
                let err_msg = e.to_string();
                let ack = serde_json::to_string(&EventAckPayload {
                    id: &batch.id,
                    ok: false,
                    dir: &recv_dir_str,
                    error: &err_msg,
                })
                .unwrap_or_default();
                let _ = fs.client().ack_event(&ack);

                self.push_record(TransferRecord {
                    dir: TransferDir::PhoneToPc,
                    peer,
                    summary: format!("{} 个文件接收失败", batch.files.len()),
                    saved_path: None,
                    ok: false,
                    error: Some(err_msg),
                });
            }
        }
    }

    fn download_batch(
        &self,
        fs: &CachedRemoteFs,
        receive_dir: &Path,
        files: &[OutboxFile],
    ) -> Result<Vec<PathBuf>> {
        fs::create_dir_all(receive_dir)
            .with_context(|| format!("无法创建接收目录 {}", receive_dir.display()))?;
        let mut saved = Vec::with_capacity(files.len());
        const CHUNK: u32 = 1024 * 1024;

        for f in files {
            let safe_name = sanitize_filename(&f.name);
            let dest = unique_local_path(receive_dir, &safe_name)?;
            let part = dest.with_file_name(format!(
                "{}.part",
                dest.file_name().and_then(|n| n.to_str()).unwrap_or("file")
            ));

            let write_res: Result<()> = (|| {
                let mut out = File::create(&part)?;
                let mut offset = 0u64;
                loop {
                    let data = fs.client().read_range(&f.path, offset, CHUNK)?;
                    if data.is_empty() {
                        break;
                    }
                    out.write_all(&data)?;
                    offset += data.len() as u64;
                    if (data.len() as u32) < CHUNK {
                        break;
                    }
                }
                out.flush()?;
                if f.mtime > 0 {
                    let t = UNIX_EPOCH + Duration::from_millis(f.mtime);
                    let _ = out.set_modified(t);
                }
                Ok(())
            })();

            if let Err(e) = write_res {
                let _ = fs::remove_file(&part);
                return Err(e);
            }
            fs::rename(&part, &dest)?;
            saved.push(dest);
        }
        Ok(saved)
    }

    /// Upload local files (or folders) from PC to the phone's configured inbox directory.
    pub fn send_files_to_device(
        &self,
        device_name: &str,
        fs: &CachedRemoteFs,
        local_paths: &[PathBuf],
    ) -> Result<usize> {
        let mut to_send: Vec<(PathBuf, String)> = Vec::new();
        for p in local_paths {
            if p.is_file() {
                let name = p
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or("file")
                    .to_string();
                to_send.push((p.clone(), name));
            } else if p.is_dir() {
                collect_dir_files(p, p.parent().unwrap_or(p), &mut to_send)?;
            }
        }
        if to_send.is_empty() {
            bail!("没有可发送的文件");
        }

        let inbox_dir = fs
            .client()
            .inbox_info()
            .ok()
            .and_then(|raw| serde_json::from_str::<InboxInfoResp>(&raw).ok())
            .map(|r| r.dir)
            .filter(|d| !d.trim().is_empty())
            .unwrap_or_else(|| "Download".to_string());
        let inbox_dir = inbox_dir.replace('\\', "/").trim_matches('/').to_string();
        ensure_remote_dir(fs, &inbox_dir);

        let mut uploaded_rel = Vec::with_capacity(to_send.len());
        let mut buf = vec![0u8; 1024 * 1024];

        for (local_path, rel_name) in &to_send {
            let (sub_dir, fname) = match rel_name.rsplit_once('/') {
                Some((d, f)) => {
                    let full_dir = if inbox_dir.is_empty() {
                        d.to_string()
                    } else {
                        format!("{inbox_dir}/{d}")
                    };
                    ensure_remote_dir(fs, &full_dir);
                    (full_dir, f)
                }
                None => (inbox_dir.clone(), rel_name.as_str()),
            };

            let remote_path = unique_remote_path(fs, &sub_dir, fname)?;
            fs.create(&remote_path, false, false)?;

            let mut file = File::open(local_path)?;
            let mut offset = 0u64;
            loop {
                let n = file.read(&mut buf)?;
                if n == 0 {
                    break;
                }
                fs.write_at(&remote_path, offset, &buf[..n])?;
                offset += n as u64;
            }
            fs.commit_close(&remote_path)?;
            if let Ok(meta) = fs::metadata(local_path).and_then(|m| m.modified()) {
                if let Ok(d) = meta.duration_since(UNIX_EPOCH) {
                    let _ = fs.set_mtime(&remote_path, d.as_millis() as u64);
                }
            }
            uploaded_rel.push(remote_path);
        }

        let (pc_name, _) = local_pc_identity();
        if let Ok(done_json) = serde_json::to_string(&InboxDonePayload {
            from: &pc_name,
            files: &uploaded_rel,
        }) {
            let _ = fs.client().inbox_done(&done_json);
        }

        let summary = if uploaded_rel.len() == 1 {
            to_send[0].1.clone()
        } else {
            format!("{} 个文件 -> {}", uploaded_rel.len(), inbox_dir)
        };
        self.push_record(TransferRecord {
            dir: TransferDir::PcToPhone,
            peer: device_name.to_string(),
            summary,
            saved_path: None,
            ok: true,
            error: None,
        });

        Ok(uploaded_rel.len())
    }

    fn start_ipc_server(self: &Arc<Self>) {
        let listener = match TcpListener::bind("127.0.0.1:0") {
            Ok(l) => l,
            Err(e) => {
                tracing::warn!("Failed to bind local IPC listener: {e}");
                return;
            }
        };
        let port = match listener.local_addr() {
            Ok(a) => a.port(),
            Err(_) => return,
        };
        let _ = listener.set_nonblocking(true);

        let mut tok_bytes = [0u8; 16];
        rand::thread_rng().fill_bytes(&mut tok_bytes);
        let token = hex::encode(tok_bytes);

        let path = ipc_path();
        if let Some(parent) = path.parent() {
            let _ = fs::create_dir_all(parent);
        }
        let info = IpcInfo {
            port,
            token: token.clone(),
        };
        if let Ok(json) = serde_json::to_string(&info) {
            let _ = fs::write(&path, json);
        }
        *self.ipc_port.lock() = Some(port);

        let hub = Arc::clone(self);
        let _ = thread::Builder::new()
            .name("pocketfs-ipc".to_string())
            .spawn(move || {
                while !hub.ipc_stop.load(Ordering::Relaxed) {
                    match listener.accept() {
                        Ok((stream, _)) => {
                            let h = Arc::clone(&hub);
                            let tok = token.clone();
                            thread::spawn(move || h.handle_ipc_conn(stream, &tok));
                        }
                        Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                            thread::sleep(Duration::from_millis(120));
                        }
                        Err(_) => break,
                    }
                }
            });
    }

    fn handle_ipc_conn(&self, mut stream: TcpStream, expected_token: &str) {
        let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
        let _ = stream.set_write_timeout(Some(Duration::from_secs(10)));
        let mut line = String::new();
        {
            let mut reader = BufReader::new(&stream);
            if reader.read_line(&mut line).is_err() {
                return;
            }
        }
        let req: IpcSendReq = match serde_json::from_str(line.trim()) {
            Ok(r) => r,
            Err(_) => return,
        };
        if req.token != expected_token {
            let resp = IpcSendResp {
                ok: false,
                message: "无效的本地认证令牌".to_string(),
            };
            let _ = writeln!(stream, "{}", serde_json::to_string(&resp).unwrap_or_default());
            return;
        }

        let target = {
            let devs = self.devices.lock();
            devs.iter()
                .find(|(dn, model, _)| {
                    dn.eq_ignore_ascii_case(&req.device) || model.eq_ignore_ascii_case(&req.device)
                })
                .cloned()
        };

        let resp = match target {
            None => IpcSendResp {
                ok: false,
                message: format!("手机「{}」当前未连接，请先在 PocketFS 中连接该手机", req.device),
            },
            Some((_, model, fs)) => {
                let paths: Vec<PathBuf> = req.files.iter().map(PathBuf::from).collect();
                match self.send_files_to_device(&model, &fs, &paths) {
                    Ok(count) => IpcSendResp {
                        ok: true,
                        message: format!("已发送 {count} 个文件到 {model}"),
                    },
                    Err(e) => {
                        self.push_record(TransferRecord {
                            dir: TransferDir::PcToPhone,
                            peer: model.clone(),
                            summary: "发送失败".to_string(),
                            saved_path: None,
                            ok: false,
                            error: Some(e.to_string()),
                        });
                        IpcSendResp {
                            ok: false,
                            message: format!("发送到 {model} 失败: {e}"),
                        }
                    }
                }
            }
        };
        let _ = writeln!(stream, "{}", serde_json::to_string(&resp).unwrap_or_default());
    }

    pub fn shutdown(&self) {
        self.ipc_stop.store(true, Ordering::SeqCst);
        for stop in self.receivers.lock().values() {
            stop.store(true, Ordering::SeqCst);
        }
        self.receivers.lock().clear();
        if self.enable_ipc {
            let _ = fs::remove_file(ipc_path());
        }
        if self.manage_sendto {
            remove_all_sendto_shortcuts();
            remove_all_explorer_context_menu();
        }
    }
}

fn collect_dir_files(dir: &Path, base: &Path, out: &mut Vec<(PathBuf, String)>) -> Result<()> {
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let p = entry.path();
        if p.is_dir() {
            collect_dir_files(&p, base, out)?;
        } else if p.is_file() {
            let rel = p
                .strip_prefix(base)
                .unwrap_or(&p)
                .to_string_lossy()
                .replace('\\', "/");
            out.push((p, rel));
        }
    }
    Ok(())
}

fn sync_sendto_shortcuts(device_names: &[String]) {
    let Some(dir) = sendto_dir() else { return };
    if !dir.exists() {
        return;
    }
    let wanted: HashSet<String> = device_names
        .iter()
        .map(|n| format!("{SENDTO_PREFIX}{}.lnk", sanitize_filename(n)))
        .collect();

    // Remove stale PocketFS SendTo shortcuts
    if let Ok(rd) = fs::read_dir(&dir) {
        for entry in rd.flatten() {
            let fname = entry.file_name().to_string_lossy().into_owned();
            if fname.starts_with(SENDTO_PREFIX) && fname.ends_with(".lnk") && !wanted.contains(&fname) {
                let _ = fs::remove_file(entry.path());
            }
        }
    }

    let Ok(exe) = std::env::current_exe() else { return };
    let exe_str = exe.to_string_lossy().replace('\'', "''");
    let ico_path = exe
        .parent()
        .map(|p| p.join("pocketfs.ico"))
        .filter(|p| p.exists());
    let icon_loc = ico_path
        .as_ref()
        .map(|p| format!("{},0", p.to_string_lossy().replace('\'', "''")))
        .unwrap_or_else(|| format!("{exe_str},0"));

    let mut script = String::from("$sh = New-Object -ComObject WScript.Shell\n");
    let mut any = false;
    for dev in device_names {
        let lnk_name = format!("{SENDTO_PREFIX}{}.lnk", sanitize_filename(dev));
        let lnk_path = dir.join(&lnk_name);
        let lnk_str = lnk_path.to_string_lossy().replace('\'', "''");
        let arg_dev = dev.replace('"', "").replace('\'', "''");
        script.push_str(&format!(
            "$sc = $sh.CreateShortcut('{lnk_str}'); $sc.TargetPath = '{exe_str}'; $sc.Arguments = '--send-to \"{arg_dev}\"'; $sc.IconLocation = '{icon_loc}'; $sc.Save()\n"
        ));
        any = true;
    }
    if any {
        let _ = Command::new("powershell.exe")
            .args(["-NoProfile", "-WindowStyle", "Hidden", "-Command", &script])
            .creation_flags(CREATE_NO_WINDOW)
            .status();
    }
}

pub fn remove_all_sendto_shortcuts() {
    let Some(dir) = sendto_dir() else { return };
    if let Ok(rd) = fs::read_dir(&dir) {
        for entry in rd.flatten() {
            let fname = entry.file_name().to_string_lossy().into_owned();
            if fname.starts_with(SENDTO_PREFIX) && fname.ends_with(".lnk") {
                let _ = fs::remove_file(entry.path());
            }
        }
    }
}

#[cfg(windows)]
fn sync_explorer_context_menu(device_names: &[String]) {
    use windows_sys::Win32::System::Registry::{
        RegCloseKey, RegCreateKeyW, RegSetValueExW, HKEY, HKEY_CURRENT_USER, REG_SZ,
    };

    remove_all_explorer_context_menu();
    let Ok(exe) = std::env::current_exe() else { return };
    let exe_str = exe.to_string_lossy().into_owned();
    let ico_str = exe
        .parent()
        .map(|p| p.join("pocketfs.ico"))
        .filter(|p| p.exists())
        .map(|p| format!("{},0", p.to_string_lossy()))
        .unwrap_or_else(|| format!("{exe_str},0"));

    // Write device list for the Windows 11 top-level IExplorerCommand shell extension (pocketfs_shell.dll).
    if let Some(appdata) = std::env::var_os("APPDATA") {
        let dir = std::path::PathBuf::from(appdata).join("EdgeLink");
        let _ = std::fs::create_dir_all(&dir);
        let payload = serde_json::json!({
            "exe": exe_str,
            "icon": ico_str,
            "devices": device_names,
        });
        let _ = std::fs::write(dir.join("context_devices.json"), payload.to_string());
    }

    if device_names.is_empty()
        || exe.parent().is_some_and(|p| p.join("pocketfs_shell.dll").exists())
    {
        return;
    }

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    fn set_sz(hkey: HKEY, name: Option<&str>, val: &str) {
        let wname = name.map(wide);
        let wval = wide(val);
        let bytes = (wval.len() * 2) as u32;
        unsafe {
            RegSetValueExW(
                hkey,
                wname.as_ref().map_or(std::ptr::null(), |v| v.as_ptr()),
                0,
                REG_SZ,
                wval.as_ptr() as *const u8,
                bytes,
            );
        }
    }

    for base in [r"Software\Classes\*\shell", r"Software\Classes\Directory\shell"] {
        for dev in device_names {
            let safe = sanitize_filename(dev);
            let key_path = wide(&format!(r"{base}\PocketFS_Send_{safe}"));
            let mut hkey: HKEY = std::ptr::null_mut();
            let rc = unsafe { RegCreateKeyW(HKEY_CURRENT_USER, key_path.as_ptr(), &mut hkey) };
            if rc == 0 && !hkey.is_null() {
                set_sz(hkey, None, &format!("发送到手机：{dev}"));
                set_sz(hkey, Some("Icon"), &ico_str);
                unsafe { RegCloseKey(hkey) };

                let cmd_path = wide(&format!(r"{base}\PocketFS_Send_{safe}\command"));
                let mut hcmd: HKEY = std::ptr::null_mut();
                let rc2 = unsafe { RegCreateKeyW(HKEY_CURRENT_USER, cmd_path.as_ptr(), &mut hcmd) };
                if rc2 == 0 && !hcmd.is_null() {
                    let arg_dev = dev.replace('"', "");
                    set_sz(hcmd, None, &format!("\"{exe_str}\" --send-to \"{arg_dev}\" \"%1\""));
                    unsafe { RegCloseKey(hcmd) };
                }
            }
        }
    }
}

#[cfg(not(windows))]
fn sync_explorer_context_menu(_device_names: &[String]) {}

#[cfg(windows)]
pub fn remove_all_explorer_context_menu() {
    use windows_sys::Win32::System::Registry::{
        RegCloseKey, RegDeleteTreeW, RegEnumKeyExW, RegOpenKeyExW, HKEY, HKEY_CURRENT_USER,
        KEY_ENUMERATE_SUB_KEYS, KEY_WRITE,
    };

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    for base in [r"Software\Classes\*\shell", r"Software\Classes\Directory\shell"] {
        let wbase = wide(base);
        let mut hbase: HKEY = std::ptr::null_mut();
        let rc = unsafe {
            RegOpenKeyExW(
                HKEY_CURRENT_USER,
                wbase.as_ptr(),
                0,
                KEY_ENUMERATE_SUB_KEYS | KEY_WRITE,
                &mut hbase,
            )
        };
        if rc != 0 || hbase.is_null() {
            continue;
        }
        let mut to_delete = Vec::new();
        let mut idx = 0u32;
        loop {
            let mut buf = [0u16; 256];
            let mut len = buf.len() as u32;
            let r = unsafe {
                RegEnumKeyExW(
                    hbase,
                    idx,
                    buf.as_mut_ptr(),
                    &mut len,
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                )
            };
            if r != 0 {
                break;
            }
            let name = String::from_utf16_lossy(&buf[..len as usize]);
            if name.starts_with("PocketFS_Send_") {
                to_delete.push(name);
            }
            idx += 1;
        }
        for name in to_delete {
            let wname = wide(&name);
            unsafe { RegDeleteTreeW(hbase, wname.as_ptr()) };
        }
        unsafe { RegCloseKey(hbase) };
    }
}

#[cfg(not(windows))]
pub fn remove_all_explorer_context_menu() {}

/// Client mode invoked by Windows "SendTo" shortcut: `pocketfs-gui.exe --send-to <device> <files...>`
#[allow(dead_code)]
pub fn run_send_to_client(device: &str, files: &[String]) -> Result<()> {
    if files.is_empty() {
        bail!("未选择要发送的文件");
    }
    let raw = fs::read_to_string(ipc_path())
        .map_err(|_| anyhow!("PocketFS 未运行，请先打开 PocketFS 并连接手机"))?;
    let info: IpcInfo = serde_json::from_str(&raw)
        .map_err(|_| anyhow!("PocketFS 本地服务信息无效，请重启 PocketFS"))?;

    let mut stream = TcpStream::connect_timeout(
        &std::net::SocketAddr::from(([127, 0, 0, 1], info.port)),
        Duration::from_secs(3),
    )
    .map_err(|_| anyhow!("无法连接到 PocketFS，请确认软件正在运行"))?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(600)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(10)));

    let req = IpcSendReq {
        token: info.token,
        device: device.to_string(),
        files: files.to_vec(),
    };
    writeln!(stream, "{}", serde_json::to_string(&req)?)?;
    stream.flush()?;

    let mut resp_line = String::new();
    let mut reader = BufReader::new(&stream);
    reader
        .read_line(&mut resp_line)
        .map_err(|_| anyhow!("发送请求未收到回复"))?;
    let resp: IpcSendResp = serde_json::from_str(resp_line.trim())
        .map_err(|_| anyhow!("返回结果解析失败"))?;
    if !resp.ok {
        bail!("{}", resp.message);
    }
    Ok(())
}

#[cfg(windows)]
#[allow(dead_code)]
pub fn show_error_box(title: &str, message: &str) {
    use windows_sys::Win32::UI::WindowsAndMessaging::{MessageBoxW, MB_ICONERROR, MB_OK};
    let wide = |s: &str| s.encode_utf16().chain(std::iter::once(0)).collect::<Vec<u16>>();
    let t = wide(title);
    let m = wide(message);
    unsafe {
        MessageBoxW(std::ptr::null_mut(), m.as_ptr(), t.as_ptr(), MB_OK | MB_ICONERROR);
    }
}

#[cfg(not(windows))]
pub fn show_error_box(title: &str, message: &str) {
    eprintln!("{title}: {message}");
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::SystemTime;

    #[test]
    fn test_sanitize_filename() {
        assert_eq!(sanitize_filename("../../evil:name?.jpg"), "evil_name_.jpg");
        assert_eq!(sanitize_filename("normal_photo.png"), "normal_photo.png");
        assert_eq!(sanitize_filename("..."), "file");
        assert_eq!(sanitize_filename("a/b\\c.mp4"), "c.mp4");
    }

    #[test]
    fn test_unique_local_path_dedup() {
        let dir = std::env::temp_dir().join(format!(
            "pocketfs_test_{}",
            SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos()
        ));
        fs::create_dir_all(&dir).unwrap();
        let p1 = unique_local_path(&dir, "demo.txt").unwrap();
        assert_eq!(p1.file_name().unwrap(), "demo.txt");
        fs::write(&p1, b"1").unwrap();
        let p2 = unique_local_path(&dir, "demo.txt").unwrap();
        assert_eq!(p2.file_name().unwrap(), "demo (1).txt");
        let _ = fs::remove_dir_all(&dir);
    }
}
