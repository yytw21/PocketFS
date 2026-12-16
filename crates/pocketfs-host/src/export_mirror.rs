use parking_lot::Mutex;
use pocketfs_core::CachedRemoteFs;
use std::collections::{HashMap, HashSet};
use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant, SystemTime};

#[derive(Debug, Clone)]
pub struct WatchFolder {
    pub label: String,
    pub path: PathBuf,
    pub enabled: bool,
}

#[derive(Debug, Clone)]
pub struct MirrorStatus {
    pub active: bool,
    pub mirrored_count: u64,
    pub last_file: String,
    pub last_message: String,
}

struct PendingCandidate {
    size: u64,
    modified: Option<SystemTime>,
    stable_since: Instant,
}

pub struct ExportMirrorManager {
    folders: Mutex<Vec<WatchFolder>>,
    target_fs: Mutex<Option<(String, Arc<CachedRemoteFs>)>>,
    enabled: AtomicBool,
    status: Mutex<MirrorStatus>,
    stop_flag: AtomicBool,
}

impl ExportMirrorManager {
    pub fn new() -> Arc<Self> {
        let mut defaults = Vec::new();
        if let Ok(profile) = std::env::var("USERPROFILE") {
            let prof = PathBuf::from(&profile);
            let videos = prof.join("Videos");
            if videos.exists() {
                defaults.push(WatchFolder {
                    label: "视频 (Videos)".to_string(),
                    path: videos,
                    enabled: false,
                });
            }
            let jianying = prof
                .join("AppData")
                .join("Local")
                .join("JianyingPro")
                .join("User Data")
                .join("Projects")
                .join("com.lveditor.draft");
            if jianying.exists() {
                defaults.push(WatchFolder {
                    label: "剪映导出目录".to_string(),
                    path: jianying,
                    enabled: false,
                });
            }
            let desktop = prof.join("Desktop");
            if desktop.exists() {
                defaults.push(WatchFolder {
                    label: "桌面 (Desktop)".to_string(),
                    path: desktop,
                    enabled: false,
                });
            }
        }

        let mgr = Arc::new(Self {
            folders: Mutex::new(defaults),
            target_fs: Mutex::new(None),
            enabled: AtomicBool::new(false),
            status: Mutex::new(MirrorStatus {
                active: false,
                mirrored_count: 0,
                last_file: String::new(),
                last_message: "未开启本地导出目录热镜像".to_string(),
            }),
            stop_flag: AtomicBool::new(false),
        });

        let weak = Arc::downgrade(&mgr);
        let _ = thread::Builder::new()
            .name("pocketfs-export-mirror".to_string())
            .spawn(move || {
                let mut baseline: HashSet<PathBuf> = HashSet::new();
                let mut candidates: HashMap<PathBuf, PendingCandidate> = HashMap::new();
                let mut was_enabled = false;

                loop {
                    thread::sleep(Duration::from_millis(400));
                    let Some(this) = weak.upgrade() else { break };
                    if this.stop_flag.load(Ordering::Relaxed) {
                        break;
                    }
                    let is_enabled = this.enabled.load(Ordering::Relaxed);
                    if !is_enabled {
                        was_enabled = false;
                        candidates.clear();
                        continue;
                    }

                    let folders: Vec<PathBuf> = this
                        .folders
                        .lock()
                        .iter()
                        .filter(|f| f.enabled)
                        .map(|f| f.path.clone())
                        .collect();

                    if !was_enabled {
                        // Snapshot existing files on enable so old files are not re-uploaded
                        baseline.clear();
                        for dir in &folders {
                            if let Ok(rd) = fs::read_dir(dir) {
                                for entry in rd.flatten() {
                                    let p = entry.path();
                                    if is_media_file(&p) {
                                        baseline.insert(p);
                                    }
                                }
                            }
                        }
                        was_enabled = true;
                        this.status.lock().last_message =
                            format!("正在监听 {} 个目录的新成片...", folders.len());
                        continue;
                    }

                    let target = this.target_fs.lock().clone();
                    let Some((dev_name, fs)) = target else {
                        this.status.lock().last_message = "等待选择目标手机...".to_string();
                        continue;
                    };

                    let now = Instant::now();
                    for dir in &folders {
                        let Ok(rd) = fs::read_dir(dir) else { continue };
                        for entry in rd.flatten() {
                            let path = entry.path();
                            if !path.is_file() || !is_media_file(&path) || baseline.contains(&path) {
                                continue;
                            }
                            let Ok(meta) = fs::metadata(&path) else { continue };
                            let size = meta.len();
                            if size == 0 {
                                continue;
                            }
                            let modified = meta.modified().ok();

                            let ready = match candidates.get_mut(&path) {
                                Some(c) if c.size == size && c.modified == modified => {
                                    now.duration_since(c.stable_since) >= Duration::from_millis(800)
                                }
                                _ => {
                                    candidates.insert(
                                        path.clone(),
                                        PendingCandidate {
                                            size,
                                            modified,
                                            stable_since: now,
                                        },
                                    );
                                    false
                                }
                            };

                            if ready && is_readable_shared(&path) {
                                candidates.remove(&path);
                                baseline.insert(path.clone());
                                let fname = path
                                    .file_name()
                                    .and_then(|n| n.to_str())
                                    .unwrap_or("export.mp4")
                                    .to_string();
                                this.status.lock().last_message =
                                    format!("正在同步 {fname} -> {dev_name}/DCIM/Camera/");
                                if let Err(e) = stream_push_to_camera(&fs, &path, &fname) {
                                    this.status.lock().last_message =
                                        format!("同步 {fname} 失败: {e}");
                                } else {
                                    let mut st = this.status.lock();
                                    st.mirrored_count += 1;
                                    st.last_file = fname.clone();
                                    st.last_message = format!(
                                        "已同步 {fname} 至 {dev_name} 相册并置顶！"
                                    );
                                }
                            }
                        }
                    }
                }
            });

        mgr
    }

    pub fn set_enabled(&self, on: bool) {
        self.enabled.store(on, Ordering::SeqCst);
        let mut st = self.status.lock();
        st.active = on;
        if !on {
            st.last_message = "本地导出目录热镜像已暂停".to_string();
        }
    }

    pub fn is_enabled(&self) -> bool {
        self.enabled.load(Ordering::Relaxed)
    }

    pub fn set_target(&self, dev_name: String, fs: Arc<CachedRemoteFs>) {
        *self.target_fs.lock() = Some((dev_name, fs));
    }

    pub fn clear_target(&self) {
        *self.target_fs.lock() = None;
    }

    pub fn folders(&self) -> Vec<WatchFolder> {
        self.folders.lock().clone()
    }

    pub fn toggle_folder(&self, idx: usize) {
        let mut guard = self.folders.lock();
        if let Some(f) = guard.get_mut(idx) {
            f.enabled = !f.enabled;
        }
    }

    pub fn add_folder(&self, path: PathBuf) {
        let label = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("自定义目录")
            .to_string();
        let mut guard = self.folders.lock();
        if !guard.iter().any(|f| f.path == path) {
            guard.push(WatchFolder {
                label,
                path,
                enabled: true,
            });
        }
    }

    pub fn status(&self) -> MirrorStatus {
        self.status.lock().clone()
    }
}

impl Drop for ExportMirrorManager {
    fn drop(&mut self) {
        self.stop_flag.store(true, Ordering::Relaxed);
    }
}

fn is_media_file(path: &Path) -> bool {
    let Some(ext) = path.extension().and_then(|e| e.to_str()) else {
        return false;
    };
    matches!(
        ext.to_ascii_lowercase().as_str(),
        "mp4" | "mov" | "jpg" | "jpeg" | "png"
    )
}

fn is_readable_shared(path: &Path) -> bool {
    File::open(path).is_ok()
}

fn stream_push_to_camera(fs: &CachedRemoteFs, local_path: &Path, fname: &str) -> anyhow::Result<()> {
    let _ = fs.create("DCIM", true, false);
    let _ = fs.create("DCIM/Camera", true, false);
    // Never overwrite an existing photo/video on the phone: pick "name (1).ext" etc.
    let remote_path = unique_remote_path(fs, "DCIM/Camera", fname)?;
    fs.create(&remote_path, false, false)?;

    let mut file = File::open(local_path)?;
    let mut buf = vec![0u8; 1024 * 1024]; // 1 MiB streaming chunks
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
    if let Ok(meta) = std::fs::metadata(local_path).and_then(|m| m.modified()) {
        if let Ok(d) = meta.duration_since(std::time::UNIX_EPOCH) {
            let _ = fs.set_mtime(&remote_path, d.as_millis() as u64);
        }
    }
    Ok(())
}

fn unique_remote_path(fs: &CachedRemoteFs, dir: &str, fname: &str) -> anyhow::Result<String> {
    let first = format!("{dir}/{fname}");
    if fs.stat(&first).is_err() {
        return Ok(first);
    }
    let (stem, ext) = match fname.rfind('.') {
        Some(i) if i > 0 => (&fname[..i], &fname[i..]),
        _ => (fname, ""),
    };
    for n in 1..1000 {
        let cand = format!("{dir}/{stem} ({n}){ext}");
        if fs.stat(&cand).is_err() {
            return Ok(cand);
        }
    }
    anyhow::bail!("too many files named {fname} in {dir}")
}
