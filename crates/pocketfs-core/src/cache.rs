use crate::client::PocketFsClient;
use crate::format_hint;
use crate::protocol::{DirEntry, FsError, QueryEntry, StatFsInfo, StatInfo};
use lru::LruCache;
use parking_lot::{Condvar, Mutex};
use std::collections::HashMap;
use std::num::NonZeroUsize;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{mpsc, Arc};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

#[derive(Debug, Clone)]
pub struct CacheConfig {
    pub chunk_size: usize,
    pub max_cached_chunks: usize,
    pub prefetch_chunks: usize,
    pub stat_ttl: Duration,
    pub negative_stat_ttl: Duration,
    pub dir_ttl: Duration,
    /// Format-aware prefetch: MP4/MOV index (`moov`) and image-folder sibling heads.
    pub format_prefetch: bool,
    /// How many following images in the same folder get their head prefetched.
    pub sibling_heads: usize,
    /// Bytes fetched per sibling head (EXIF/HEIF metadata and embedded thumbnail).
    pub head_bytes: usize,
    /// Cap on the `moov` bytes prefetched for one video.
    pub max_index_prefetch: u64,
}

impl Default for CacheConfig {
    fn default() -> Self {
        Self {
            chunk_size: 512 * 1024, // 512 KiB
            max_cached_chunks: 256, // 128 MiB
            prefetch_chunks: 3,     // 1.5 MiB sequential read-ahead
            stat_ttl: Duration::from_secs(10),
            negative_stat_ttl: Duration::from_secs(2),
            dir_ttl: Duration::from_secs(10),
            format_prefetch: true,
            sibling_heads: 8,
            head_bytes: 128 * 1024,
            max_index_prefetch: 32 * 1024 * 1024,
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct CacheStats {
    pub chunk_hits: u64,
    pub chunk_misses: u64,
    pub dir_hits: u64,
    pub dir_misses: u64,
    pub stat_hits: u64,
    pub stat_misses: u64,
    pub bytes_served: u64,
    pub bytes_fetched_remote: u64,
    /// Reads answered entirely from a prefetched file head.
    pub head_hits: u64,
    /// Videos whose `moov` index was located and prefetched.
    pub index_prefetches: u64,
}

struct CachedStat {
    info: Option<StatInfo>,
    expires_at: Instant,
}

struct CachedDir {
    entries: Arc<Vec<DirEntry>>,
    expires_at: Instant,
}

/// (path, file version, chunk index). The version folds in the file size, mtime and a
/// local mutation generation, so a changed file never hits chunks of its old content.
type ChunkKey = (String, u64, u64);
type InflightEntry = Arc<(Mutex<Option<Result<Arc<Vec<u8>>, FsError>>>, Condvar)>;

enum PrefetchReq {
    Chunk { path: String, version: u64, chunk_idx: u64 },
    Head { path: String, version: u64 },
}

/// Work that needs a few dependent reads before it knows what to prefetch.
enum HintJob {
    VideoIndex { path: String, version: u64, len: u64 },
    SiblingHeads { path: String },
}

type HeadKey = (String, u64);

/// FsError holds an io::Error, which is not Clone; rebuild an equivalent value so
/// singleflight followers see the same error kind (NotFound stays NotFound).
fn clone_err(e: &FsError) -> FsError {
    match e {
        FsError::NotFound => FsError::NotFound,
        FsError::PermissionDenied => FsError::PermissionDenied,
        FsError::AlreadyExists => FsError::AlreadyExists,
        FsError::NotADirectory => FsError::NotADirectory,
        FsError::IsADirectory => FsError::IsADirectory,
        FsError::DirectoryNotEmpty => FsError::DirectoryNotEmpty,
        FsError::InvalidArgument => FsError::InvalidArgument,
        FsError::RemoteIo => FsError::RemoteIo,
        FsError::Transport(io) => FsError::Transport(std::io::Error::new(io.kind(), io.to_string())),
        FsError::Protocol(m) => FsError::Protocol(m.clone()),
    }
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

pub struct CachedRemoteFs {
    client: Arc<PocketFsClient>,
    cfg: CacheConfig,
    stat_cache: Mutex<LruCache<String, CachedStat>>,
    dir_cache: Mutex<LruCache<String, CachedDir>>,
    chunk_cache: Mutex<LruCache<ChunkKey, Arc<Vec<u8>>>>,
    inflight: Mutex<HashMap<ChunkKey, InflightEntry>>,
    last_chunk: Mutex<LruCache<String, u64>>,
    generations: Mutex<HashMap<String, u64>>,
    gen_counter: AtomicU64,
    prefetch_tx: mpsc::SyncSender<PrefetchReq>,
    hint_tx: mpsc::SyncSender<HintJob>,
    head_cache: Mutex<LruCache<HeadKey, Arc<Vec<u8>>>>,
    hinted: Mutex<LruCache<HeadKey, ()>>,
    head_inflight: Mutex<HashMap<HeadKey, Arc<(Mutex<bool>, Condvar)>>>,
    // Counters
    chunk_hits: AtomicU64,
    chunk_misses: AtomicU64,
    dir_hits: AtomicU64,
    dir_misses: AtomicU64,
    stat_hits: AtomicU64,
    stat_misses: AtomicU64,
    bytes_served: AtomicU64,
    bytes_fetched_remote: AtomicU64,
    head_hits: AtomicU64,
    index_prefetches: AtomicU64,
}

impl CachedRemoteFs {
    pub fn new(client: Arc<PocketFsClient>, cfg: CacheConfig) -> Arc<Self> {
        let (tx, rx) = mpsc::sync_channel::<PrefetchReq>(256);
        let shared_rx = Arc::new(Mutex::new(rx));
        let (hint_tx, hint_rx) = mpsc::sync_channel::<HintJob>(32);

        let fs = Arc::new(Self {
            client,
            stat_cache: Mutex::new(LruCache::new(NonZeroUsize::new(4096).unwrap())),
            dir_cache: Mutex::new(LruCache::new(NonZeroUsize::new(512).unwrap())),
            chunk_cache: Mutex::new(LruCache::new(
                NonZeroUsize::new(cfg.max_cached_chunks.max(1)).unwrap(),
            )),
            cfg,
            inflight: Mutex::new(HashMap::new()),
            last_chunk: Mutex::new(LruCache::new(NonZeroUsize::new(256).unwrap())),
            generations: Mutex::new(HashMap::new()),
            gen_counter: AtomicU64::new(1),
            prefetch_tx: tx,
            hint_tx,
            head_cache: Mutex::new(LruCache::new(NonZeroUsize::new(256).unwrap())),
            hinted: Mutex::new(LruCache::new(NonZeroUsize::new(2048).unwrap())),
            head_inflight: Mutex::new(HashMap::new()),
            chunk_hits: AtomicU64::new(0),
            chunk_misses: AtomicU64::new(0),
            dir_hits: AtomicU64::new(0),
            dir_misses: AtomicU64::new(0),
            stat_hits: AtomicU64::new(0),
            stat_misses: AtomicU64::new(0),
            bytes_served: AtomicU64::new(0),
            bytes_fetched_remote: AtomicU64::new(0),
            head_hits: AtomicU64::new(0),
            index_prefetches: AtomicU64::new(0),
        });

        // Prefetch workers: enough to overlap round trips over the connection pool.
        for worker_id in 0..4 {
            let fs_weak = Arc::downgrade(&fs);
            let rx_clone = Arc::clone(&shared_rx);
            let _ = thread::Builder::new()
                .name(format!("pocketfs-prefetch-{worker_id}"))
                .spawn(move || loop {
                    let req = {
                        let guard = rx_clone.lock();
                        guard.recv()
                    };
                    let Ok(req) = req else { break };
                    let Some(fs) = fs_weak.upgrade() else { break };
                    match req {
                        PrefetchReq::Chunk { path, version, chunk_idx } => {
                            let _ = fs.fetch_chunk_if_absent(&path, version, chunk_idx);
                        }
                        PrefetchReq::Head { path, version } => fs.fetch_head(&path, version),
                    }
                });
        }

        let fs_weak = Arc::downgrade(&fs);
        let _ = thread::Builder::new()
            .name("pocketfs-hints".into())
            .spawn(move || {
                while let Ok(job) = hint_rx.recv() {
                    let Some(fs) = fs_weak.upgrade() else { break };
                    fs.run_hint(job);
                }
            });

        fs
    }

    pub fn client(&self) -> &Arc<PocketFsClient> {
        &self.client
    }

    pub fn stats(&self) -> CacheStats {
        CacheStats {
            chunk_hits: self.chunk_hits.load(Ordering::Relaxed),
            chunk_misses: self.chunk_misses.load(Ordering::Relaxed),
            dir_hits: self.dir_hits.load(Ordering::Relaxed),
            dir_misses: self.dir_misses.load(Ordering::Relaxed),
            stat_hits: self.stat_hits.load(Ordering::Relaxed),
            stat_misses: self.stat_misses.load(Ordering::Relaxed),
            bytes_served: self.bytes_served.load(Ordering::Relaxed),
            bytes_fetched_remote: self.bytes_fetched_remote.load(Ordering::Relaxed),
            head_hits: self.head_hits.load(Ordering::Relaxed),
            index_prefetches: self.index_prefetches.load(Ordering::Relaxed),
        }
    }

    pub fn normalize_path(path: &str) -> String {
        path.replace('\\', "/").trim_matches('/').to_string()
    }

    /// Cache key for a normalized path. Windows and Android shared storage are both
    /// case-insensitive, and WinFsp hands some callbacks (e.g. rename) an upper-cased
    /// name, so every cache is keyed case-insensitively. Paths sent to the phone keep
    /// their original case.
    fn ck(norm: &str) -> String {
        norm.to_lowercase()
    }

    fn parent_path(norm: &str) -> String {
        match norm.rfind('/') {
            Some(idx) => norm[..idx].to_string(),
            None => String::new(),
        }
    }

    fn join_path(parent: &str, name: &str) -> String {
        if parent.is_empty() {
            name.to_string()
        } else {
            format!("{parent}/{name}")
        }
    }

    pub fn stat(&self, path: &str) -> Result<StatInfo, FsError> {
        let norm = Self::normalize_path(path);
        let key = Self::ck(&norm);
        let now = Instant::now();
        {
            let mut cache = self.stat_cache.lock();
            if let Some(entry) = cache.get(&key) {
                if entry.expires_at > now {
                    self.stat_hits.fetch_add(1, Ordering::Relaxed);
                    return match &entry.info {
                        Some(s) => Ok(s.clone()),
                        None => Err(FsError::NotFound),
                    };
                }
            }
        }

        self.stat_misses.fetch_add(1, Ordering::Relaxed);
        match self.client.stat(&norm) {
            Ok(info) => {
                self.stat_cache.lock().put(
                    key,
                    CachedStat {
                        info: Some(info.clone()),
                        expires_at: Instant::now() + self.cfg.stat_ttl,
                    },
                );
                Ok(info)
            }
            Err(FsError::NotFound) => {
                self.stat_cache.lock().put(
                    key,
                    CachedStat {
                        info: None,
                        expires_at: Instant::now() + self.cfg.negative_stat_ttl,
                    },
                );
                Err(FsError::NotFound)
            }
            Err(e) => Err(e),
        }
    }

    pub fn list(&self, path: &str) -> Result<Arc<Vec<DirEntry>>, FsError> {
        let norm = Self::normalize_path(path);
        let key = Self::ck(&norm);
        let now = Instant::now();
        {
            let mut cache = self.dir_cache.lock();
            if let Some(entry) = cache.get(&key) {
                if entry.expires_at > now {
                    self.dir_hits.fetch_add(1, Ordering::Relaxed);
                    return Ok(Arc::clone(&entry.entries));
                }
            }
        }

        self.dir_misses.fetch_add(1, Ordering::Relaxed);
        let entries = Arc::new(self.client.list(&norm)?);
        let stat_exp = Instant::now() + self.cfg.stat_ttl;
        {
            let mut sc = self.stat_cache.lock();
            for e in entries.iter() {
                let child_path = Self::ck(&Self::join_path(&norm, &e.name));
                sc.put(
                    child_path,
                    CachedStat {
                        info: Some(StatInfo {
                            exists: true,
                            is_dir: e.is_dir,
                            readonly: e.readonly,
                            size: e.size,
                            mtime_ms: e.mtime_ms,
                            ctime_ms: e.mtime_ms,
                        }),
                        expires_at: stat_exp,
                    },
                );
            }
        }
        self.dir_cache.lock().put(
            key,
            CachedDir {
                entries: Arc::clone(&entries),
                expires_at: Instant::now() + self.cfg.dir_ttl,
            },
        );
        Ok(entries)
    }

    fn file_version(&self, norm: &str, st: &StatInfo) -> u64 {
        use std::hash::{Hash, Hasher};
        let gen = self.generations.lock().get(&Self::ck(norm)).copied().unwrap_or(0);
        let mut h = std::collections::hash_map::DefaultHasher::new();
        (gen, st.size, st.mtime_ms).hash(&mut h);
        h.finish()
    }

    fn bump_generation(&self, norm: &str) {
        let g = self.gen_counter.fetch_add(1, Ordering::Relaxed);
        self.generations.lock().insert(Self::ck(norm), g);
    }

    fn fetch_chunk_if_absent(&self, norm_path: &str, version: u64, chunk_idx: u64) -> Result<(), FsError> {
        let key = (Self::ck(norm_path), version, chunk_idx);
        if self.chunk_cache.lock().contains(&key) {
            return Ok(());
        }
        let _ = self.get_or_fetch_chunk(norm_path, version, chunk_idx, false)?;
        Ok(())
    }

    fn get_or_fetch_chunk(
        &self,
        norm_path: &str,
        version: u64,
        chunk_idx: u64,
        count_stats: bool,
    ) -> Result<Arc<Vec<u8>>, FsError> {
        let key = (Self::ck(norm_path), version, chunk_idx);
        if let Some(data) = self.chunk_cache.lock().get(&key).cloned() {
            if count_stats {
                self.chunk_hits.fetch_add(1, Ordering::Relaxed);
            }
            return Ok(data);
        }

        // Singleflight coordination
        let (entry, is_leader) = {
            let mut inf = self.inflight.lock();
            if let Some(existing) = inf.get(&key) {
                (Arc::clone(existing), false)
            } else {
                let new_entry = Arc::new((Mutex::new(None), Condvar::new()));
                inf.insert(key.clone(), Arc::clone(&new_entry));
                (new_entry, true)
            }
        };

        if !is_leader {
            let mut guard = entry.0.lock();
            while guard.is_none() {
                entry.1.wait(&mut guard);
            }
            if count_stats {
                self.chunk_hits.fetch_add(1, Ordering::Relaxed);
            }
            return match guard.as_ref().unwrap() {
                Ok(data) => Ok(Arc::clone(data)),
                Err(e) => Err(clone_err(e)),
            };
        }

        if count_stats {
            self.chunk_misses.fetch_add(1, Ordering::Relaxed);
        }

        let offset = chunk_idx * (self.cfg.chunk_size as u64);
        let res = self
            .client
            .read_range(norm_path, offset, self.cfg.chunk_size as u32)
            .map(|bytes| {
                self.bytes_fetched_remote
                    .fetch_add(bytes.len() as u64, Ordering::Relaxed);
                let arc = Arc::new(bytes);
                // Only cache if the file was not modified locally while we were fetching.
                let still_current = self
                    .stat_cache
                    .lock()
                    .peek(&Self::ck(norm_path))
                    .and_then(|s| s.info.as_ref().map(|i| self.file_version(norm_path, i) == version))
                    .unwrap_or(true);
                if !arc.is_empty() && still_current {
                    self.chunk_cache.lock().put(key.clone(), Arc::clone(&arc));
                }
                arc
            });

        {
            let mut guard = entry.0.lock();
            *guard = Some(match &res {
                Ok(a) => Ok(Arc::clone(a)),
                Err(e) => Err(clone_err(e)),
            });
            entry.1.notify_all();
        }
        self.inflight.lock().remove(&key);
        res
    }

    fn maybe_prefetch(&self, norm_path: &str, version: u64, current_chunk: u64, file_len: u64) {
        if self.cfg.prefetch_chunks == 0 {
            return;
        }
        let should_prefetch = {
            let mut lc = self.last_chunk.lock();
            let prev = lc.put(Self::ck(norm_path), current_chunk);
            match prev {
                Some(p) => current_chunk == p + 1,
                None => current_chunk == 0,
            }
        };
        if !should_prefetch {
            return;
        }
        // Opening a video reads the head and then jumps to the moov index, so blind
        // read-ahead past the head only competes with the index fetch. Sequential
        // read-ahead resumes as soon as chunk 1 is actually read (real playback).
        if self.cfg.format_prefetch
            && current_chunk == 0
            && format_hint::is_isobmff_video(norm_path.rsplit('/').next().unwrap_or(norm_path))
        {
            return;
        }

        for delta in 1..=(self.cfg.prefetch_chunks as u64) {
            let next_chunk = current_chunk + delta;
            if next_chunk * (self.cfg.chunk_size as u64) >= file_len {
                break;
            }
            let key = (Self::ck(norm_path), version, next_chunk);
            if self.chunk_cache.lock().contains(&key) || self.inflight.lock().contains_key(&key) {
                continue;
            }
            let _ = self.prefetch_tx.try_send(PrefetchReq::Chunk {
                path: norm_path.to_string(),
                version,
                chunk_idx: next_chunk,
            });
        }
    }

    /// Called once per file version when its beginning is read: queue format hints.
    fn on_first_open(&self, norm: &str, version: u64, len: u64) {
        if !self.cfg.format_prefetch {
            return;
        }
        if self.hinted.lock().put((Self::ck(norm), version), ()).is_some() {
            return;
        }
        let name = norm.rsplit('/').next().unwrap_or(norm);
        let job = if format_hint::is_isobmff_video(name) {
            HintJob::VideoIndex { path: norm.to_string(), version, len }
        } else if format_hint::is_thumbnail_source(name) && self.cfg.sibling_heads > 0 {
            HintJob::SiblingHeads { path: norm.to_string() }
        } else {
            return;
        };
        let _ = self.hint_tx.try_send(job);
    }

    fn run_hint(&self, job: HintJob) {
        match job {
            HintJob::VideoIndex { path, version, len } => {
                let chunk_sz = self.cfg.chunk_size as u64;
                let span = format_hint::mp4_index_range(len, |off, n| {
                    let idx = off / chunk_sz;
                    let chunk = self.get_or_fetch_chunk(&path, version, idx, false).ok()?;
                    let start = (off % chunk_sz) as usize;
                    if start >= chunk.len() {
                        return None;
                    }
                    let mut out = chunk[start..(start + n).min(chunk.len())].to_vec();
                    // A header straddling a chunk boundary needs the next chunk too.
                    if out.len() < n && off + (out.len() as u64) < len {
                        let next = self.get_or_fetch_chunk(&path, version, idx + 1, false).ok()?;
                        out.extend_from_slice(&next[..(n - out.len()).min(next.len())]);
                    }
                    Some(out)
                });
                let Some(span) = span else { return };
                self.index_prefetches.fetch_add(1, Ordering::Relaxed);
                let end = span.offset + span.size.min(self.cfg.max_index_prefetch);
                let first = span.offset / chunk_sz;
                let last = (end.saturating_sub(1)) / chunk_sz;
                for idx in first..=last {
                    let key = (Self::ck(&path), version, idx);
                    if self.chunk_cache.lock().contains(&key) || self.inflight.lock().contains_key(&key) {
                        continue;
                    }
                    let _ = self.prefetch_tx.send(PrefetchReq::Chunk {
                        path: path.clone(),
                        version,
                        chunk_idx: idx,
                    });
                }
            }
            HintJob::SiblingHeads { path } => {
                let parent = Self::parent_path(&path);
                let Ok(entries) = self.list(&parent) else { return };
                let mut names: Vec<&DirEntry> = entries
                    .iter()
                    .filter(|e| !e.is_dir && e.size > 0 && format_hint::is_thumbnail_source(&e.name))
                    .collect();
                // Explorer's default view is sorted by name; follow that order.
                names.sort_by(|a, b| a.name.to_lowercase().cmp(&b.name.to_lowercase()));
                let me = path.rsplit('/').next().unwrap_or(&path).to_lowercase();
                let Some(pos) = names.iter().position(|e| e.name.to_lowercase() == me) else {
                    return;
                };
                for e in names.iter().skip(pos + 1).take(self.cfg.sibling_heads) {
                    let child = Self::join_path(&parent, &e.name);
                    let Ok(st) = self.stat(&child) else { continue };
                    let version = self.file_version(&child, &st);
                    let hk = (Self::ck(&child), version);
                    if self.head_cache.lock().contains(&hk)
                        || self.chunk_cache.lock().contains(&(Self::ck(&child), version, 0))
                    {
                        continue;
                    }
                    // Mark in flight at enqueue time, so a read arriving before a worker
                    // picks the job up waits for it instead of fetching a whole chunk.
                    let entry = {
                        let mut inf = self.head_inflight.lock();
                        if inf.contains_key(&hk) {
                            continue;
                        }
                        let e = Arc::new((Mutex::new(false), Condvar::new()));
                        inf.insert(hk.clone(), Arc::clone(&e));
                        e
                    };
                    if self.prefetch_tx.try_send(PrefetchReq::Head { path: child, version }).is_err() {
                        *entry.0.lock() = true;
                        entry.1.notify_all();
                        self.head_inflight.lock().remove(&hk);
                    }
                }
            }
        }
    }

    fn fetch_head(&self, path: &str, version: u64) {
        let key = (Self::ck(path), version);
        if self.head_cache.lock().contains(&key) {
            return;
        }
        let entry = {
            let mut inf = self.head_inflight.lock();
            match inf.get(&key) {
                Some(e) if *e.0.lock() => return,
                Some(e) => Arc::clone(e),
                None => {
                    let e = Arc::new((Mutex::new(false), Condvar::new()));
                    inf.insert(key.clone(), Arc::clone(&e));
                    e
                }
            }
        };
        if let Ok(bytes) = self.client.read_range(path, 0, self.cfg.head_bytes as u32) {
            self.bytes_fetched_remote
                .fetch_add(bytes.len() as u64, Ordering::Relaxed);
            let still_current = self
                .stat_cache
                .lock()
                .peek(&Self::ck(path))
                .and_then(|s| s.info.as_ref().map(|i| self.file_version(path, i) == version))
                .unwrap_or(false);
            if still_current && !bytes.is_empty() {
                self.head_cache.lock().put(key.clone(), Arc::new(bytes));
            }
        }
        *entry.0.lock() = true;
        entry.1.notify_all();
        self.head_inflight.lock().remove(&key);
    }

    /// Returns the prefetched head of a file, waiting briefly if it is already on its way.
    fn head_for(&self, key: &HeadKey) -> Option<Arc<Vec<u8>>> {
        if let Some(h) = self.head_cache.lock().get(key).cloned() {
            return Some(h);
        }
        let pending = self.head_inflight.lock().get(key).cloned()?;
        {
            let mut done = pending.0.lock();
            if !*done {
                pending.1.wait_for(&mut done, Duration::from_secs(3));
            }
        }
        self.head_cache.lock().get(key).cloned()
    }

    /// On-demand Offset Range random read backed by LRU chunked read-ahead cache.
    pub fn read_at(&self, path: &str, offset: u64, out: &mut [u8]) -> Result<usize, FsError> {
        if out.is_empty() {
            return Ok(0);
        }
        let norm = Self::normalize_path(path);
        let st = self.stat(&norm)?;
        if st.is_dir {
            return Err(FsError::IsADirectory);
        }
        if offset >= st.size {
            return Ok(0);
        }
        let version = self.file_version(&norm, &st);
        let chunk_sz = self.cfg.chunk_size as u64;
        let want = (out.len() as u64).min(st.size - offset) as usize;

        // Hints go out before this read's own fetch so they overlap with it.
        if offset < chunk_sz {
            self.on_first_open(&norm, version, st.size);
        }

        // A prefetched head answers small header reads without fetching a whole chunk.
        let end = offset as usize + want;
        if self.cfg.format_prefetch && (end as u64) <= self.cfg.head_bytes as u64 {
            if let Some(head) = self.head_for(&(Self::ck(&norm), version)) {
                if end <= head.len() {
                    out[..want].copy_from_slice(&head[offset as usize..end]);
                    self.head_hits.fetch_add(1, Ordering::Relaxed);
                    self.bytes_served.fetch_add(want as u64, Ordering::Relaxed);
                    return Ok(want);
                }
            }
        }

        let mut total_copied = 0usize;
        let mut cur_off = offset;
        let mut last_fetched_chunk = None;

        while total_copied < want {
            let chunk_idx = cur_off / chunk_sz;
            let in_chunk_off = (cur_off % chunk_sz) as usize;
            let chunk = self.get_or_fetch_chunk(&norm, version, chunk_idx, true)?;
            last_fetched_chunk = Some(chunk_idx);

            if in_chunk_off >= chunk.len() {
                break;
            }
            let avail = chunk.len() - in_chunk_off;
            let take = avail.min(want - total_copied);
            out[total_copied..total_copied + take]
                .copy_from_slice(&chunk[in_chunk_off..in_chunk_off + take]);
            total_copied += take;
            cur_off += take as u64;

            if (chunk.len() as u64) < chunk_sz {
                break; // Hit EOF
            }
        }

        if let Some(c) = last_fetched_chunk {
            self.maybe_prefetch(&norm, version, c, st.size);
        }
        self.bytes_served
            .fetch_add(total_copied as u64, Ordering::Relaxed);
        Ok(total_copied)
    }

    pub fn write_at(&self, path: &str, offset: u64, data: &[u8]) -> Result<usize, FsError> {
        let norm = Self::normalize_path(path);
        let mut written_total = 0usize;
        let max_slice = 4 * 1024 * 1024;
        let result = (|| {
            while written_total < data.len() {
                let end = (written_total + max_slice).min(data.len());
                let w = self.client.write_range(
                    &norm,
                    offset + written_total as u64,
                    &data[written_total..end],
                )? as usize;
                written_total += w;
                if w == 0 {
                    break;
                }
            }
            Ok::<(), FsError>(())
        })();

        // Invalidate even on partial failure: some bytes may have landed.
        self.bump_generation(&norm);
        self.invalidate_all_chunks_for(&norm);
        self.note_local_write(&norm, offset + written_total as u64);
        result?;
        Ok(written_total)
    }

    /// Keeps the cached stat in sync with our own write instead of dropping it, so the
    /// WinFsp write callback does not need a remote STAT round trip per write.
    fn note_local_write(&self, norm: &str, end_off: u64) {
        let key = Self::ck(norm);
        {
            let mut sc = self.stat_cache.lock();
            let mut drop_entry = true;
            if let Some(entry) = sc.get_mut(&key) {
                if let Some(info) = entry.info.as_mut() {
                    info.size = info.size.max(end_off);
                    info.mtime_ms = now_ms();
                    drop_entry = false;
                }
            }
            if drop_entry {
                sc.pop(&key);
            }
        }
        self.dir_cache.lock().pop(&Self::parent_path(&key));
    }

    fn store_stat(&self, norm: &str, info: &StatInfo) {
        self.stat_cache.lock().put(
            Self::ck(norm),
            CachedStat {
                info: Some(info.clone()),
                expires_at: Instant::now() + self.cfg.stat_ttl,
            },
        );
    }

    pub fn create(&self, path: &str, is_dir: bool, truncate: bool) -> Result<StatInfo, FsError> {
        let norm = Self::normalize_path(path);
        let info = self.client.create(&norm, is_dir, truncate)?;
        self.bump_generation(&norm);
        self.invalidate_all_chunks_for(&norm);
        self.invalidate_meta(&norm);
        self.store_stat(&norm, &info);
        Ok(info)
    }

    pub fn truncate(&self, path: &str, size: u64) -> Result<StatInfo, FsError> {
        let norm = Self::normalize_path(path);
        let info = self.client.truncate(&norm, size)?;
        self.bump_generation(&norm);
        self.invalidate_all_chunks_for(&norm);
        self.invalidate_meta(&norm);
        self.store_stat(&norm, &info);
        Ok(info)
    }

    pub fn set_mtime(&self, path: &str, mtime_ms: u64) -> Result<StatInfo, FsError> {
        let norm = Self::normalize_path(path);
        let info = self.client.set_mtime(&norm, mtime_ms)?;
        self.invalidate_meta(&norm);
        self.store_stat(&norm, &info);
        Ok(info)
    }

    pub fn flush(&self, path: &str) -> Result<(), FsError> {
        let norm = Self::normalize_path(path);
        self.client.flush(&norm)
    }

    pub fn commit_close(&self, path: &str) -> Result<StatInfo, FsError> {
        let norm = Self::normalize_path(path);
        let info = self.client.commit_close(&norm)?;
        self.invalidate_meta(&norm);
        self.store_stat(&norm, &info);
        Ok(info)
    }

    pub fn delete(&self, path: &str) -> Result<(), FsError> {
        let norm = Self::normalize_path(path);
        let res = self.client.delete(&norm);
        self.invalidate_tree(&norm);
        res
    }

    pub fn rename(
        &self,
        old_path: &str,
        new_path: &str,
        replace_if_exists: bool,
    ) -> Result<(), FsError> {
        let old_norm = Self::normalize_path(old_path);
        let new_norm = Self::normalize_path(new_path);
        let res = self
            .client
            .rename(&old_norm, &new_norm, replace_if_exists);
        // Directory renames move every descendant: drop the whole subtree on both sides.
        self.invalidate_tree(&old_norm);
        self.invalidate_tree(&new_norm);
        res
    }

    pub fn statfs(&self) -> Result<StatFsInfo, FsError> {
        self.client.statfs()
    }

    pub fn query(&self, kind: u8, arg: &str) -> Result<Vec<QueryEntry>, FsError> {
        self.client.query(kind, arg)
    }

    pub fn thumb(&self, path: &str, max_dim: u32) -> Result<Vec<u8>, FsError> {
        self.client.thumb(path, max_dim)
    }

    fn invalidate_meta(&self, norm: &str) {
        let key = Self::ck(norm);
        let parent = Self::parent_path(&key);
        self.stat_cache.lock().pop(&key);
        let mut dc = self.dir_cache.lock();
        dc.pop(&key);
        dc.pop(&parent);
    }

    fn in_tree(candidate: &str, root: &str) -> bool {
        root.is_empty()
            || candidate == root
            || (candidate.len() > root.len()
                && candidate.starts_with(root)
                && candidate.as_bytes()[root.len()] == b'/')
    }

    fn invalidate_tree(&self, norm: &str) {
        self.bump_generation(norm);
        let norm = Self::ck(norm);
        let norm = norm.as_str();
        {
            let mut sc = self.stat_cache.lock();
            let keys: Vec<String> = sc
                .iter()
                .filter(|(k, _)| Self::in_tree(k, norm))
                .map(|(k, _)| k.clone())
                .collect();
            for k in keys {
                sc.pop(&k);
            }
        }
        {
            let mut dc = self.dir_cache.lock();
            let keys: Vec<String> = dc
                .iter()
                .filter(|(k, _)| Self::in_tree(k, norm))
                .map(|(k, _)| k.clone())
                .collect();
            for k in keys {
                dc.pop(&k);
            }
            dc.pop(&Self::parent_path(norm));
        }
        {
            let mut cc = self.chunk_cache.lock();
            let keys: Vec<ChunkKey> = cc
                .iter()
                .filter(|((p, _, _), _)| Self::in_tree(p, norm))
                .map(|(k, _)| k.clone())
                .collect();
            for k in keys {
                cc.pop(&k);
            }
        }
        let mut gens = self.generations.lock();
        let g = self.gen_counter.fetch_add(1, Ordering::Relaxed);
        for (k, v) in gens.iter_mut() {
            if Self::in_tree(k, norm) {
                *v = g;
            }
        }
    }

    fn invalidate_all_chunks_for(&self, norm: &str) {
        let mut cc = self.chunk_cache.lock();
        let keys: Vec<ChunkKey> = cc
            .iter()
            .filter(|((p, _, _), _)| *p == Self::ck(norm))
            .map(|(k, _)| k.clone())
            .collect();
        for k in keys {
            cc.pop(&k);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tree_membership() {
        assert!(CachedRemoteFs::in_tree("DCIM/a.jpg", "DCIM"));
        assert!(CachedRemoteFs::in_tree("DCIM", "DCIM"));
        assert!(!CachedRemoteFs::in_tree("DCIM2/a.jpg", "DCIM"));
        assert!(CachedRemoteFs::in_tree("anything", ""));
    }

    #[test]
    fn clone_err_keeps_kind() {
        assert!(matches!(clone_err(&FsError::NotFound), FsError::NotFound));
        let io = FsError::Transport(std::io::Error::new(std::io::ErrorKind::TimedOut, "x"));
        match clone_err(&io) {
            FsError::Transport(e) => assert_eq!(e.kind(), std::io::ErrorKind::TimedOut),
            _ => panic!(),
        }
    }

    // ---- In-process fake PKFS server, plaintext, enough for STAT/LIST/READ. ----

    use std::io::{Read, Write};
    use std::net::{SocketAddr, TcpListener};
    use std::sync::atomic::AtomicUsize;

    struct FakeFiles {
        files: HashMap<String, Vec<u8>>,
        reads: AtomicUsize,
    }

    fn stat_payload(is_dir: bool, size: u64) -> Vec<u8> {
        let mut v = vec![1u8, is_dir as u8, 0, 0];
        v.extend(size.to_le_bytes());
        v.extend(1_700_000_000_000u64.to_le_bytes());
        v.extend(1_700_000_000_000u64.to_le_bytes());
        v
    }

    fn serve(files: Arc<FakeFiles>) -> SocketAddr {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap();
        thread::spawn(move || {
            for s in l.incoming() {
                let Ok(mut s) = s else { break };
                let files = Arc::clone(&files);
                thread::spawn(move || loop {
                    let mut h = [0u8; 13];
                    if s.read_exact(&mut h).is_err() {
                        return;
                    }
                    let op = h[4];
                    let id = &h[5..9];
                    let len = u32::from_le_bytes(h[9..13].try_into().unwrap()) as usize;
                    let mut p = vec![0u8; len];
                    if s.read_exact(&mut p).is_err() {
                        return;
                    }
                    let mut off = 0;
                    let raw = crate::protocol::take_str(&p, &mut off).unwrap_or_default();
                    // Android shared storage is case-insensitive; mimic that.
                    let path = files
                        .files
                        .keys()
                        .find(|k| k.eq_ignore_ascii_case(&raw))
                        .cloned()
                        .unwrap_or(raw);
                    let (status, body): (u8, Vec<u8>) = match op {
                        0x01 => (0, b"PONG".to_vec()),
                        0x02 => match files.files.get(&path) {
                            Some(d) => (0, stat_payload(false, d.len() as u64)),
                            None if files.files.keys().any(|k| k.starts_with(&format!("{path}/"))) => {
                                (0, stat_payload(true, 0))
                            }
                            None => (1, vec![]),
                        },
                        0x03 => {
                            let prefix = format!("{path}/");
                            let kids: Vec<_> = files
                                .files
                                .iter()
                                .filter(|(k, _)| k.starts_with(&prefix) && !k[prefix.len()..].contains('/'))
                                .collect();
                            let mut v = (kids.len() as u32).to_le_bytes().to_vec();
                            for (k, d) in kids {
                                push_str(&mut v, &k[prefix.len()..]);
                                v.extend([0u8, 0]);
                                v.extend((d.len() as u64).to_le_bytes());
                                v.extend(1_700_000_000_000u64.to_le_bytes());
                            }
                            (0, v)
                        }
                        0x04 => {
                            files.reads.fetch_add(1, Ordering::SeqCst);
                            let o = u64::from_le_bytes(p[off..off + 8].try_into().unwrap()) as usize;
                            let n = u32::from_le_bytes(p[off + 8..off + 12].try_into().unwrap()) as usize;
                            let d = &files.files[&path];
                            let a = o.min(d.len());
                            (0, d[a..(a + n).min(d.len())].to_vec())
                        }
                        _ => (7, vec![]),
                    };
                    let mut out = b"PKFS".to_vec();
                    out.push(status);
                    out.extend_from_slice(id);
                    out.extend((body.len() as u32).to_le_bytes());
                    out.extend(body);
                    if s.write_all(&out).is_err() {
                        return;
                    }
                });
            }
        });
        addr
    }

    fn push_str(v: &mut Vec<u8>, s: &str) {
        crate::protocol::push_str(v, s).unwrap();
    }

    fn mp4_with_tail_moov(mdat: usize, moov: usize) -> Vec<u8> {
        let mut f = 32u32.to_be_bytes().to_vec();
        f.extend(b"ftyp");
        f.extend([0u8; 24]);
        f.extend(((mdat + 8) as u32).to_be_bytes());
        f.extend(b"mdat");
        f.extend(std::iter::repeat(0x11u8).take(mdat));
        f.extend(((moov + 8) as u32).to_be_bytes());
        f.extend(b"moov");
        f.extend(std::iter::repeat(0x22u8).take(moov));
        f
    }

    fn fixture(format_prefetch: bool) -> (Arc<CachedRemoteFs>, Arc<FakeFiles>) {
        let mut files = HashMap::new();
        for i in 0..12 {
            files.insert(format!("DCIM/IMG_{i:02}.jpg"), vec![i as u8; 600 * 1024]);
        }
        files.insert("DCIM/notes.txt".into(), vec![0u8; 100]);
        files.insert("Movies/clip.mp4".into(), mp4_with_tail_moov(2_500_000, 700_000));
        let files = Arc::new(FakeFiles { files, reads: AtomicUsize::new(0) });
        let addr = serve(Arc::clone(&files));
        let client = Arc::new(PocketFsClient::new(addr, 4));
        let cfg = CacheConfig { format_prefetch, ..CacheConfig::default() };
        (CachedRemoteFs::new(client, cfg), files)
    }

    fn wait_until(mut f: impl FnMut() -> bool) -> bool {
        let t = Instant::now();
        while t.elapsed() < Duration::from_secs(5) {
            if f() {
                return true;
            }
            thread::sleep(Duration::from_millis(10));
        }
        false
    }

    #[test]
    fn sibling_heads_answer_thumbnail_reads() {
        let (fs, _files) = fixture(true);
        let mut buf = vec![0u8; 64 * 1024];
        fs.read_at("DCIM/IMG_00.jpg", 0, &mut buf).unwrap();
        assert!(wait_until(|| fs.head_cache.lock().len() >= 8), "8 sibling heads prefetched");
        for i in 1..=8 {
            let n = fs.read_at(&format!("DCIM/IMG_{i:02}.jpg"), 0, &mut buf).unwrap();
            assert_eq!(n, buf.len());
            assert!(buf.iter().all(|b| *b == i as u8), "head content is correct");
        }
        assert_eq!(fs.stats().head_hits, 8);
        // A read beyond the head falls back to normal chunks and stays correct.
        let n = fs.read_at("DCIM/IMG_03.jpg", 200 * 1024, &mut buf).unwrap();
        assert_eq!(n, buf.len());
        assert!(buf.iter().all(|b| *b == 3));
    }

    #[test]
    fn video_index_is_prefetched_after_first_read() {
        let (fs, _files) = fixture(true);
        let mut buf = vec![0u8; 64 * 1024];
        fs.read_at("Movies/clip.mp4", 0, &mut buf).unwrap();
        let st = fs.stat("Movies/clip.mp4").unwrap();
        let v = fs.file_version("Movies/clip.mp4", &st);
        let cs = fs.cfg.chunk_size as u64;
        let moov_off = 32 + 8 + 2_500_000u64;
        let (first, last) = (moov_off / cs, (st.size - 1) / cs);
        assert!(first < last, "fixture moov spans several chunks");
        assert!(wait_until(|| {
            let cc = fs.chunk_cache.lock();
            (first..=last).all(|i| cc.contains(&("movies/clip.mp4".to_string(), v, i)))
        }));
        assert_eq!(fs.stats().index_prefetches, 1);
        // The player's moov reads are now cache hits.
        let misses = fs.stats().chunk_misses;
        let mut moov = vec![0u8; 700_008];
        fs.read_at("Movies/clip.mp4", moov_off, &mut moov).unwrap();
        assert_eq!(&moov[4..8], b"moov");
        assert_eq!(fs.stats().chunk_misses, misses);
    }

    #[test]
    fn cache_keys_are_case_insensitive() {
        let (fs, _files) = fixture(false);
        let mut buf = vec![0u8; 1000];
        fs.read_at("DCIM/IMG_01.jpg", 0, &mut buf).unwrap();
        let misses = fs.stats().chunk_misses;
        fs.read_at("dcim/img_01.JPG", 0, &mut buf).unwrap();
        assert_eq!(fs.stats().chunk_misses, misses, "other spelling must hit the same chunk");

        // WinFsp passes an upper-cased old name to rename: invalidation must still apply.
        let st = fs.stat("DCIM/IMG_01.jpg").unwrap();
        fs.store_stat("Download/Sub/deep/x.txt", &st);
        fs.store_stat("Download/Sub", &st);
        fs.invalidate_tree("DOWNLOAD/SUB");
        let sc = fs.stat_cache.lock();
        assert!(!sc.contains("download/sub/deep/x.txt"));
        assert!(!sc.contains("download/sub"));
    }

    #[test]
    fn disabled_format_prefetch_does_nothing() {
        let (fs, _files) = fixture(false);
        let mut buf = vec![0u8; 64 * 1024];
        fs.read_at("DCIM/IMG_00.jpg", 0, &mut buf).unwrap();
        fs.read_at("Movies/clip.mp4", 0, &mut buf).unwrap();
        thread::sleep(Duration::from_millis(300));
        assert_eq!(fs.head_cache.lock().len(), 0);
        assert_eq!(fs.stats().index_prefetches, 0);
    }
}
