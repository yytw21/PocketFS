use crate::client::PocketFsClient;
use crate::protocol::{DirEntry, FsError, QueryEntry, StatFsInfo, StatInfo};
use lru::LruCache;
use parking_lot::{Condvar, Mutex};
use std::collections::HashMap;
use std::num::NonZeroUsize;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{mpsc, Arc};
use std::thread;
use std::time::{Duration, Instant};

#[derive(Debug, Clone)]
pub struct CacheConfig {
    pub chunk_size: usize,
    pub max_cached_chunks: usize,
    pub prefetch_chunks: usize,
    pub stat_ttl: Duration,
    pub negative_stat_ttl: Duration,
    pub dir_ttl: Duration,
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
}

struct CachedStat {
    info: Option<StatInfo>,
    expires_at: Instant,
}

struct CachedDir {
    entries: Arc<Vec<DirEntry>>,
    expires_at: Instant,
}

type ChunkKey = (String, u64);
type InflightEntry = Arc<(Mutex<Option<Result<Arc<Vec<u8>>, String>>>, Condvar)>;

struct PrefetchReq {
    path: String,
    chunk_idx: u64,
}

pub struct CachedRemoteFs {
    client: Arc<PocketFsClient>,
    cfg: CacheConfig,
    stat_cache: Mutex<LruCache<String, CachedStat>>,
    dir_cache: Mutex<LruCache<String, CachedDir>>,
    chunk_cache: Mutex<LruCache<ChunkKey, Arc<Vec<u8>>>>,
    inflight: Mutex<HashMap<ChunkKey, InflightEntry>>,
    last_chunk: Mutex<HashMap<String, u64>>,
    prefetch_tx: mpsc::SyncSender<PrefetchReq>,
    // Counters
    chunk_hits: AtomicU64,
    chunk_misses: AtomicU64,
    dir_hits: AtomicU64,
    dir_misses: AtomicU64,
    stat_hits: AtomicU64,
    stat_misses: AtomicU64,
    bytes_served: AtomicU64,
    bytes_fetched_remote: AtomicU64,
}

impl CachedRemoteFs {
    pub fn new(client: Arc<PocketFsClient>, cfg: CacheConfig) -> Arc<Self> {
        let (tx, rx) = mpsc::sync_channel::<PrefetchReq>(64);
        let shared_rx = Arc::new(Mutex::new(rx));

        let fs = Arc::new(Self {
            client,
            stat_cache: Mutex::new(LruCache::new(NonZeroUsize::new(4096).unwrap())),
            dir_cache: Mutex::new(LruCache::new(NonZeroUsize::new(512).unwrap())),
            chunk_cache: Mutex::new(LruCache::new(
                NonZeroUsize::new(cfg.max_cached_chunks.max(1)).unwrap(),
            )),
            cfg,
            inflight: Mutex::new(HashMap::new()),
            last_chunk: Mutex::new(HashMap::new()),
            prefetch_tx: tx,
            chunk_hits: AtomicU64::new(0),
            chunk_misses: AtomicU64::new(0),
            dir_hits: AtomicU64::new(0),
            dir_misses: AtomicU64::new(0),
            stat_hits: AtomicU64::new(0),
            stat_misses: AtomicU64::new(0),
            bytes_served: AtomicU64::new(0),
            bytes_fetched_remote: AtomicU64::new(0),
        });

        // Spawn 2 background prefetch worker threads
        for worker_id in 0..2 {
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
                    let _ = fs.fetch_chunk_if_absent(&req.path, req.chunk_idx);
                });
        }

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
        }
    }

    pub fn normalize_path(path: &str) -> String {
        path.replace('\\', "/").trim_matches('/').to_string()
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
        let now = Instant::now();
        {
            let mut cache = self.stat_cache.lock();
            if let Some(entry) = cache.get(&norm) {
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
                    norm,
                    CachedStat {
                        info: Some(info.clone()),
                        expires_at: Instant::now() + self.cfg.stat_ttl,
                    },
                );
                Ok(info)
            }
            Err(FsError::NotFound) => {
                self.stat_cache.lock().put(
                    norm,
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
        let now = Instant::now();
        {
            let mut cache = self.dir_cache.lock();
            if let Some(entry) = cache.get(&norm) {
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
                let child_path = Self::join_path(&norm, &e.name);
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
            norm,
            CachedDir {
                entries: Arc::clone(&entries),
                expires_at: Instant::now() + self.cfg.dir_ttl,
            },
        );
        Ok(entries)
    }

    fn fetch_chunk_if_absent(&self, norm_path: &str, chunk_idx: u64) -> Result<(), FsError> {
        let key = (norm_path.to_string(), chunk_idx);
        if self.chunk_cache.lock().contains(&key) {
            return Ok(());
        }
        let _ = self.get_or_fetch_chunk(norm_path, chunk_idx, false)?;
        Ok(())
    }

    fn get_or_fetch_chunk(
        &self,
        norm_path: &str,
        chunk_idx: u64,
        count_stats: bool,
    ) -> Result<Arc<Vec<u8>>, FsError> {
        let key = (norm_path.to_string(), chunk_idx);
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
                Err(msg) => Err(FsError::Protocol(msg.clone())),
            };
        }

        if count_stats {
            self.chunk_misses.fetch_add(1, Ordering::Relaxed);
        }

        let offset = chunk_idx * (self.cfg.chunk_size as u64);
        let res = self
            .client
            .read_range(norm_path, offset, self.cfg.chunk_size as u32);

        let result_arc = match res {
            Ok(bytes) => {
                self.bytes_fetched_remote
                    .fetch_add(bytes.len() as u64, Ordering::Relaxed);
                let arc = Arc::new(bytes);
                if !arc.is_empty() {
                    self.chunk_cache.lock().put(key.clone(), Arc::clone(&arc));
                }
                Ok(arc)
            }
            Err(e) => Err(e.to_string()),
        };

        {
            let mut guard = entry.0.lock();
            *guard = Some(result_arc.clone());
            entry.1.notify_all();
        }
        self.inflight.lock().remove(&key);

        match result_arc {
            Ok(data) => Ok(data),
            Err(msg) => Err(FsError::Protocol(msg)),
        }
    }

    fn maybe_prefetch(&self, norm_path: &str, current_chunk: u64, file_len_hint: Option<u64>) {
        if self.cfg.prefetch_chunks == 0 {
            return;
        }
        let should_prefetch = {
            let mut lc = self.last_chunk.lock();
            let prev = lc.insert(norm_path.to_string(), current_chunk);
            match prev {
                Some(p) => current_chunk == p + 1,
                None => current_chunk == 0,
            }
        };

        if !should_prefetch {
            return;
        }

        for delta in 1..=(self.cfg.prefetch_chunks as u64) {
            let next_chunk = current_chunk + delta;
            if let Some(len) = file_len_hint {
                if next_chunk * (self.cfg.chunk_size as u64) >= len {
                    break;
                }
            }
            let key = (norm_path.to_string(), next_chunk);
            if self.chunk_cache.lock().contains(&key) {
                continue;
            }
            if self.inflight.lock().contains_key(&key) {
                continue;
            }
            let _ = self.prefetch_tx.try_send(PrefetchReq {
                path: norm_path.to_string(),
                chunk_idx: next_chunk,
            });
        }
    }

    /// On-demand Offset Range random read backed by LRU chunked read-ahead cache.
    pub fn read_at(&self, path: &str, offset: u64, out: &mut [u8]) -> Result<usize, FsError> {
        if out.is_empty() {
            return Ok(0);
        }
        let norm = Self::normalize_path(path);
        let chunk_sz = self.cfg.chunk_size as u64;
        let file_len_hint = self
            .stat_cache
            .lock()
            .peek(&norm)
            .and_then(|s| s.info.as_ref().map(|i| i.size));

        if let Some(len) = file_len_hint {
            if offset >= len {
                return Ok(0);
            }
        }

        let mut total_copied = 0usize;
        let mut cur_off = offset;
        let mut last_fetched_chunk = None;

        while total_copied < out.len() {
            let chunk_idx = cur_off / chunk_sz;
            let in_chunk_off = (cur_off % chunk_sz) as usize;
            let chunk = self.get_or_fetch_chunk(&norm, chunk_idx, true)?;
            last_fetched_chunk = Some(chunk_idx);

            if in_chunk_off >= chunk.len() {
                break;
            }
            let avail = chunk.len() - in_chunk_off;
            let need = out.len() - total_copied;
            let take = avail.min(need);
            out[total_copied..total_copied + take]
                .copy_from_slice(&chunk[in_chunk_off..in_chunk_off + take]);
            total_copied += take;
            cur_off += take as u64;

            if (chunk.len() as u64) < chunk_sz {
                break; // Hit EOF
            }
        }

        if let Some(c) = last_fetched_chunk {
            self.maybe_prefetch(&norm, c, file_len_hint);
        }

        self.bytes_served
            .fetch_add(total_copied as u64, Ordering::Relaxed);
        Ok(total_copied)
    }

    pub fn write_at(&self, path: &str, offset: u64, data: &[u8]) -> Result<usize, FsError> {
        let norm = Self::normalize_path(path);
        let mut written_total = 0usize;
        let max_slice = 4 * 1024 * 1024;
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

        self.invalidate_chunks_range(&norm, offset, data.len() as u64);
        self.invalidate_meta(&norm);
        Ok(written_total)
    }

    pub fn create(&self, path: &str, is_dir: bool, truncate: bool) -> Result<StatInfo, FsError> {
        let norm = Self::normalize_path(path);
        let info = self.client.create(&norm, is_dir, truncate)?;
        if truncate && !is_dir {
            self.invalidate_all_chunks_for(&norm);
        }
        self.invalidate_meta(&norm);
        Ok(info)
    }

    pub fn truncate(&self, path: &str, size: u64) -> Result<StatInfo, FsError> {
        let norm = Self::normalize_path(path);
        let info = self.client.truncate(&norm, size)?;
        self.invalidate_all_chunks_for(&norm);
        self.invalidate_meta(&norm);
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
        Ok(info)
    }

    pub fn delete(&self, path: &str) -> Result<(), FsError> {
        let norm = Self::normalize_path(path);
        self.client.delete(&norm)?;
        self.invalidate_all_chunks_for(&norm);
        self.invalidate_meta(&norm);
        Ok(())
    }

    pub fn rename(
        &self,
        old_path: &str,
        new_path: &str,
        replace_if_exists: bool,
    ) -> Result<(), FsError> {
        let old_norm = Self::normalize_path(old_path);
        let new_norm = Self::normalize_path(new_path);
        self.client
            .rename(&old_norm, &new_norm, replace_if_exists)?;
        self.invalidate_all_chunks_for(&old_norm);
        self.invalidate_all_chunks_for(&new_norm);
        self.invalidate_meta(&old_norm);
        self.invalidate_meta(&new_norm);
        Ok(())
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
        let parent = Self::parent_path(norm);
        {
            let mut sc = self.stat_cache.lock();
            sc.pop(norm);
        }
        {
            let mut dc = self.dir_cache.lock();
            dc.pop(norm);
            dc.pop(&parent);
        }
    }

    fn invalidate_chunks_range(&self, norm: &str, offset: u64, len: u64) {
        if len == 0 {
            return;
        }
        let chunk_sz = self.cfg.chunk_size as u64;
        let start_chunk = offset / chunk_sz;
        let end_chunk = (offset + len - 1) / chunk_sz;
        let mut cc = self.chunk_cache.lock();
        for idx in start_chunk..=end_chunk {
            cc.pop(&(norm.to_string(), idx));
        }
    }

    fn invalidate_all_chunks_for(&self, norm: &str) {
        let mut cc = self.chunk_cache.lock();
        let keys: Vec<ChunkKey> = cc
            .iter()
            .filter(|((p, _), _)| p == norm)
            .map(|(k, _)| k.clone())
            .collect();
        for k in keys {
            cc.pop(&k);
        }
    }
}
