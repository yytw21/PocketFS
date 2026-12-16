use crate::client::PocketFsClient;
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

/// (path, file version, chunk index). The version folds in the file size, mtime and a
/// local mutation generation, so a changed file never hits chunks of its old content.
type ChunkKey = (String, u64, u64);
type InflightEntry = Arc<(Mutex<Option<Result<Arc<Vec<u8>>, FsError>>>, Condvar)>;

struct PrefetchReq {
    path: String,
    version: u64,
    chunk_idx: u64,
}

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
            last_chunk: Mutex::new(LruCache::new(NonZeroUsize::new(256).unwrap())),
            generations: Mutex::new(HashMap::new()),
            gen_counter: AtomicU64::new(1),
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
                    let _ = fs.fetch_chunk_if_absent(&req.path, req.version, req.chunk_idx);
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

    fn file_version(&self, norm: &str, st: &StatInfo) -> u64 {
        use std::hash::{Hash, Hasher};
        let gen = self.generations.lock().get(norm).copied().unwrap_or(0);
        let mut h = std::collections::hash_map::DefaultHasher::new();
        (gen, st.size, st.mtime_ms).hash(&mut h);
        h.finish()
    }

    fn bump_generation(&self, norm: &str) {
        let g = self.gen_counter.fetch_add(1, Ordering::Relaxed);
        self.generations.lock().insert(norm.to_string(), g);
    }

    fn fetch_chunk_if_absent(&self, norm_path: &str, version: u64, chunk_idx: u64) -> Result<(), FsError> {
        let key = (norm_path.to_string(), version, chunk_idx);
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
        let key = (norm_path.to_string(), version, chunk_idx);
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
                    .peek(norm_path)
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
            let prev = lc.put(norm_path.to_string(), current_chunk);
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
            if next_chunk * (self.cfg.chunk_size as u64) >= file_len {
                break;
            }
            let key = (norm_path.to_string(), version, next_chunk);
            if self.chunk_cache.lock().contains(&key) || self.inflight.lock().contains_key(&key) {
                continue;
            }
            let _ = self.prefetch_tx.try_send(PrefetchReq {
                path: norm_path.to_string(),
                version,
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
        {
            let mut sc = self.stat_cache.lock();
            let mut drop_entry = true;
            if let Some(entry) = sc.get_mut(norm) {
                if let Some(info) = entry.info.as_mut() {
                    info.size = info.size.max(end_off);
                    info.mtime_ms = now_ms();
                    drop_entry = false;
                }
            }
            if drop_entry {
                sc.pop(norm);
            }
        }
        self.dir_cache.lock().pop(&Self::parent_path(norm));
    }

    fn store_stat(&self, norm: &str, info: &StatInfo) {
        self.stat_cache.lock().put(
            norm.to_string(),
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
        let parent = Self::parent_path(norm);
        self.stat_cache.lock().pop(norm);
        let mut dc = self.dir_cache.lock();
        dc.pop(norm);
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
            .filter(|((p, _, _), _)| p == norm)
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
}
