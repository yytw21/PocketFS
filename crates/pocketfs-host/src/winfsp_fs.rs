use anyhow::{bail, Result};
use parking_lot::Mutex;
use pocketfs_core::adb::AdbDevice;
use pocketfs_core::cache::CachedRemoteFs;
use pocketfs_core::protocol::{DirEntry, FsError, QueryEntry, StatFsInfo, StatInfo};
use std::collections::hash_map::DefaultHasher;
use std::collections::HashMap;
use std::ffi::c_void;
use std::hash::{Hash, Hasher};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use windows_sys::Win32::Foundation::{
    NTSTATUS, STATUS_ACCESS_DENIED, STATUS_DIRECTORY_NOT_EMPTY, STATUS_END_OF_FILE,
    STATUS_FILE_IS_A_DIRECTORY, STATUS_INVALID_PARAMETER, STATUS_NOT_A_DIRECTORY,
    STATUS_OBJECT_NAME_COLLISION, STATUS_OBJECT_NAME_NOT_FOUND, STATUS_SUCCESS,
    STATUS_UNEXPECTED_IO_ERROR,
};
use windows_sys::Win32::Storage::FileSystem::{
    FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_NORMAL, FILE_ATTRIBUTE_READONLY,
};

const UNIX_EPOCH_IN_FILETIME: u64 = 116_444_736_000_000_000;
const FSP_CLEANUP_DELETE: u32 = 0x01;
const FILE_DIRECTORY_FILE: u32 = 0x0000_0001;

#[repr(C)]
#[derive(Default, Clone, Copy)]
pub struct PocketFsFileInfo {
    pub file_attributes: u32,
    pub allocation_size: u64,
    pub file_size: u64,
    pub creation_time: u64,
    pub last_access_time: u64,
    pub last_write_time: u64,
    pub change_time: u64,
    pub index_number: u64,
}

#[repr(C)]
pub struct PocketFsCallbacks {
    pub get_volume_info:
        unsafe extern "C" fn(user_data: *mut c_void, total_size: *mut u64, free_size: *mut u64) -> NTSTATUS,
    pub get_security_by_name: unsafe extern "C" fn(
        user_data: *mut c_void,
        file_name: *const u16,
        out_attrs: *mut u32,
    ) -> NTSTATUS,
    pub open: unsafe extern "C" fn(
        user_data: *mut c_void,
        file_name: *const u16,
        create_options: u32,
        granted_access: u32,
        out_ctx: *mut *mut c_void,
        out_info: *mut PocketFsFileInfo,
    ) -> NTSTATUS,
    pub create: unsafe extern "C" fn(
        user_data: *mut c_void,
        file_name: *const u16,
        create_options: u32,
        granted_access: u32,
        file_attrs: u32,
        out_ctx: *mut *mut c_void,
        out_info: *mut PocketFsFileInfo,
    ) -> NTSTATUS,
    pub overwrite: unsafe extern "C" fn(
        user_data: *mut c_void,
        file_ctx: *mut c_void,
        file_attrs: u32,
        replace_attrs: u8,
        out_info: *mut PocketFsFileInfo,
    ) -> NTSTATUS,
    pub cleanup: unsafe extern "C" fn(
        user_data: *mut c_void,
        file_ctx: *mut c_void,
        file_name: *const u16,
        flags: u32,
    ),
    pub close: unsafe extern "C" fn(user_data: *mut c_void, file_ctx: *mut c_void),
    pub read: unsafe extern "C" fn(
        user_data: *mut c_void,
        file_ctx: *mut c_void,
        buffer: *mut c_void,
        offset: u64,
        length: u32,
        bytes_read: *mut u32,
    ) -> NTSTATUS,
    pub write: unsafe extern "C" fn(
        user_data: *mut c_void,
        file_ctx: *mut c_void,
        buffer: *const c_void,
        offset: u64,
        length: u32,
        write_to_eof: u8,
        constrained_io: u8,
        bytes_written: *mut u32,
        out_info: *mut PocketFsFileInfo,
    ) -> NTSTATUS,
    pub flush: unsafe extern "C" fn(
        user_data: *mut c_void,
        file_ctx: *mut c_void,
        out_info: *mut PocketFsFileInfo,
    ) -> NTSTATUS,
    pub get_file_info: unsafe extern "C" fn(
        user_data: *mut c_void,
        file_ctx: *mut c_void,
        out_info: *mut PocketFsFileInfo,
    ) -> NTSTATUS,
    pub set_basic_info: unsafe extern "C" fn(
        user_data: *mut c_void,
        file_ctx: *mut c_void,
        last_write_time: u64,
        out_info: *mut PocketFsFileInfo,
    ) -> NTSTATUS,
    pub set_file_size: unsafe extern "C" fn(
        user_data: *mut c_void,
        file_ctx: *mut c_void,
        new_size: u64,
        set_alloc_size: u8,
        out_info: *mut PocketFsFileInfo,
    ) -> NTSTATUS,
    pub can_delete: unsafe extern "C" fn(
        user_data: *mut c_void,
        file_ctx: *mut c_void,
        file_name: *const u16,
    ) -> NTSTATUS,
    pub rename: unsafe extern "C" fn(
        user_data: *mut c_void,
        file_ctx: *mut c_void,
        file_name: *const u16,
        new_file_name: *const u16,
        replace_if_exists: u8,
    ) -> NTSTATUS,
    pub read_dir_begin: unsafe extern "C" fn(
        user_data: *mut c_void,
        file_ctx: *mut c_void,
        out_iter: *mut *mut c_void,
    ) -> NTSTATUS,
    pub read_dir_next: unsafe extern "C" fn(
        iter: *mut c_void,
        name_buf: *mut u16,
        name_buf_chars: u32,
        out_info: *mut PocketFsFileInfo,
    ) -> i32,
    pub read_dir_end: unsafe extern "C" fn(iter: *mut c_void),
}

extern "C" {
    fn pocketfs_mount_start(
        drive_point: *const u16,
        volume_label: *const u16,
        user_data: *mut c_void,
        cb: *const PocketFsCallbacks,
        out_handle: *mut *mut c_void,
    ) -> NTSTATUS;
    fn pocketfs_mount_stop(handle: *mut c_void);
}

fn to_wide_z(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

unsafe fn from_wide_ptr(ptr: *const u16) -> String {
    if ptr.is_null() {
        return String::new();
    }
    let mut len = 0usize;
    while *ptr.add(len) != 0 {
        len += 1;
    }
    String::from_utf16_lossy(std::slice::from_raw_parts(ptr, len))
}

fn ms_to_filetime(ms: u64) -> u64 {
    if ms == 0 {
        UNIX_EPOCH_IN_FILETIME
    } else {
        ms.saturating_mul(10_000)
            .saturating_add(UNIX_EPOCH_IN_FILETIME)
    }
}

fn path_index_number(path: &str) -> u64 {
    let mut h = DefaultHasher::new();
    path.hash(&mut h);
    h.finish()
}

fn fs_err_to_nt(e: FsError) -> NTSTATUS {
    match e {
        FsError::NotFound => STATUS_OBJECT_NAME_NOT_FOUND,
        FsError::PermissionDenied => STATUS_ACCESS_DENIED,
        FsError::AlreadyExists => STATUS_OBJECT_NAME_COLLISION,
        FsError::NotADirectory => STATUS_NOT_A_DIRECTORY,
        FsError::IsADirectory => STATUS_FILE_IS_A_DIRECTORY,
        FsError::DirectoryNotEmpty => STATUS_DIRECTORY_NOT_EMPTY,
        FsError::InvalidArgument => STATUS_INVALID_PARAMETER,
        FsError::RemoteIo | FsError::Transport(_) | FsError::Protocol(_) => {
            STATUS_UNEXPECTED_IO_ERROR
        }
    }
}

fn fill_file_info(path: &str, stat: &StatInfo) -> PocketFsFileInfo {
    let mut attrs = if stat.is_dir {
        FILE_ATTRIBUTE_DIRECTORY
    } else {
        FILE_ATTRIBUTE_NORMAL
    };
    if stat.readonly && !stat.is_dir {
        attrs |= FILE_ATTRIBUTE_READONLY;
    }
    let ft = ms_to_filetime(stat.mtime_ms);
    PocketFsFileInfo {
        file_attributes: attrs,
        file_size: if stat.is_dir { 0 } else { stat.size },
        allocation_size: if stat.is_dir {
            0
        } else {
            stat.size.div_ceil(4096) * 4096
        },
        creation_time: ms_to_filetime(stat.ctime_ms),
        last_access_time: ft,
        last_write_time: ft,
        change_time: ft,
        index_number: path_index_number(path),
    }
}

pub struct DeviceMount {
    pub device: AdbDevice,
    pub fs: Arc<CachedRemoteFs>,
}

pub struct PocketFsRouter {
    devices: Vec<DeviceMount>,
    flatten_single: bool,
    virtual_map: Mutex<HashMap<(usize, String), String>>,
    /// Failures from callbacks that cannot return an error to Windows (cleanup).
    recent_errors: Mutex<Vec<String>>,
}

impl PocketFsRouter {
    pub fn new(devices: Vec<DeviceMount>, flatten_single: bool) -> Self {
        Self {
            devices,
            flatten_single,
            virtual_map: Mutex::new(HashMap::new()),
            recent_errors: Mutex::new(Vec::new()),
        }
    }

    pub fn report_error(&self, msg: String) {
        let mut errs = self.recent_errors.lock();
        if errs.len() >= 20 {
            errs.remove(0);
        }
        errs.push(msg);
    }

    /// Drains errors for display in the GUI.
    pub fn take_errors(&self) -> Vec<String> {
        std::mem::take(&mut *self.recent_errors.lock())
    }

    pub fn set_mtime(&self, win_path: &str, mtime_ms: u64) -> Result<StatInfo, FsError> {
        let Some((dev_idx, dev, sub)) = self.resolve_idx(win_path)? else {
            return Err(FsError::PermissionDenied);
        };
        if sub.is_empty() || Self::is_virtual_dir(&sub) {
            return Err(FsError::PermissionDenied);
        }
        let real_sub = self.resolve_real_sub(dev_idx, &sub);
        dev.fs.set_mtime(&real_sub, mtime_ms)
    }

    fn resolve_idx<'a>(&'a self, win_path: &str) -> Result<Option<(usize, &'a DeviceMount, String)>, FsError> {
        let norm = win_path.replace('\\', "/").trim_matches('/').to_string();
        if self.flatten_single && self.devices.len() == 1 {
            return Ok(Some((0, &self.devices[0], norm)));
        }
        if norm.is_empty() {
            return Ok(None);
        }
        let (head, tail) = match norm.split_once('/') {
            Some((h, t)) => (h, t.to_string()),
            None => (norm.as_str(), String::new()),
        };
        for (idx, dev) in self.devices.iter().enumerate() {
            if dev.device.display_name.eq_ignore_ascii_case(head) {
                return Ok(Some((idx, dev, tail)));
            }
        }
        Err(FsError::NotFound)
    }

    fn virtual_query_spec(sub: &str) -> Option<(u8, &'static str)> {
        match sub {
            "@分类/文档" => Some((1, "docs")),
            "@分类/图片" => Some((1, "images")),
            "@分类/视频" => Some((1, "videos")),
            "@分类/音乐" => Some((1, "audio")),
            "@分类/压缩包" => Some((1, "archives")),
            "@分类/安装包" => Some((1, "apks")),
            "@来源/相机" => Some((2, "camera")),
            "@来源/截屏录屏" => Some((2, "screenshots")),
            "@来源/录音机" => Some((2, "recordings")),
            "@来源/QQ" => Some((2, "qq")),
            "@来源/微信" => Some((2, "wechat")),
            "@来源/下载" => Some((2, "downloads")),
            "@最近" => Some((3, "recent")),
            _ => None,
        }
    }

    fn is_virtual_dir(sub: &str) -> bool {
        sub == "@分类" || sub == "@来源" || Self::virtual_query_spec(sub).is_some()
    }

    fn resolve_real_sub(&self, dev_idx: usize, sub: &str) -> String {
        if let Some(real) = self.virtual_map.lock().get(&(dev_idx, sub.to_string())) {
            return real.clone();
        }
        sub.to_string()
    }

    fn query_to_entries(&self, dev_idx: usize, dev: &DeviceMount, folder: &str, kind: u8, arg: &str) -> Result<Vec<DirEntry>, FsError> {
        let items: Vec<QueryEntry> = dev.fs.query(kind, arg)?;
        let mut map = self.virtual_map.lock();
        let mut used_names = std::collections::HashSet::new();
        let mut out = Vec::with_capacity(items.len());
        for it in items {
            let mut vname = it.name.clone();
            if !used_names.insert(vname.to_lowercase()) {
                vname = format!("{}_{}", it.mtime_ms % 10000, it.name);
            }
            let vpath = format!("{folder}/{vname}");
            map.insert((dev_idx, vpath), it.rel_path);
            out.push(DirEntry {
                name: vname,
                is_dir: it.is_dir,
                readonly: it.readonly,
                size: it.size,
                mtime_ms: it.mtime_ms,
            });
        }
        Ok(out)
    }

    pub fn stat(&self, win_path: &str) -> Result<StatInfo, FsError> {
        let Some((dev_idx, dev, sub)) = self.resolve_idx(win_path)? else {
            return Ok(StatInfo {
                exists: true,
                is_dir: true,
                readonly: true,
                size: 0,
                mtime_ms: 0,
                ctime_ms: 0,
            });
        };
        if Self::is_virtual_dir(&sub) {
            return Ok(StatInfo {
                exists: true,
                is_dir: true,
                readonly: true,
                size: 0,
                mtime_ms: 0,
                ctime_ms: 0,
            });
        }
        let real_sub = self.resolve_real_sub(dev_idx, &sub);
        dev.fs.stat(&real_sub)
    }

    pub fn list(&self, win_path: &str) -> Result<Vec<DirEntry>, FsError> {
        let Some((dev_idx, dev, sub)) = self.resolve_idx(win_path)? else {
            return Ok(self
                .devices
                .iter()
                .map(|d| DirEntry {
                    name: d.device.display_name.clone(),
                    is_dir: true,
                    readonly: false,
                    size: 0,
                    mtime_ms: 0,
                })
                .collect());
        };
        if sub == "@分类" {
            return Ok(["文档", "图片", "视频", "音乐", "压缩包", "安装包"]
                .into_iter()
                .map(|n| DirEntry {
                    name: n.to_string(),
                    is_dir: true,
                    readonly: true,
                    size: 0,
                    mtime_ms: 0,
                })
                .collect());
        }
        if sub == "@来源" {
            return Ok(["相机", "截屏录屏", "录音机", "QQ", "微信", "下载"]
                .into_iter()
                .map(|n| DirEntry {
                    name: n.to_string(),
                    is_dir: true,
                    readonly: true,
                    size: 0,
                    mtime_ms: 0,
                })
                .collect());
        }
        if let Some((kind, arg)) = Self::virtual_query_spec(&sub) {
            return self.query_to_entries(dev_idx, dev, &sub, kind, arg);
        }
        let mut entries = dev.fs.list(&sub)?.as_ref().clone();
        if sub.is_empty() {
            for vdir in ["@分类", "@来源", "@最近"] {
                entries.insert(
                    0,
                    DirEntry {
                        name: vdir.to_string(),
                        is_dir: true,
                        readonly: true,
                        size: 0,
                        mtime_ms: 0,
                    },
                );
            }
        }
        Ok(entries)
    }

    pub fn read_at(&self, win_path: &str, offset: u64, buf: &mut [u8]) -> Result<usize, FsError> {
        let Some((dev_idx, dev, sub)) = self.resolve_idx(win_path)? else {
            return Err(FsError::IsADirectory);
        };
        let real_sub = self.resolve_real_sub(dev_idx, &sub);
        dev.fs.read_at(&real_sub, offset, buf)
    }

    pub fn write_at(&self, win_path: &str, offset: u64, data: &[u8]) -> Result<usize, FsError> {
        let Some((dev_idx, dev, sub)) = self.resolve_idx(win_path)? else {
            return Err(FsError::PermissionDenied);
        };
        let real_sub = self.resolve_real_sub(dev_idx, &sub);
        dev.fs.write_at(&real_sub, offset, data)
    }

    pub fn create(&self, win_path: &str, is_dir: bool, truncate: bool) -> Result<StatInfo, FsError> {
        let Some((_, dev, sub)) = self.resolve_idx(win_path)? else {
            return Err(FsError::PermissionDenied);
        };
        if sub.is_empty() || sub.starts_with('@') {
            return Err(FsError::PermissionDenied);
        }
        dev.fs.create(&sub, is_dir, truncate)
    }

    pub fn truncate(&self, win_path: &str, size: u64) -> Result<StatInfo, FsError> {
        let Some((dev_idx, dev, sub)) = self.resolve_idx(win_path)? else {
            return Err(FsError::PermissionDenied);
        };
        let real_sub = self.resolve_real_sub(dev_idx, &sub);
        dev.fs.truncate(&real_sub, size)
    }

    pub fn flush(&self, win_path: &str) -> Result<(), FsError> {
        let Some((dev_idx, dev, sub)) = self.resolve_idx(win_path)? else {
            return Ok(());
        };
        if sub.is_empty() || Self::is_virtual_dir(&sub) {
            return Ok(());
        }
        let real_sub = self.resolve_real_sub(dev_idx, &sub);
        dev.fs.flush(&real_sub)
    }

    pub fn commit_close(&self, win_path: &str) -> Result<StatInfo, FsError> {
        let Some((dev_idx, dev, sub)) = self.resolve_idx(win_path)? else {
            return Err(FsError::PermissionDenied);
        };
        let real_sub = self.resolve_real_sub(dev_idx, &sub);
        dev.fs.commit_close(&real_sub)
    }

    pub fn delete(&self, win_path: &str) -> Result<(), FsError> {
        let Some((dev_idx, dev, sub)) = self.resolve_idx(win_path)? else {
            return Err(FsError::PermissionDenied);
        };
        if sub.is_empty() || Self::is_virtual_dir(&sub) {
            return Err(FsError::PermissionDenied);
        }
        let real_sub = self.resolve_real_sub(dev_idx, &sub);
        dev.fs.delete(&real_sub)
    }

    pub fn rename(
        &self,
        old_win_path: &str,
        new_win_path: &str,
        replace_if_exists: bool,
    ) -> Result<(), FsError> {
        let Some((idx1, dev1, sub1)) = self.resolve_idx(old_win_path)? else {
            return Err(FsError::PermissionDenied);
        };
        let Some((idx2, _, sub2)) = self.resolve_idx(new_win_path)? else {
            return Err(FsError::PermissionDenied);
        };
        if idx1 != idx2 || sub1.is_empty() || sub2.is_empty() {
            return Err(FsError::PermissionDenied);
        }
        let real1 = self.resolve_real_sub(idx1, &sub1);
        dev1.fs.rename(&real1, &sub2, replace_if_exists)
    }

    pub fn statfs_total(&self) -> StatFsInfo {
        let mut total = 0u64;
        let mut free = 0u64;
        let mut avail = 0u64;
        for d in &self.devices {
            if let Ok(s) = d.fs.statfs() {
                total = total.saturating_add(s.total_bytes);
                free = free.saturating_add(s.free_bytes);
                avail = avail.saturating_add(s.avail_bytes);
            }
        }
        if total == 0 {
            total = 128 * 1024 * 1024 * 1024;
            free = 64 * 1024 * 1024 * 1024;
            avail = free;
        }
        StatFsInfo {
            total_bytes: total,
            free_bytes: free,
            avail_bytes: avail,
        }
    }
}

struct HandleCtx {
    path: String,
    is_dir: bool,
    was_written: AtomicBool,
}

struct DirIter {
    items: Vec<(String, PocketFsFileInfo)>,
    idx: usize,
}

unsafe extern "C" fn cb_get_volume_info(
    user_data: *mut c_void,
    total_size: *mut u64,
    free_size: *mut u64,
) -> NTSTATUS {
    let router = &*(user_data as *const PocketFsRouter);
    let info = router.statfs_total();
    *total_size = info.total_bytes;
    *free_size = info.avail_bytes;
    STATUS_SUCCESS
}

unsafe extern "C" fn cb_get_security_by_name(
    user_data: *mut c_void,
    file_name: *const u16,
    out_attrs: *mut u32,
) -> NTSTATUS {
    let router = &*(user_data as *const PocketFsRouter);
    let path = from_wide_ptr(file_name);
    match router.stat(&path) {
        Ok(stat) => {
            let mut attrs = if stat.is_dir {
                FILE_ATTRIBUTE_DIRECTORY
            } else {
                FILE_ATTRIBUTE_NORMAL
            };
            if stat.readonly && !stat.is_dir {
                attrs |= FILE_ATTRIBUTE_READONLY;
            }
            *out_attrs = attrs;
            STATUS_SUCCESS
        }
        Err(e) => fs_err_to_nt(e),
    }
}

unsafe extern "C" fn cb_open(
    user_data: *mut c_void,
    file_name: *const u16,
    _create_options: u32,
    _granted_access: u32,
    out_ctx: *mut *mut c_void,
    out_info: *mut PocketFsFileInfo,
) -> NTSTATUS {
    let router = &*(user_data as *const PocketFsRouter);
    let path = from_wide_ptr(file_name);
    match router.stat(&path) {
        Ok(stat) => {
            *out_info = fill_file_info(&path, &stat);
            let ctx = Box::new(HandleCtx {
                path,
                is_dir: stat.is_dir,
                was_written: AtomicBool::new(false),
            });
            *out_ctx = Box::into_raw(ctx) as *mut c_void;
            STATUS_SUCCESS
        }
        Err(e) => fs_err_to_nt(e),
    }
}

unsafe extern "C" fn cb_create(
    user_data: *mut c_void,
    file_name: *const u16,
    create_options: u32,
    _granted_access: u32,
    _file_attrs: u32,
    out_ctx: *mut *mut c_void,
    out_info: *mut PocketFsFileInfo,
) -> NTSTATUS {
    let router = &*(user_data as *const PocketFsRouter);
    let path = from_wide_ptr(file_name);
    let is_dir = (create_options & FILE_DIRECTORY_FILE) != 0;
    match router.create(&path, is_dir, false) {
        Ok(stat) => {
            *out_info = fill_file_info(&path, &stat);
            let ctx = Box::new(HandleCtx {
                path,
                is_dir: stat.is_dir,
                was_written: AtomicBool::new(false),
            });
            *out_ctx = Box::into_raw(ctx) as *mut c_void;
            STATUS_SUCCESS
        }
        Err(e) => fs_err_to_nt(e),
    }
}

unsafe extern "C" fn cb_overwrite(
    user_data: *mut c_void,
    file_ctx: *mut c_void,
    _file_attrs: u32,
    _replace_attrs: u8,
    out_info: *mut PocketFsFileInfo,
) -> NTSTATUS {
    let router = &*(user_data as *const PocketFsRouter);
    let ctx = &*(file_ctx as *const HandleCtx);
    match router.truncate(&ctx.path, 0) {
        Ok(stat) => {
            ctx.was_written.store(true, Ordering::Relaxed);
            *out_info = fill_file_info(&ctx.path, &stat);
            STATUS_SUCCESS
        }
        Err(e) => fs_err_to_nt(e),
    }
}

unsafe extern "C" fn cb_cleanup(
    user_data: *mut c_void,
    file_ctx: *mut c_void,
    _file_name: *const u16,
    flags: u32,
) {
    let router = &*(user_data as *const PocketFsRouter);
    let ctx = &*(file_ctx as *const HandleCtx);
    // Cleanup cannot report failure to Windows, so failures are retried once and logged
    // loudly instead of being silently dropped.
    if (flags & FSP_CLEANUP_DELETE) != 0 {
        if let Err(e) = router.delete(&ctx.path) {
            tracing::error!("delete of {} failed on phone: {e}", ctx.path);
            router.report_error(format!("删除失败: {} ({e})", ctx.path));
        }
    } else if !ctx.is_dir && ctx.was_written.swap(false, Ordering::SeqCst) {
        let res = router
            .commit_close(&ctx.path)
            .or_else(|_| router.commit_close(&ctx.path));
        if let Err(e) = res {
            tracing::error!("commit of {} failed on phone: {e}", ctx.path);
            router.report_error(format!("保存失败: {} ({e})", ctx.path));
        }
    }
}

unsafe extern "C" fn cb_close(_user_data: *mut c_void, file_ctx: *mut c_void) {
    if !file_ctx.is_null() {
        drop(Box::from_raw(file_ctx as *mut HandleCtx));
    }
}

unsafe extern "C" fn cb_read(
    user_data: *mut c_void,
    file_ctx: *mut c_void,
    buffer: *mut c_void,
    offset: u64,
    length: u32,
    bytes_read: *mut u32,
) -> NTSTATUS {
    let router = &*(user_data as *const PocketFsRouter);
    let ctx = &*(file_ctx as *const HandleCtx);
    if ctx.is_dir {
        return STATUS_FILE_IS_A_DIRECTORY;
    }
    let slice = std::slice::from_raw_parts_mut(buffer as *mut u8, length as usize);
    match router.read_at(&ctx.path, offset, slice) {
        Ok(0) if length > 0 => {
            *bytes_read = 0;
            STATUS_END_OF_FILE
        }
        Ok(n) => {
            *bytes_read = n as u32;
            STATUS_SUCCESS
        }
        Err(e) => fs_err_to_nt(e),
    }
}

unsafe extern "C" fn cb_write(
    user_data: *mut c_void,
    file_ctx: *mut c_void,
    buffer: *const c_void,
    offset: u64,
    length: u32,
    write_to_eof: u8,
    constrained_io: u8,
    bytes_written: *mut u32,
    out_info: *mut PocketFsFileInfo,
) -> NTSTATUS {
    let router = &*(user_data as *const PocketFsRouter);
    let ctx = &*(file_ctx as *const HandleCtx);
    if ctx.is_dir {
        return STATUS_FILE_IS_A_DIRECTORY;
    }
    let mut target_off = offset;
    let mut slice = std::slice::from_raw_parts(buffer as *const u8, length as usize);
    if write_to_eof != 0 || constrained_io != 0 {
        let st = match router.stat(&ctx.path) {
            Ok(s) => s,
            Err(e) => return fs_err_to_nt(e),
        };
        if write_to_eof != 0 {
            target_off = st.size;
        } else if constrained_io != 0 {
            if offset >= st.size {
                *bytes_written = 0;
                *out_info = fill_file_info(&ctx.path, &st);
                return STATUS_SUCCESS;
            }
            let max_len = (st.size - offset) as usize;
            if slice.len() > max_len {
                slice = &slice[..max_len];
            }
        }
    }
    match router.write_at(&ctx.path, target_off, slice) {
        Ok(n) => {
            if n > 0 {
                ctx.was_written.store(true, Ordering::Relaxed);
            }
            *bytes_written = n as u32;
            if let Ok(st) = router.stat(&ctx.path) {
                *out_info = fill_file_info(&ctx.path, &st);
            }
            STATUS_SUCCESS
        }
        Err(e) => fs_err_to_nt(e),
    }
}

unsafe extern "C" fn cb_flush(
    user_data: *mut c_void,
    file_ctx: *mut c_void,
    out_info: *mut PocketFsFileInfo,
) -> NTSTATUS {
    if !file_ctx.is_null() {
        let router = &*(user_data as *const PocketFsRouter);
        let ctx = &*(file_ctx as *const HandleCtx);
        if !ctx.is_dir && ctx.was_written.load(Ordering::Relaxed) {
            let _ = router.flush(&ctx.path);
        }
        if let Ok(st) = router.stat(&ctx.path) {
            *out_info = fill_file_info(&ctx.path, &st);
        }
    }
    STATUS_SUCCESS
}

unsafe extern "C" fn cb_get_file_info(
    user_data: *mut c_void,
    file_ctx: *mut c_void,
    out_info: *mut PocketFsFileInfo,
) -> NTSTATUS {
    let router = &*(user_data as *const PocketFsRouter);
    let ctx = &*(file_ctx as *const HandleCtx);
    match router.stat(&ctx.path) {
        Ok(st) => {
            *out_info = fill_file_info(&ctx.path, &st);
            STATUS_SUCCESS
        }
        Err(e) => fs_err_to_nt(e),
    }
}

/// Applies the Windows LastWriteTime to the phone file, so copies keep their original
/// "modified" date instead of becoming the copy time.
unsafe extern "C" fn cb_set_basic_info(
    user_data: *mut c_void,
    file_ctx: *mut c_void,
    last_write_time: u64,
    out_info: *mut PocketFsFileInfo,
) -> NTSTATUS {
    let router = &*(user_data as *const PocketFsRouter);
    let ctx = &*(file_ctx as *const HandleCtx);
    if last_write_time > UNIX_EPOCH_IN_FILETIME && last_write_time != u64::MAX {
        let ms = (last_write_time - UNIX_EPOCH_IN_FILETIME) / 10_000;
        match router.set_mtime(&ctx.path, ms) {
            Ok(st) => {
                *out_info = fill_file_info(&ctx.path, &st);
                return STATUS_SUCCESS;
            }
            Err(e) => tracing::warn!("set mtime failed for {}: {e}", ctx.path),
        }
    }
    cb_get_file_info(user_data, file_ctx, out_info)
}

unsafe extern "C" fn cb_set_file_size(
    user_data: *mut c_void,
    file_ctx: *mut c_void,
    new_size: u64,
    set_alloc_size: u8,
    out_info: *mut PocketFsFileInfo,
) -> NTSTATUS {
    let router = &*(user_data as *const PocketFsRouter);
    let ctx = &*(file_ctx as *const HandleCtx);
    let res = if set_alloc_size != 0 {
        router.stat(&ctx.path)
    } else {
        router.truncate(&ctx.path, new_size)
    };
    match res {
        Ok(st) => {
            *out_info = fill_file_info(&ctx.path, &st);
            STATUS_SUCCESS
        }
        Err(e) => fs_err_to_nt(e),
    }
}

unsafe extern "C" fn cb_can_delete(
    user_data: *mut c_void,
    file_ctx: *mut c_void,
    _file_name: *const u16,
) -> NTSTATUS {
    let router = &*(user_data as *const PocketFsRouter);
    let ctx = &*(file_ctx as *const HandleCtx);
    if ctx.is_dir {
        match router.list(&ctx.path) {
            Ok(entries) if !entries.is_empty() => return STATUS_DIRECTORY_NOT_EMPTY,
            Err(e) => return fs_err_to_nt(e),
            _ => {}
        }
    }
    STATUS_SUCCESS
}

unsafe extern "C" fn cb_rename(
    user_data: *mut c_void,
    _file_ctx: *mut c_void,
    file_name: *const u16,
    new_file_name: *const u16,
    replace_if_exists: u8,
) -> NTSTATUS {
    let router = &*(user_data as *const PocketFsRouter);
    let old_p = from_wide_ptr(file_name);
    let new_p = from_wide_ptr(new_file_name);
    match router.rename(&old_p, &new_p, replace_if_exists != 0) {
        Ok(()) => STATUS_SUCCESS,
        Err(e) => fs_err_to_nt(e),
    }
}

unsafe extern "C" fn cb_read_dir_begin(
    user_data: *mut c_void,
    file_ctx: *mut c_void,
    out_iter: *mut *mut c_void,
) -> NTSTATUS {
    let router = &*(user_data as *const PocketFsRouter);
    let ctx = &*(file_ctx as *const HandleCtx);
    if !ctx.is_dir {
        return STATUS_NOT_A_DIRECTORY;
    }
    let entries = match router.list(&ctx.path) {
        Ok(e) => e,
        Err(e) => return fs_err_to_nt(e),
    };
    let mut items = Vec::with_capacity(entries.len() + 2);
    if ctx.path != "\\" && ctx.path != "/" && !ctx.path.is_empty() {
        let dot_info = PocketFsFileInfo {
            file_attributes: FILE_ATTRIBUTE_DIRECTORY,
            ..Default::default()
        };
        items.push((".".to_string(), dot_info));
        items.push(("..".to_string(), dot_info));
    }
    for e in entries {
        let st = StatInfo {
            exists: true,
            is_dir: e.is_dir,
            readonly: e.readonly,
            size: e.size,
            mtime_ms: e.mtime_ms,
            ctime_ms: e.mtime_ms,
        };
        let full = if ctx.path.ends_with('\\') || ctx.path.ends_with('/') {
            format!("{}{}", ctx.path, e.name)
        } else {
            format!("{}/{}", ctx.path, e.name)
        };
        items.push((e.name, fill_file_info(&full, &st)));
    }
    let iter = Box::new(DirIter { items, idx: 0 });
    *out_iter = Box::into_raw(iter) as *mut c_void;
    STATUS_SUCCESS
}

unsafe extern "C" fn cb_read_dir_next(
    iter: *mut c_void,
    name_buf: *mut u16,
    name_buf_chars: u32,
    out_info: *mut PocketFsFileInfo,
) -> i32 {
    let it = &mut *(iter as *mut DirIter);
    while it.idx < it.items.len() {
        let (ref name, info) = it.items[it.idx];
        it.idx += 1;
        let wide: Vec<u16> = name.encode_utf16().collect();
        if wide.len() + 1 > name_buf_chars as usize {
            continue;
        }
        std::ptr::copy_nonoverlapping(wide.as_ptr(), name_buf, wide.len());
        *name_buf.add(wide.len()) = 0;
        *out_info = info;
        return 1;
    }
    0
}

unsafe extern "C" fn cb_read_dir_end(iter: *mut c_void) {
    if !iter.is_null() {
        drop(Box::from_raw(iter as *mut DirIter));
    }
}

pub struct WinFspMountHandle {
    handle: *mut c_void,
    _router: Arc<PocketFsRouter>,
}

unsafe impl Send for WinFspMountHandle {}
unsafe impl Sync for WinFspMountHandle {}

/// Loads winfsp-x64.dll from the WinFsp install folder (the DLL is delay-loaded, see
/// build.rs). Must succeed before any WinFsp function is called: a delay-load failure
/// would otherwise crash the process.
pub fn load_winfsp() -> Result<()> {
    use std::sync::OnceLock;
    use windows_sys::Win32::System::LibraryLoader::LoadLibraryW;
    use windows_sys::Win32::System::Registry::{
        RegGetValueW, HKEY_LOCAL_MACHINE, RRF_RT_REG_SZ, RRF_SUBKEY_WOW6432KEY,
    };

    static LOADED: OnceLock<std::result::Result<(), String>> = OnceLock::new();
    let r = LOADED.get_or_init(|| unsafe {
        let mut buf = vec![0u16; 1024];
        let mut len = (buf.len() * 2) as u32;
        let key = to_wide_z("SOFTWARE\\WinFsp");
        let name = to_wide_z("InstallDir");
        let rc = RegGetValueW(
            HKEY_LOCAL_MACHINE,
            key.as_ptr(),
            name.as_ptr(),
            RRF_RT_REG_SZ | RRF_SUBKEY_WOW6432KEY,
            std::ptr::null_mut(),
            buf.as_mut_ptr().cast(),
            &mut len,
        );
        if rc != 0 {
            return Err("未安装 WinFsp。请安装 PocketFS 安装包（已附带 WinFsp），\
                        或从 https://winfsp.dev/rel/ 安装 WinFsp 后重试"
                .to_string());
        }
        let dir = String::from_utf16_lossy(&buf[..(len as usize / 2)]);
        let dir = dir.trim_end_matches('\0');
        let dll = std::path::Path::new(dir).join("bin").join("winfsp-x64.dll");
        let wide = to_wide_z(&dll.to_string_lossy());
        if LoadLibraryW(wide.as_ptr()).is_null() {
            return Err(format!(
                "WinFsp 安装不完整：无法加载 {}。请重新安装 WinFsp",
                dll.display()
            ));
        }
        Ok(())
    });
    r.clone().map_err(|e| anyhow::anyhow!(e))
}

impl WinFspMountHandle {
    pub fn start(drive: &str, volume_label: &str, router: Arc<PocketFsRouter>) -> Result<Self> {
        load_winfsp()?;
        let drive_w = to_wide_z(drive);
        let label_w = to_wide_z(volume_label);
        let cb = PocketFsCallbacks {
            get_volume_info: cb_get_volume_info,
            get_security_by_name: cb_get_security_by_name,
            open: cb_open,
            create: cb_create,
            overwrite: cb_overwrite,
            cleanup: cb_cleanup,
            close: cb_close,
            read: cb_read,
            write: cb_write,
            flush: cb_flush,
            get_file_info: cb_get_file_info,
            set_basic_info: cb_set_basic_info,
            set_file_size: cb_set_file_size,
            can_delete: cb_can_delete,
            rename: cb_rename,
            read_dir_begin: cb_read_dir_begin,
            read_dir_next: cb_read_dir_next,
            read_dir_end: cb_read_dir_end,
        };
        let mut handle: *mut c_void = std::ptr::null_mut();
        let user_data = Arc::as_ptr(&router) as *mut c_void;
        let st = unsafe {
            pocketfs_mount_start(
                drive_w.as_ptr(),
                label_w.as_ptr(),
                user_data,
                &cb,
                &mut handle,
            )
        };
        if st < 0 {
            bail!("WinFsp mount failed with NTSTATUS 0x{:08X}", st as u32);
        }
        Ok(Self {
            handle,
            _router: router,
        })
    }
}

impl Drop for WinFspMountHandle {
    fn drop(&mut self) {
        if !self.handle.is_null() {
            unsafe { pocketfs_mount_stop(self.handle) };
            self.handle = std::ptr::null_mut();
        }
    }
}
