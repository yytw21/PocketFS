#![cfg(windows)]

use serde::Deserialize;
use std::ffi::c_void;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicU32, Ordering};
use windows_sys::core::{GUID, HRESULT, PWSTR};
use windows_sys::Win32::Foundation::{BOOL, CLASS_E_CLASSNOTAVAILABLE, E_FAIL, E_INVALIDARG, E_NOINTERFACE, E_POINTER, FALSE, S_FALSE, S_OK};
use windows_sys::Win32::System::Com::{CoTaskMemAlloc, CoTaskMemFree};
use windows_sys::Win32::System::LibraryLoader::GetModuleFileNameW;
use windows_sys::Win32::System::Threading::CREATE_NO_WINDOW;

static DLL_REF_COUNT: AtomicU32 = AtomicU32::new(0);
static mut HMODULE_SELF: *mut c_void = std::ptr::null_mut();

// {8E6D7E14-9D3B-4A6A-B2E1-6D4E5F9A2C11}
const CLSID_POCKETFS_SEND: GUID = GUID {
    data1: 0x8E6D7E14,
    data2: 0x9D3B,
    data3: 0x4A6A,
    data4: [0xB2, 0xE1, 0x6D, 0x4E, 0x5F, 0x9A, 0x2C, 0x11],
};

// {00000000-0000-0000-C000-000000000046}
const IID_IUNKNOWN: GUID = GUID {
    data1: 0x00000000,
    data2: 0x0000,
    data3: 0x0000,
    data4: [0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46],
};

// {00000001-0000-0000-C000-000000000046}
const IID_ICLASSFACTORY: GUID = GUID {
    data1: 0x00000001,
    data2: 0x0000,
    data3: 0x0000,
    data4: [0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46],
};

// {A08CE4D0-FA25-44AB-B57C-C7B1C323E0B9}
const IID_IEXPLORERCOMMAND: GUID = GUID {
    data1: 0xA08CE4D0,
    data2: 0xFA25,
    data3: 0x44AB,
    data4: [0xB5, 0x7C, 0xC7, 0xB1, 0xC3, 0x23, 0xE0, 0xB9],
};

// {A88826F8-186F-4987-AADE-EA0CEF8FBFE8}
const IID_IENUMEXPLORERCOMMAND: GUID = GUID {
    data1: 0xA88826F8,
    data2: 0x186F,
    data3: 0x4987,
    data4: [0xAA, 0xDE, 0xEA, 0x0C, 0xEF, 0x8F, 0xBF, 0xE8],
};

const ECF_HASSUBCOMMANDS: u32 = 0x0000_0001;
const ECS_ENABLED: u32 = 0;
const ECS_DISABLED: u32 = 1;
const SIGDN_FILESYSPATH: i32 = 0x80058000u32 as i32;

fn guid_eq(a: &GUID, b: &GUID) -> bool {
    a.data1 == b.data1 && a.data2 == b.data2 && a.data3 == b.data3 && a.data4 == b.data4
}

fn alloc_co_wstr(s: &str) -> PWSTR {
    let wide: Vec<u16> = s.encode_utf16().chain(std::iter::once(0)).collect();
    let bytes = wide.len() * 2;
    let ptr = unsafe { CoTaskMemAlloc(bytes) } as *mut u16;
    if !ptr.is_null() {
        unsafe { std::ptr::copy_nonoverlapping(wide.as_ptr(), ptr, wide.len()) };
    }
    ptr
}

#[derive(Debug, Default, Deserialize)]
struct ContextDevices {
    #[serde(default)]
    exe: String,
    #[serde(default)]
    icon: String,
    #[serde(default)]
    devices: Vec<String>,
}

fn self_dir() -> Option<PathBuf> {
    let mut buf = [0u16; 1024];
    let len = unsafe { GetModuleFileNameW(HMODULE_SELF, buf.as_mut_ptr(), buf.len() as u32) };
    if len == 0 {
        return None;
    }
    let s = String::from_utf16_lossy(&buf[..len as usize]);
    PathBuf::from(s).parent().map(|p| p.to_path_buf())
}

fn load_context_devices() -> ContextDevices {
    let mut cfg = std::env::var_os("APPDATA")
        .map(PathBuf::from)
        .map(|d| d.join("EdgeLink").join("context_devices.json"))
        .and_then(|p| std::fs::read_to_string(p).ok())
        .and_then(|txt| serde_json::from_str::<ContextDevices>(&txt).ok())
        .unwrap_or_default();

    if cfg.exe.is_empty() {
        if let Some(dir) = self_dir() {
            let gui = dir.join("pocketfs-gui.exe");
            if gui.exists() {
                cfg.exe = gui.to_string_lossy().to_string();
            }
            let ico = dir.join("pocketfs.ico");
            if cfg.icon.is_empty() && ico.exists() {
                cfg.icon = format!("{},0", ico.to_string_lossy());
            }
        }
    }
    if cfg.icon.is_empty() && !cfg.exe.is_empty() {
        cfg.icon = format!("{},0", cfg.exe);
    }
    cfg
}

unsafe fn extract_shell_paths(psi_item_array: *mut c_void) -> Vec<String> {
    if psi_item_array.is_null() {
        return Vec::new();
    }
    let vtbl = *(psi_item_array as *const *const *const c_void);
    let get_count: unsafe extern "system" fn(*mut c_void, *mut u32) -> HRESULT =
        std::mem::transmute(*vtbl.add(7));
    let get_item_at: unsafe extern "system" fn(*mut c_void, u32, *mut *mut c_void) -> HRESULT =
        std::mem::transmute(*vtbl.add(8));

    let mut count: u32 = 0;
    if get_count(psi_item_array, &mut count) != S_OK {
        return Vec::new();
    }
    let mut out = Vec::new();
    for i in 0..count {
        let mut item: *mut c_void = std::ptr::null_mut();
        if get_item_at(psi_item_array, i, &mut item) == S_OK && !item.is_null() {
            let item_vtbl = *(item as *const *const *const c_void);
            let get_display_name: unsafe extern "system" fn(*mut c_void, i32, *mut PWSTR) -> HRESULT =
                std::mem::transmute(*item_vtbl.add(5));
            let release: unsafe extern "system" fn(*mut c_void) -> u32 =
                std::mem::transmute(*item_vtbl.add(2));

            let mut wpath: PWSTR = std::ptr::null_mut();
            if get_display_name(item, SIGDN_FILESYSPATH, &mut wpath) == S_OK && !wpath.is_null() {
                let mut len = 0usize;
                while *wpath.add(len) != 0 {
                    len += 1;
                }
                let s = String::from_utf16_lossy(std::slice::from_raw_parts(wpath, len));
                CoTaskMemFree(wpath as *const c_void);
                if !s.is_empty() {
                    out.push(s);
                }
            }
            release(item);
        }
    }
    out
}

fn launch_send(exe: &str, device: &str, paths: &[String]) -> HRESULT {
    if exe.is_empty() || paths.is_empty() {
        return E_FAIL;
    }
    use std::os::windows::process::CommandExt;
    let mut cmd = Command::new(exe);
    cmd.arg("--send-to").arg(device);
    for p in paths {
        cmd.arg(p);
    }
    cmd.creation_flags(CREATE_NO_WINDOW);
    match cmd.spawn() {
        Ok(_) => S_OK,
        Err(_) => E_FAIL,
    }
}

// ============================================================================
// IExplorerCommand vtable + implementations
// ============================================================================

#[repr(C)]
struct ExplorerCommandVtbl {
    query_interface: unsafe extern "system" fn(*mut c_void, *const GUID, *mut *mut c_void) -> HRESULT,
    add_ref: unsafe extern "system" fn(*mut c_void) -> u32,
    release: unsafe extern "system" fn(*mut c_void) -> u32,
    get_title: unsafe extern "system" fn(*mut c_void, *mut c_void, *mut PWSTR) -> HRESULT,
    get_icon: unsafe extern "system" fn(*mut c_void, *mut c_void, *mut PWSTR) -> HRESULT,
    get_tooltip: unsafe extern "system" fn(*mut c_void, *mut c_void, *mut PWSTR) -> HRESULT,
    get_canonical_name: unsafe extern "system" fn(*mut c_void, *mut GUID) -> HRESULT,
    get_state: unsafe extern "system" fn(*mut c_void, *mut c_void, BOOL, *mut u32) -> HRESULT,
    invoke: unsafe extern "system" fn(*mut c_void, *mut c_void, *mut c_void) -> HRESULT,
    get_flags: unsafe extern "system" fn(*mut c_void, *mut u32) -> HRESULT,
    enum_sub_commands: unsafe extern "system" fn(*mut c_void, *mut *mut c_void) -> HRESULT,
}

#[repr(C)]
struct SendCommand {
    vtbl: *const ExplorerCommandVtbl,
    ref_count: AtomicU32,
    // None => root menu; Some(dev) => specific device submenu entry
    fixed_device: Option<String>,
}

static SEND_COMMAND_VTBL: ExplorerCommandVtbl = ExplorerCommandVtbl {
    query_interface: send_query_interface,
    add_ref: send_add_ref,
    release: send_release,
    get_title: send_get_title,
    get_icon: send_get_icon,
    get_tooltip: send_get_tooltip,
    get_canonical_name: send_get_canonical_name,
    get_state: send_get_state,
    invoke: send_invoke,
    get_flags: send_get_flags,
    enum_sub_commands: send_enum_sub_commands,
};

impl SendCommand {
    fn new(fixed_device: Option<String>) -> *mut c_void {
        DLL_REF_COUNT.fetch_add(1, Ordering::SeqCst);
        let obj = Box::new(Self {
            vtbl: &SEND_COMMAND_VTBL,
            ref_count: AtomicU32::new(1),
            fixed_device,
        });
        Box::into_raw(obj) as *mut c_void
    }
}

unsafe extern "system" fn send_query_interface(
    this: *mut c_void,
    riid: *const GUID,
    ppv: *mut *mut c_void,
) -> HRESULT {
    if ppv.is_null() || riid.is_null() {
        return E_POINTER;
    }
    let iid = &*riid;
    if guid_eq(iid, &IID_IUNKNOWN) || guid_eq(iid, &IID_IEXPLORERCOMMAND) {
        *ppv = this;
        send_add_ref(this);
        S_OK
    } else {
        *ppv = std::ptr::null_mut();
        E_NOINTERFACE
    }
}

unsafe extern "system" fn send_add_ref(this: *mut c_void) -> u32 {
    let me = &*(this as *const SendCommand);
    me.ref_count.fetch_add(1, Ordering::SeqCst) + 1
}

unsafe extern "system" fn send_release(this: *mut c_void) -> u32 {
    let me = &*(this as *const SendCommand);
    let prev = me.ref_count.fetch_sub(1, Ordering::SeqCst);
    if prev == 1 {
        drop(Box::from_raw(this as *mut SendCommand));
        DLL_REF_COUNT.fetch_sub(1, Ordering::SeqCst);
        0
    } else {
        prev - 1
    }
}

unsafe extern "system" fn send_get_title(
    this: *mut c_void,
    _psi: *mut c_void,
    ppsz_name: *mut PWSTR,
) -> HRESULT {
    if ppsz_name.is_null() {
        return E_POINTER;
    }
    let me = &*(this as *const SendCommand);
    let title = match &me.fixed_device {
        Some(dev) => format!("发送到：{dev}"),
        None => {
            let cfg = load_context_devices();
            match cfg.devices.len() {
                0 => "发送到手机（未连接）".to_string(),
                1 => format!("发送到手机：{}", cfg.devices[0]),
                _ => "发送到手机".to_string(),
            }
        }
    };
    *ppsz_name = alloc_co_wstr(&title);
    S_OK
}

unsafe extern "system" fn send_get_icon(
    _this: *mut c_void,
    _psi: *mut c_void,
    ppsz_icon: *mut PWSTR,
) -> HRESULT {
    if ppsz_icon.is_null() {
        return E_POINTER;
    }
    let cfg = load_context_devices();
    if cfg.icon.is_empty() {
        *ppsz_icon = std::ptr::null_mut();
        E_FAIL
    } else {
        *ppsz_icon = alloc_co_wstr(&cfg.icon);
        S_OK
    }
}

unsafe extern "system" fn send_get_tooltip(
    _this: *mut c_void,
    _psi: *mut c_void,
    ppsz_infotip: *mut PWSTR,
) -> HRESULT {
    if ppsz_infotip.is_null() {
        return E_POINTER;
    }
    *ppsz_infotip = alloc_co_wstr("通过 PocketFS 发送选中文件到手机");
    S_OK
}

unsafe extern "system" fn send_get_canonical_name(
    _this: *mut c_void,
    pguid: *mut GUID,
) -> HRESULT {
    if pguid.is_null() {
        return E_POINTER;
    }
    *pguid = CLSID_POCKETFS_SEND;
    S_OK
}

unsafe extern "system" fn send_get_state(
    this: *mut c_void,
    _psi: *mut c_void,
    _ok_slow: BOOL,
    p_cmd_state: *mut u32,
) -> HRESULT {
    if p_cmd_state.is_null() {
        return E_POINTER;
    }
    let me = &*(this as *const SendCommand);
    if me.fixed_device.is_some() {
        *p_cmd_state = ECS_ENABLED;
    } else {
        let cfg = load_context_devices();
        *p_cmd_state = if cfg.devices.is_empty() {
            ECS_DISABLED
        } else {
            ECS_ENABLED
        };
    }
    S_OK
}

unsafe extern "system" fn send_invoke(
    this: *mut c_void,
    psi: *mut c_void,
    _pbc: *mut c_void,
) -> HRESULT {
    let me = &*(this as *const SendCommand);
    let cfg = load_context_devices();
    let dev = match &me.fixed_device {
        Some(d) => d.clone(),
        None => match cfg.devices.first() {
            Some(d) => d.clone(),
            None => return E_FAIL,
        },
    };
    let paths = extract_shell_paths(psi);
    launch_send(&cfg.exe, &dev, &paths)
}

unsafe extern "system" fn send_get_flags(this: *mut c_void, p_flags: *mut u32) -> HRESULT {
    if p_flags.is_null() {
        return E_POINTER;
    }
    let me = &*(this as *const SendCommand);
    if me.fixed_device.is_some() {
        *p_flags = 0;
    } else {
        let cfg = load_context_devices();
        *p_flags = if cfg.devices.len() > 1 {
            ECF_HASSUBCOMMANDS
        } else {
            0
        };
    }
    S_OK
}

unsafe extern "system" fn send_enum_sub_commands(
    this: *mut c_void,
    pp_enum: *mut *mut c_void,
) -> HRESULT {
    if pp_enum.is_null() {
        return E_POINTER;
    }
    let me = &*(this as *const SendCommand);
    if me.fixed_device.is_some() {
        *pp_enum = std::ptr::null_mut();
        return E_NOINTERFACE;
    }
    let cfg = load_context_devices();
    if cfg.devices.len() <= 1 {
        *pp_enum = std::ptr::null_mut();
        return E_NOINTERFACE;
    }
    *pp_enum = EnumExplorerCommand::new(cfg.devices);
    S_OK
}

// ============================================================================
// IEnumExplorerCommand
// ============================================================================

#[repr(C)]
struct EnumExplorerCommandVtbl {
    query_interface: unsafe extern "system" fn(*mut c_void, *const GUID, *mut *mut c_void) -> HRESULT,
    add_ref: unsafe extern "system" fn(*mut c_void) -> u32,
    release: unsafe extern "system" fn(*mut c_void) -> u32,
    next: unsafe extern "system" fn(*mut c_void, u32, *mut *mut c_void, *mut u32) -> HRESULT,
    skip: unsafe extern "system" fn(*mut c_void, u32) -> HRESULT,
    reset: unsafe extern "system" fn(*mut c_void) -> HRESULT,
    clone: unsafe extern "system" fn(*mut c_void, *mut *mut c_void) -> HRESULT,
}

#[repr(C)]
struct EnumExplorerCommand {
    vtbl: *const EnumExplorerCommandVtbl,
    ref_count: AtomicU32,
    devices: Vec<String>,
    idx: AtomicU32,
}

static ENUM_VTBL: EnumExplorerCommandVtbl = EnumExplorerCommandVtbl {
    query_interface: enum_query_interface,
    add_ref: enum_add_ref,
    release: enum_release,
    next: enum_next,
    skip: enum_skip,
    reset: enum_reset,
    clone: enum_clone,
};

impl EnumExplorerCommand {
    fn new(devices: Vec<String>) -> *mut c_void {
        DLL_REF_COUNT.fetch_add(1, Ordering::SeqCst);
        let obj = Box::new(Self {
            vtbl: &ENUM_VTBL,
            ref_count: AtomicU32::new(1),
            devices,
            idx: AtomicU32::new(0),
        });
        Box::into_raw(obj) as *mut c_void
    }
}

unsafe extern "system" fn enum_query_interface(
    this: *mut c_void,
    riid: *const GUID,
    ppv: *mut *mut c_void,
) -> HRESULT {
    if ppv.is_null() || riid.is_null() {
        return E_POINTER;
    }
    let iid = &*riid;
    if guid_eq(iid, &IID_IUNKNOWN) || guid_eq(iid, &IID_IENUMEXPLORERCOMMAND) {
        *ppv = this;
        enum_add_ref(this);
        S_OK
    } else {
        *ppv = std::ptr::null_mut();
        E_NOINTERFACE
    }
}

unsafe extern "system" fn enum_add_ref(this: *mut c_void) -> u32 {
    let me = &*(this as *const EnumExplorerCommand);
    me.ref_count.fetch_add(1, Ordering::SeqCst) + 1
}

unsafe extern "system" fn enum_release(this: *mut c_void) -> u32 {
    let me = &*(this as *const EnumExplorerCommand);
    let prev = me.ref_count.fetch_sub(1, Ordering::SeqCst);
    if prev == 1 {
        drop(Box::from_raw(this as *mut EnumExplorerCommand));
        DLL_REF_COUNT.fetch_sub(1, Ordering::SeqCst);
        0
    } else {
        prev - 1
    }
}

unsafe extern "system" fn enum_next(
    this: *mut c_void,
    celt: u32,
    p_ui_cmd: *mut *mut c_void,
    pcelt_fetched: *mut u32,
) -> HRESULT {
    if p_ui_cmd.is_null() {
        return E_POINTER;
    }
    if celt > 1 && pcelt_fetched.is_null() {
        return E_INVALIDARG;
    }
    let me = &*(this as *const EnumExplorerCommand);
    let mut fetched = 0u32;
    while fetched < celt {
        let cur = me.idx.load(Ordering::SeqCst) as usize;
        if cur >= me.devices.len() {
            break;
        }
        me.idx.fetch_add(1, Ordering::SeqCst);
        *p_ui_cmd.add(fetched as usize) = SendCommand::new(Some(me.devices[cur].clone()));
        fetched += 1;
    }
    if !pcelt_fetched.is_null() {
        *pcelt_fetched = fetched;
    }
    if fetched == celt {
        S_OK
    } else {
        S_FALSE
    }
}

unsafe extern "system" fn enum_skip(this: *mut c_void, celt: u32) -> HRESULT {
    let me = &*(this as *const EnumExplorerCommand);
    let cur = me.idx.load(Ordering::SeqCst) as usize;
    let next = (cur + celt as usize).min(me.devices.len());
    me.idx.store(next as u32, Ordering::SeqCst);
    if next - cur == celt as usize {
        S_OK
    } else {
        S_FALSE
    }
}

unsafe extern "system" fn enum_reset(this: *mut c_void) -> HRESULT {
    let me = &*(this as *const EnumExplorerCommand);
    me.idx.store(0, Ordering::SeqCst);
    S_OK
}

unsafe extern "system" fn enum_clone(this: *mut c_void, pp_enum: *mut *mut c_void) -> HRESULT {
    if pp_enum.is_null() {
        return E_POINTER;
    }
    let me = &*(this as *const EnumExplorerCommand);
    let cloned = Box::new(EnumExplorerCommand {
        vtbl: &ENUM_VTBL,
        ref_count: AtomicU32::new(1),
        devices: me.devices.clone(),
        idx: AtomicU32::new(me.idx.load(Ordering::SeqCst)),
    });
    DLL_REF_COUNT.fetch_add(1, Ordering::SeqCst);
    *pp_enum = Box::into_raw(cloned) as *mut c_void;
    S_OK
}

// ============================================================================
// IClassFactory + DLL entry points
// ============================================================================

#[repr(C)]
struct ClassFactoryVtbl {
    query_interface: unsafe extern "system" fn(*mut c_void, *const GUID, *mut *mut c_void) -> HRESULT,
    add_ref: unsafe extern "system" fn(*mut c_void) -> u32,
    release: unsafe extern "system" fn(*mut c_void) -> u32,
    create_instance: unsafe extern "system" fn(*mut c_void, *mut c_void, *const GUID, *mut *mut c_void) -> HRESULT,
    lock_server: unsafe extern "system" fn(*mut c_void, BOOL) -> HRESULT,
}

#[repr(C)]
struct ClassFactory {
    vtbl: *const ClassFactoryVtbl,
}

unsafe impl Sync for ClassFactory {}

static CLASS_FACTORY_VTBL: ClassFactoryVtbl = ClassFactoryVtbl {
    query_interface: cf_query_interface,
    add_ref: cf_add_ref,
    release: cf_release,
    create_instance: cf_create_instance,
    lock_server: cf_lock_server,
};

static CLASS_FACTORY: ClassFactory = ClassFactory {
    vtbl: &CLASS_FACTORY_VTBL,
};

unsafe extern "system" fn cf_query_interface(
    this: *mut c_void,
    riid: *const GUID,
    ppv: *mut *mut c_void,
) -> HRESULT {
    if ppv.is_null() || riid.is_null() {
        return E_POINTER;
    }
    let iid = &*riid;
    if guid_eq(iid, &IID_IUNKNOWN) || guid_eq(iid, &IID_ICLASSFACTORY) {
        *ppv = this;
        S_OK
    } else {
        *ppv = std::ptr::null_mut();
        E_NOINTERFACE
    }
}

unsafe extern "system" fn cf_add_ref(_this: *mut c_void) -> u32 {
    1
}

unsafe extern "system" fn cf_release(_this: *mut c_void) -> u32 {
    1
}

unsafe extern "system" fn cf_create_instance(
    _this: *mut c_void,
    p_unk_outer: *mut c_void,
    riid: *const GUID,
    ppv: *mut *mut c_void,
) -> HRESULT {
    if ppv.is_null() || riid.is_null() {
        return E_POINTER;
    }
    if !p_unk_outer.is_null() {
        *ppv = std::ptr::null_mut();
        return windows_sys::Win32::Foundation::CLASS_E_NOAGGREGATION;
    }
    let cmd = SendCommand::new(None);
    let hr = send_query_interface(cmd, riid, ppv);
    send_release(cmd);
    hr
}

unsafe extern "system" fn cf_lock_server(_this: *mut c_void, f_lock: BOOL) -> HRESULT {
    if f_lock != FALSE {
        DLL_REF_COUNT.fetch_add(1, Ordering::SeqCst);
    } else {
        DLL_REF_COUNT.fetch_sub(1, Ordering::SeqCst);
    }
    S_OK
}

#[no_mangle]
pub unsafe extern "system" fn DllMain(
    hinst_dll: *mut c_void,
    fdw_reason: u32,
    _lpv_reserved: *mut c_void,
) -> BOOL {
    if fdw_reason == 1 {
        HMODULE_SELF = hinst_dll;
    }
    1
}

#[no_mangle]
pub unsafe extern "system" fn DllGetClassObject(
    rclsid: *const GUID,
    riid: *const GUID,
    ppv: *mut *mut c_void,
) -> HRESULT {
    if ppv.is_null() || rclsid.is_null() || riid.is_null() {
        return E_POINTER;
    }
    if !guid_eq(&*rclsid, &CLSID_POCKETFS_SEND) {
        *ppv = std::ptr::null_mut();
        return CLASS_E_CLASSNOTAVAILABLE;
    }
    cf_query_interface(&CLASS_FACTORY as *const ClassFactory as *mut c_void, riid, ppv)
}

#[no_mangle]
pub unsafe extern "system" fn DllCanUnloadNow() -> HRESULT {
    if DLL_REF_COUNT.load(Ordering::SeqCst) == 0 {
        S_OK
    } else {
        S_FALSE
    }
}
