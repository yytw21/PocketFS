use std::env;
use std::fs;
use std::path::PathBuf;

fn main() {
    let winfsp_dir = PathBuf::from(
        env::var("WINFSP_DIR").unwrap_or_else(|_| r"C:\Program Files (x86)\WinFsp".to_string()),
    );
    let inc_dir = winfsp_dir.join("inc");
    if !inc_dir.join("winfsp").join("winfsp.h").exists() {
        panic!(
            "WinFsp SDK not found at {}. Install WinFsp from https://winfsp.dev/rel/ with the \
             \"Developer\" feature selected, or set WINFSP_DIR to its install folder.",
            winfsp_dir.display()
        );
    }
    let lib_dir = winfsp_dir.join("lib");

    println!("cargo:rerun-if-changed=native/winfsp_shim.c");
    println!("cargo:rustc-link-search=native={}", lib_dir.display());
    println!("cargo:rustc-link-lib=dylib=winfsp-x64");
    // Delay-load the WinFsp DLL: the executables must start (and explain what is missing)
    // on a PC without WinFsp. winfsp_fs::load_winfsp() loads the DLL from the WinFsp
    // install folder, the one matching the installed driver, before the first WinFsp call.
    println!("cargo:rustc-link-arg-bins=/DELAYLOAD:winfsp-x64.dll");
    println!("cargo:rustc-link-arg-bins=delayimp.lib");

    cc::Build::new()
        .file("native/winfsp_shim.c")
        .include(&inc_dir)
        .warnings(false)
        .compile("winfsp_shim");

    // No copy of winfsp-x64.dll goes next to the executables: a copy can mismatch the
    // installed WinFsp driver. It is loaded from the WinFsp install folder at run time.
    if let Ok(out_dir) = env::var("OUT_DIR") {
        let out_path = PathBuf::from(&out_dir);

        // Compile Windows icon resource into pocketfs-gui.exe & pocketfs-host.exe
        println!("cargo:rerun-if-changed=native/pocketfs.rc");
        println!("cargo:rerun-if-changed=../../assets/pocketfs.ico");
        if let Some(rc_exe) = find_rc_exe() {
            let res_path = out_path.join("pocketfs.res");
            let status = std::process::Command::new(rc_exe)
                .arg("/nologo")
                .arg("/fo")
                .arg(&res_path)
                .arg("native/pocketfs.rc")
                .status();
            if let Ok(st) = status {
                if st.success() {
                    println!("cargo:rustc-link-arg-bins={}", res_path.display());
                }
            }
        }
    }
}

/// Finds rc.exe: the RC env var, then the newest Windows 10/11 SDK. Without it the build
/// still succeeds, only the executables have no icon.
fn find_rc_exe() -> Option<PathBuf> {
    println!("cargo:rerun-if-env-changed=RC");
    if let Ok(rc) = env::var("RC") {
        return Some(PathBuf::from(rc));
    }
    let kits = PathBuf::from(
        env::var("ProgramFiles(x86)").unwrap_or_else(|_| r"C:\Program Files (x86)".to_string()),
    )
    .join(r"Windows Kits\10\bin");
    let mut versions: Vec<PathBuf> = fs::read_dir(&kits)
        .ok()?
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.join(r"x64\rc.exe").exists())
        .collect();
    versions.sort();
    let rc = versions.pop().map(|v| v.join(r"x64\rc.exe"));
    if rc.is_none() {
        println!("cargo:warning=rc.exe not found (install the Windows SDK); building without an icon");
    }
    rc
}
