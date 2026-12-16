use std::env;
use std::fs;
use std::path::PathBuf;

fn main() {
    let winfsp_dir = PathBuf::from(
        env::var("WINFSP_DIR").unwrap_or_else(|_| r"C:\Program Files (x86)\WinFsp".to_string()),
    );
    let inc_dir = winfsp_dir.join("inc");
    let lib_dir = winfsp_dir.join("lib");
    let bin_dir = winfsp_dir.join("bin");

    println!("cargo:rerun-if-changed=native/winfsp_shim.c");
    println!("cargo:rustc-link-search=native={}", lib_dir.display());
    println!("cargo:rustc-link-lib=dylib=winfsp-x64");

    cc::Build::new()
        .file("native/winfsp_shim.c")
        .include(&inc_dir)
        .warnings(false)
        .compile("winfsp_shim");

    // Copy winfsp-x64.dll next to the target binary so it runs without PATH tweaks
    if let Ok(out_dir) = env::var("OUT_DIR") {
        let out_path = PathBuf::from(&out_dir);
        if let Some(target_dir) = out_path.ancestors().nth(3) {
            let src_dll = bin_dir.join("winfsp-x64.dll");
            let dst_dll = target_dir.join("winfsp-x64.dll");
            if src_dll.exists() {
                let _ = fs::copy(&src_dll, &dst_dll);
            }
        }

        // Compile Windows icon resource into pocketfs-gui.exe & pocketfs-host.exe
        println!("cargo:rerun-if-changed=native/pocketfs.rc");
        println!("cargo:rerun-if-changed=../../assets/pocketfs.ico");
        let rc_candidates = [
            r"C:\Program Files (x86)\Windows Kits\10\bin\10.0.22621.0\x64\rc.exe",
            r"C:\Program Files (x86)\Windows Kits\10\bin\10.0.26100.0\x64\rc.exe",
            r"C:\Program Files (x86)\Windows Kits\10\bin\10.0.19041.0\x64\rc.exe",
        ];
        if let Some(rc_exe) = rc_candidates.iter().find(|p| PathBuf::from(p).exists()) {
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
