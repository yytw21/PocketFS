#![windows_subsystem = "windows"]

#[path = "../gui.rs"]
mod gui;
#[path = "../transfer.rs"]
mod transfer;
#[path = "../winfsp_fs.rs"]
mod winfsp_fs;

use anyhow::Result;
use gui::GuiState;
use std::path::PathBuf;
use std::sync::Arc;

fn find_apk() -> PathBuf {
    let mut candidates = Vec::new();
    if let Ok(p) = std::env::var("POCKETFS_APK") {
        candidates.push(PathBuf::from(p));
    }
    if let Some(dir) = std::env::current_exe().ok().and_then(|p| p.parent().map(|d| d.to_path_buf())) {
        candidates.push(dir.join("pocketfs-agent.apk"));
    }
    candidates.push(PathBuf::from(r"C:\Program Files\PocketFS\pocketfs-agent.apk"));
    candidates.push(PathBuf::from(r"android\app\build\outputs\apk\debug\app-debug.apk"));
    for c in candidates {
        if c.exists() {
            return c;
        }
    }
    PathBuf::from(r"C:\Program Files\PocketFS\pocketfs-agent.apk")
}

fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if let Some(idx) = args.iter().position(|a| a == "--send-to") {
        if let Some(device) = args.get(idx + 1) {
            let files: Vec<String> = args
                .iter()
                .enumerate()
                .filter(|(i, _)| *i != idx && *i != idx + 1)
                .map(|(_, v)| v.clone())
                .collect();
            if let Err(e) = transfer::run_send_to_client(device, &files) {
                transfer::show_error_box("PocketFS 发送失败", &e.to_string());
                std::process::exit(1);
            }
            return Ok(());
        }
    }

    let state = GuiState::new("Z:".to_string(), find_apk());

    // Scan & mount in background so the GUI window opens instantaneously
    let st_bg = Arc::clone(&state);
    std::thread::spawn(move || {
        st_bg.scan_and_connect();
    });

    gui::run_gui(state)
}
