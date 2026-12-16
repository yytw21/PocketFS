#![windows_subsystem = "windows"]

#[path = "../gui.rs"]
mod gui;
#[path = "../winfsp_fs.rs"]
mod winfsp_fs;

use anyhow::Result;
use gui::GuiState;
use std::path::PathBuf;
use std::sync::Arc;

fn find_apk() -> PathBuf {
    let candidates = [
        PathBuf::from(r"C:\Program Files\PocketFS\pocketfs-agent.apk"),
        PathBuf::from(r"android\app\build\outputs\apk\debug\app-debug.apk"),
        PathBuf::from(
            r"android\app\build\outputs\apk\debug\app-debug.apk",
        ),
    ];
    for c in candidates {
        if c.exists() {
            return c;
        }
    }
    PathBuf::from(r"C:\Program Files\PocketFS\pocketfs-agent.apk")
}

fn main() -> Result<()> {
    let state = GuiState::new("Z:".to_string(), find_apk());

    // Scan & mount in background so the GUI window opens instantaneously
    let st_bg = Arc::clone(&state);
    std::thread::spawn(move || {
        st_bg.scan_and_connect();
    });

    gui::run_gui(state)
}
