use crate::client::{AuthCreds, PocketFsClient};
use rand::RngCore;
use anyhow::{bail, Context, Result};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener};
#[cfg(windows)]
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

fn cmd_no_window(program: &Path) -> Command {
    let mut cmd = Command::new(program);
    #[cfg(windows)]
    cmd.creation_flags(CREATE_NO_WINDOW);
    cmd
}

#[derive(Debug, Clone)]
pub struct AdbDevice {
    pub serial: String,
    pub model: String,
    pub display_name: String,
}

/// Default remote port for the headless ADB agent. Kept apart from the app's own
/// network service (19600) so both can run at once without a bind conflict.
pub const ADB_AGENT_BASE_PORT: u16 = 19700;

pub fn find_adb() -> PathBuf {
    // The Windows installer ships adb.exe next to the PocketFS executables.
    if let Some(dir) = std::env::current_exe().ok().and_then(|p| p.parent().map(|d| d.to_path_buf())) {
        let bundled = dir.join("adb.exe");
        if bundled.exists() {
            return bundled;
        }
    }
    let mut roots: Vec<PathBuf> = Vec::new();
    for var in ["ANDROID_SDK_ROOT", "ANDROID_HOME"] {
        if let Some(v) = std::env::var_os(var) {
            roots.push(PathBuf::from(v));
        }
    }
    if let Some(local) = std::env::var_os("LOCALAPPDATA") {
        roots.push(PathBuf::from(local).join("Android").join("Sdk"));
    }
    for root in roots {
        let candidate = root.join("platform-tools").join("adb.exe");
        if candidate.exists() {
            return candidate;
        }
    }
    PathBuf::from("adb")
}

/// POSIX single-quote escaping for arguments passed through `adb shell`.
pub fn shell_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

pub fn list_devices(adb: &Path) -> Result<Vec<AdbDevice>> {
    let out = cmd_no_window(adb)
        .args(["devices", "-l"])
        .output()
        .with_context(|| format!("Failed to execute {}", adb.display()))?;
    if !out.status.success() {
        bail!(
            "adb devices failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let mut devices = Vec::new();
    for line in text.lines().skip(1) {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let mut parts = line.split_whitespace();
        let Some(serial) = parts.next() else { continue };
        let Some(state) = parts.next() else { continue };
        if state != "device" {
            continue;
        }
        let mut model = String::new();
        for kv in parts {
            if let Some(v) = kv.strip_prefix("model:") {
                model = v.to_string();
            }
        }
        if model.is_empty() {
            model = serial.replace(':', "_");
        }
        let clean_model: String = model
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                    c
                } else {
                    '_'
                }
            })
            .collect();
        let display_name = format!("{clean_model}_{}", serial.replace([':', '.'], "_"));
        devices.push(AdbDevice {
            serial: serial.to_string(),
            model,
            display_name,
        });
    }
    Ok(devices)
}

fn pick_free_local_port() -> Result<u16> {
    let listener = TcpListener::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))?;
    Ok(listener.local_addr()?.port())
}

pub struct DeviceAgentGuard {
    pub device: AdbDevice,
    pub local_port: u16,
    /// Per-launch session secret handed to the agent over the trusted adb channel.
    pub creds: AuthCreds,
    adb: PathBuf,
    _child: Option<Child>,
}

impl DeviceAgentGuard {
    pub fn addr(&self) -> SocketAddr {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), self.local_port)
    }
}

impl Drop for DeviceAgentGuard {
    fn drop(&mut self) {
        let _ = cmd_no_window(&self.adb)
            .args([
                "-s",
                &self.device.serial,
                "forward",
                "--remove",
                &format!("tcp:{}", self.local_port),
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
        if let Some(mut c) = self._child.take() {
            let _ = c.kill();
        }
    }
}

pub fn deploy_and_start_agent(
    adb: &Path,
    device: &AdbDevice,
    apk_path: &Path,
    remote_port: u16,
    remote_root: &str,
) -> Result<DeviceAgentGuard> {
    if !apk_path.exists() {
        bail!("Agent APK not found at {}", apk_path.display());
    }

    let remote_apk = "/data/local/tmp/pocketfs-agent.apk";
    let push_out = cmd_no_window(adb)
        .args(["-s", &device.serial, "push", &apk_path.to_string_lossy(), remote_apk])
        .output()
        .context("Failed to push agent APK")?;
    if !push_out.status.success() {
        bail!(
            "adb push failed for {}: {}",
            device.serial,
            String::from_utf8_lossy(&push_out.stderr)
        );
    }

    // Kill any stale AgentMain instance
    let _ = cmd_no_window(adb)
        .args([
            "-s",
            &device.serial,
            "shell",
            "pkill -f com.pocketfs.agent.AgentMain || true",
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();

    let local_port = pick_free_local_port()?;
    let fwd_out = cmd_no_window(adb)
        .args([
            "-s",
            &device.serial,
            "forward",
            &format!("tcp:{local_port}"),
            &format!("tcp:{remote_port}"),
        ])
        .output()
        .context("Failed to setup adb forward")?;
    if !fwd_out.status.success() {
        bail!(
            "adb forward failed for {}: {}",
            device.serial,
            String::from_utf8_lossy(&fwd_out.stderr)
        );
    }

    // A fresh random key per launch: other apps on the phone can reach 127.0.0.1 too,
    // so the loopback port must not be trusted on its own.
    let mut key = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut key);
    let creds = AuthCreds {
        session_id: "adb".to_string(),
        key,
    };
    let cmd_str = format!(
        "CLASSPATH={remote_apk} app_process / com.pocketfs.agent.AgentMain --port {remote_port} --root {} --bind 127.0.0.1 --label {} --token {}",
        shell_quote(remote_root),
        shell_quote(&device.model),
        hex::encode(key)
    );
    let child = cmd_no_window(adb)
        .args(["-s", &device.serial, "shell", &cmd_str])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .context("Failed to spawn app_process AgentMain")?;

    let guard = DeviceAgentGuard {
        device: device.clone(),
        local_port,
        creds,
        adb: adb.to_path_buf(),
        _child: Some(child),
    };

    // Wait for agent PING
    let client = PocketFsClient::new(guard.addr(), 2);
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        if let Ok(pong) = client.ping() {
            tracing::info!("Agent ready on {} ({}): {}", device.serial, local_port, pong);
            break;
        }
        if Instant::now() >= deadline {
            bail!(
                "Timed out waiting for PocketFS agent on {} (local port {})",
                device.serial,
                local_port
            );
        }
        std::thread::sleep(Duration::from_millis(150));
    }

    Ok(guard)
}

#[cfg(test)]
mod tests {
    use super::shell_quote;

    #[test]
    fn quotes_spaces_and_metachars() {
        assert_eq!(shell_quote("Pixel 7 Pro"), "'Pixel 7 Pro'");
        assert_eq!(shell_quote("a'b;rm -rf"), "'a'\\''b;rm -rf'");
    }
}
