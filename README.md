# PocketFS

Mount connected Android phones as a native Windows virtual drive (e.g. `Z:`) using **WinFsp**, replacing slow/laggy MTP with:

- **Directory Tree Cache (`DirCache`)**: In-memory TTL caching of directory listings and file attributes (with negative `ENOENT` caching to absorb Windows Explorer metadata storms).
- **LRU Chunked Read-Ahead Cache (`ChunkCache`)**: Fixed-size chunk cache (default `512 KiB`, `128 MiB` per device) with singleflight in-flight deduplication and background sequential prefetcher (`3` chunks ahead by default).
- **On-Demand Offset Range Random Read/Write**: Seeking in large videos (MP4/MKV/etc.) fetches only the exact requested byte range via `RandomAccessFile.seek(offset)` on the Android agent over `adb forward` TCP connection pooling.

## Architecture

- `android/` — Android PocketFS Agent APK (`com.pocketfs.agent`), built with Gradle 8.14.3 + Android SDK 34:
  - `AgentMain`: Headless TCP server launched via `adb shell app_process` (full `/sdcard` read/write access with zero manual UI permission prompts).
  - `PocketFsServer`: Binary framed protocol (`PKFS`) supporting `PING`, `STAT`, `LIST`, `READ`, `WRITE`, `CREATE`, `TRUNCATE`, `DELETE`, `RENAME`, `STATFS` with per-connection `RandomAccessFile` handle caching.
  - `MainActivity` / `PocketFsService`: Optional standalone Foreground Service UI.
- `crates/pocketfs-core` — Rust protocol codec, pooled TCP client, `CachedRemoteFs` (`DirCache` + `ChunkCache`), and ADB device manager.
- `crates/pocketfs-host` — Rust + MSVC WinFsp C shim (`native/winfsp_shim.c`) exposing all connected ADB devices under `Z:\<Model>_<Serial>\` (or a single device directly at `Z:\` with `--serial`).

## Build

```powershell
# 1. Build Android agent APK
cd android
cd android; .\gradlew.bat assembleDebug --no-daemon

# 2. Build Rust WinFsp host
cd ..
cargo build --release
```

## Usage

```powershell
# List connected ADB devices
.\target\release\pocketfs-host.exe devices

# Mount all connected phones at Z:\
.\target\release\pocketfs-host.exe mount --drive Z:

# Mount a single phone directly at Z:\
.\target\release\pocketfs-host.exe mount --drive Z: --serial 192.168.137.247:5555

# Benchmark directory cache & random-offset seek
.\target\release\pocketfs-host.exe bench --serial 192.168.137.247:5555 --file "Pictures/QQ/49cb31462316bf69d004dd9dfe1a8ec2.mp4"
```
