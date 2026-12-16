# PocketFS

把 Android 手机挂载成 Windows 原生虚拟盘（如 `Z:`），基于 **WinFsp**，用来替代又慢又卡的 MTP。
支持 USB（ADB）、局域网/热点直连，以及手机之间的文件互传。

## 功能

- **WinFsp 虚拟盘**：多台手机挂在 `Z:\<设备名>\` 下，资源管理器、播放器、IDE 都能直接打开。
- **分块读缓存**：
  - 512 KiB 分块的 LRU 缓存，并发读取同一块只请求一次（singleflight）。
  - 顺序读时预读后续块。
  - 大视频拖进度条只拉取需要的字节范围。
  - 分块按 `(路径, 版本)` 索引：文件在本地写入或改名后，旧数据不会被读到。
- **目录缓存**：带 TTL，也缓存“文件不存在”的结果，扛住资源管理器的元数据风暴。
- **写入安全**：
  - 写入先进 `.pending_` 临时文件，关闭时原子改名，不会留下半个文件。
  - 文件的修改时间（mtime）会保留。
  - 非幂等操作（创建、删除、改名、提交）在网络重试后会核对结果，不会盲目重放。
- **导出镜像**：电脑上的导出目录自动同步进手机相册；手机上已有同名文件时自动改名，绝不覆盖。
- **手机互传 / 网页直传 / NFC 碰一碰**：
  - 接收方先预览、再确认，可以拉黑（按 IP）。
  - 网页直传需输入 6 位 PIN，输错次数有上限，分享会自动过期。

## 安全模型

局域网连接**每一次**都要双端确认。手机上不存储任何长期密钥。

1. **发起请求**：PC 发起连接后，两端立即弹窗，显示对方的设备名、系统信息和 IP，以及**本机**的 6 位一次性验证码。
2. **交叉输入**：用户在手机上输入 PC 显示的码，在 PC 上输入手机显示的码。两边都输入正确、并点击“确认设备”后，连接才会建立。任何一边拒绝、超时（180 秒）或连续输错 3 次，本次请求作废。同一 IP 被拒绝后需冷却 30 秒。
3. **握手协议**：验证码来自 X25519 密钥交换，采用 commit-then-reveal：
   - PC 先发送公钥的哈希承诺，看到手机的公钥后才揭示自己的公钥。
   - 中间人无法通过反复尝试，挑到一个让两端验证码碰巧相同的密钥。
   - 验证码绑定整份握手记录（双方设备名、公钥、随机数），用 HKDF-SHA256 派生。
4. **加密传输**：
   - 握手完成后，每条 TCP 连接用挑战-应答（resume）证明双方持有会话密钥。
   - 每条连接再派生独立的 AES-256-GCM 收发密钥。
   - 帧计数器作为 nonce，可以防重放、防篡改。
5. **会话管理**：
   - 会话只保存在内存里，空闲 12 小时过期。
   - 手机端“当前已连接的电脑”列表可以随时断开某台电脑，已建立的 TCP 连接会立即关闭。
   - 手机或 PC 重启后需要重新验证。
6. **ADB 模式例外**：手机无界面时，PC 每次启动 agent 都会随机生成 32 字节令牌，通过 `adb shell` 参数传给 agent，再走同样的 resume 与加密流程。能执行 `adb shell` 本身就意味着设备已被授权。

`crates/pocketfs-core/src/secure.rs` 和 `android/.../SecureSession.kt` 是同一协议的两份实现，由同一组跨语言测试向量锁定。

## 目录结构

- `android/`：Android agent（`com.pocketfs.agent`），Gradle 8.14 + SDK 34。
  - `PocketFsServer`：PKFS 二进制帧协议服务器。
  - `SecureSession`：握手与加密。
  - `PairVerifyActivity`：手机端验证弹窗。
  - `AgentMain`：ADB 无界面模式。
- `crates/pocketfs-core`：协议编解码、连接池客户端、`CachedRemoteFs`、局域网发现、ADB 管理、`secure` 模块。
- `crates/pocketfs-host`：WinFsp C shim、egui 图形界面、命令行工具、导出镜像。

## 构建

```powershell
# Android APK（已附带 Gradle Wrapper）
cd android
.\gradlew.bat assembleDebug

# Rust 主机端（需要安装 WinFsp 及其 SDK）
cd ..
cargo build --release
```

注意：项目路径如果含中文等非 ASCII 字符，Windows 上 `gradlew testDebugUnitTest` 可能找不到测试类。
可以先用 `subst P: <项目路径>` 映射一个盘符，再在 `P:\android` 下运行。

## 使用

```powershell
# 列出局域网手机和 ADB 设备
.\target\release\pocketfs-host.exe devices

# 局域网连接并挂载（终端里会提示双端验证码）
.\target\release\pocketfs-host.exe mount --drive Z: --direct

# 指定手机 IP
.\target\release\pocketfs-host.exe mount --drive Z: --peer 192.168.1.20:19600

# 通过 ADB 挂载所有 USB 手机
.\target\release\pocketfs-host.exe mount --drive Z:

# 图形界面
.\target\release\pocketfs-gui.exe
```

APK 的查找顺序：环境变量 `POCKETFS_APK` → 程序同目录下的 `pocketfs-agent.apk` → `android\app\build\outputs\apk\debug\app-debug.apk`。

## 已知限制

- 发布版还没有配置正式签名。
- `MainActivity.kt` 和 `gui.rs` 体积过大，有待拆分。
- 局域网之外（跨 NAT）的连接不在本项目范围内。
