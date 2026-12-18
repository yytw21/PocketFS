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
- **格式感知预取**（通用网络盘只会"顺序读下一块"，这里按文件格式预测下一步）：
  - **图片目录**：打开一张图时，按资源管理器的名称顺序，并行预取后面 8 张图的文件头（128 KiB，含 EXIF/HEIF 元数据和内嵌缩略图）。之后读这些文件头直接命中缓存；文件头还在路上时，读请求会等它，不会再拉一整块 512 KiB。
  - **MP4/MOV**：只读几个 16 字节的 box 头，定位手机相机写在文件末尾的 `moov` 索引，在第一次读文件时就开始并行预取。打开视频时不再盲目顺序预读文件头之后的数据。
- **目录缓存**：带 TTL，也缓存“文件不存在”的结果，扛住资源管理器的元数据风暴。
- **写入安全**：
  - 写入先进 `.pending_` 临时文件，关闭时原子改名，不会留下半个文件。
  - 文件的修改时间（mtime）会保留。
  - 非幂等操作（创建、删除、改名、提交）在网络重试后会核对结果，不会盲目重放。
- **导出镜像**：电脑上的导出目录自动同步进手机相册；手机上已有同名文件时自动改名，绝不覆盖。
- **手机 ⇄ 电脑一键发送**（复用已验证的加密会话，不新开端口、不重新配对）：
  - **手机 → 电脑**：在系统相册等 App 点「分享」时，直接出现已连接的电脑图标（Sharing Shortcuts），点一下即发送；在 PocketFS 手机端勾选文件也可发送到电脑。电脑默认保存到「下载」目录（可在电脑端设置并自动在资源管理器中定位）。注：ADB 无界面模式（`app_process`）下手机 App 拿不到该会话，不支持手机 → 电脑。
  - **电脑 → 手机**：在资源管理器右键文件「发送到 → PocketFS - 手机名」，或在电脑端界面点「发送文件到手机」，文件自动保存到手机接收目录（默认 `Download`，手机端可设置），并触发媒体扫描与系统通知。
- **手机互传 / 网页直传 / NFC 碰一碰**：
  - 接收方先预览、再确认，可以拉黑（按 IP）。
  - 网页直传需输入 6 位 PIN，输错次数有上限，分享会自动过期。

## 安装

从 [Releases](https://github.com/yytw21/PocketFS/releases) 下载两个文件：

- **电脑**：运行 `PocketFS-Setup-<版本>.exe`。安装包已附带：
  - WinFsp 虚拟磁盘驱动：电脑上没有装 WinFsp 时才会安装。
  - adb：USB 模式要用。
  - 手机端 APK：USB 模式下会自动推送到手机。

  安装后从开始菜单或桌面打开 PocketFS。
- **手机**：安装 `PocketFS-<版本>.apk`，打开后授予“所有文件访问权限”。OPPO、一加、realme、小米等系统上，还需按 App 内的提示允许后台运行。

两边连到同一个 Wi-Fi 或电脑热点后，在电脑端点“连接”，再在两边分别输入对方屏幕上的 6 位验证码即可。

自己构建安装包：`installer\build.ps1 -WinFspMsi <WinFsp 官方 MSI 路径>`。脚本需要 NSIS 3、Android SDK，以及 `android/app/build.gradle.kts` 里说明的签名文件。

## 安全模型

局域网连接**每一次**都要双端确认。手机上不存储任何长期密钥。

1. **发起请求**：PC 发起连接后，两端立即弹窗，显示对方的设备名、系统信息和 IP，以及**本机**的 6 位一次性验证码。
2. **交叉输入**：用户在手机上输入 PC 显示的码，在 PC 上输入手机显示的码。两边都输入正确、并点击“确认设备”后，连接才会建立。任何一边拒绝、超时（180 秒）或连续输错 3 次，本次请求作废。同一 IP 被拒绝后需冷却 30 秒。等待期间 PC 每秒查询一次手机端状态，手机端拒绝后 PC 约 1 秒内就会提示。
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

需要：

- Windows 10/11 x64，安装 [WinFsp](https://winfsp.dev/rel/)，安装时勾选 **Developer** 组件。如果没有装在默认位置，用环境变量 `WINFSP_DIR` 指定安装目录。
- Rust stable（MSVC 工具链）与 Visual Studio Build Tools。Windows SDK 可选：有它才能给 exe 嵌入图标。
- JDK 17 与 Android SDK 34。在 `android/local.properties` 里写 `sdk.dir=...`，或设置 `ANDROID_HOME`。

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

手机端首次运行需要授予“所有文件访问权限”。在 ColorOS、MIUI 等系统上，还要放行后台运行（见“已知限制”）。

```powershell
# 格式感知预取的 A/B 基准测试（通过 ADB）
.\target\release\pocketfs-host.exe bench-format --serial <设备序列号> --dir DCIM/Camera --video DCIM/Camera/xxx.mp4
```

APK 的查找顺序：环境变量 `POCKETFS_APK` → 程序同目录下的 `pocketfs-agent.apk` → `android\app\build\outputs\apk\debug\app-debug.apk`。

## 基准测试：格式感知预取

```powershell
.\target\release\pocketfs-host.exe bench-format --serial <设备> --dir DCIM/Camera --images 40
```

测试方法：
- 每一轮都为两种模式各建一个全新的缓存，共用同一个连接池，并交替哪个模式先跑。
- 正式测量前先跑一遍预热，让手机自身的页缓存对两种模式一样热。
- 因此结果反映的是 PC 端预取策略本身的效果，表中是 3 轮的中位数。

实测：25019PNF3C，无线 ADB 经 Windows 移动热点，`DCIM/Camera` 下 40 张照片，每张读前 64 KiB（模拟资源管理器生成缩略图）：

| 指标 | 关闭格式预取 | 开启格式预取 |
|---|---|---|
| 总耗时 | 818.5 ms | 172.1 ms（快 79%，约 4.8 倍） |
| 单文件 p50 | 18.5 ms | 3.3 ms |
| 单文件 p95 | 32.3 ms | 16.0 ms |
| 从手机拉取的数据量 | 14.25 MiB | 5.24 MiB（少 63%） |

第二台设备 PDRM00（Android 13）上的复测，`Pictures/Screenshots` 下 12 张截图，5 轮取中位数：

| 指标 | 关闭格式预取 | 开启格式预取 |
|---|---|---|
| 总耗时 | 449.3 ms | 112.9 ms（快 75%） |
| 单文件 p50 | 37.9 ms | 4.6 ms |
| 从手机拉取的数据量 | 5.63 MiB | 1.75 MiB（少 69%） |

视频场景用的是合成文件：103 MiB，`moov` 位于文件末尾，大小 3 MiB，相当于一段较长录像的索引。打开耗时从 240.5 ms 降到 152.4 ms（快 37%），拉取数据量从 6.50 MiB 降到 5.00 MiB；拖动到中间的耗时不变。在 `moov` 小于一个分块（512 KiB）的短视频上，第一版实测没有提升。

这些场景只模拟了读取模式，没有抓取资源管理器和播放器真实的 I/O 轨迹，也还没和 MTP 做对比。

## 已知限制

- `MainActivity.kt` 和 `gui.rs` 体积过大，有待拆分。
- 局域网之外（跨 NAT）的连接不在本项目范围内。
- **国产定制系统会冻结后台应用。** 在 OPPO PDRM00（ColorOS，Android 13）上实测：PocketFS 退到后台约 15 秒后，系统的 `OplusHansManager` 会把整个应用冻结。前台服务、WakeLock、电池优化白名单都挡不住。冻结后，已挂载的盘符会卡住，新的连接请求也收不到；回到 PocketFS 后会立即恢复。
  - 唯一可靠的办法是在系统设置里放行：ColorOS 开启「允许完全后台行为」，MIUI 把「省电策略」设为「无限制」。
  - App 在这些系统上会显示设置指引。电脑端连接时，如果手机没有响应，会提示可能是被冻结了。
  - ADB 模式不受影响：服务端以 shell 身份运行，不归应用冻结机制管。
- 手机上其他也实现 EdgeLink 发现协议的 App（监听 UDP 27204）也会回复，会在电脑端多列出一条。

## 许可证

[MIT](LICENSE)
