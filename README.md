# 堡坎安全软件（Baokan Security Software）

> 像贵州山地的「堡坎」护墙一样，守住系统边界。

## 名字的由来

**堡坎**不是堡垒。堡垒是可以住人的建筑，而堡坎是贵州等山地民居里用来护住宅基地、防止边坡与墙体垮塌的**护墙**。

本软件沿用这个定位：不试图取代一切、不做大而全的「保险箱」，而是做一层克制、稳固、可逆的系统边界护墙——先把用户态能做扎实的事做好，不碰系统关键文件。

## v0.1.0 已实现能力

| 模块 | 实现方式（纯用户态，无驱动） | 说明 |
| --- | --- | --- |
| 病毒库扫描 | SHA-256 哈希 + 自研 YARA 子集规则引擎 + ClamAV HDB/LDB 导入 + 公开 IOC 清单 | 内置仅含 EICAR 无害测试样本；超大文件仅做哈希比对；默认只读，可选自动隔离 |
| 隔离区 | 复制并校验 SHA-256 后移出原件，元数据 JSON 记录原路径 | 支持校验后还原、单项/全部彻底清除 |
| 流量监控 | `GetExtendedTcpTable`（连接归属 PID）+ `GetPerTcpConnectionEStats`（逐连接字节）+ `GetIfTable2`（网卡总流量） | 进程内增量累加得到每进程上行/下行流量，UI 每 2 秒采样 |
| 弹窗管理 | `EnumWindows` + 标题/类名/进程路径特征识别 + `WM_CLOSE` | 支持手动关闭、最小化、按标题/路径/类名加黑名单自动关闭；系统进程与自身窗口受保护 |
| 右键管理 | 枚举 HKCU/HKLM 的 `shellex\ContextMenuHandlers`，解析 CLSID 显示名与 `InprocServer32` DLL | 标记系统内置/常规/可疑/失效；禁用采用注册表键重命名（追加 `__baokan_disabled`），可一键恢复 |
| 文件毁灭 | Restart Manager 查询占用进程 + 可选多遍覆盖 + `DeleteFileW` / `FileDispositionInfo` 延迟删除 | 可选「先移入隔离区」；系统关键路径与自身数据目录硬性拒绝 |
| 云查询（可选） | 仅上传 SHA-256，默认关闭，Windows 端复用系统 PowerShell TLS 栈 | 支持 VirusTotal v3（设置 `BAOKAN_VT_API_KEY` 环境变量）或自定义情报端点；网络失败降级为本地结果 |

## 为什么选 Rust，而不是 C++？

选了 **Rust 核心（`baokan-core`）+ Tauri v2 桌面端 + 原生 JS 前端**，理由很实际：

- **内存安全与边界清晰**：安全软件本身不能有内存漏洞，Rust 在编译期挡住悬垂指针与缓冲区越界；`windows` 官方 crate 提供类型化的 Win32 绑定，避免手写 FFI 踩坑。
- **跨平台可验证**：核心引擎与 Windows 模块可在 macOS 上用 `cargo check --target x86_64-pc-windows-gnu` 做编译校验（本机已实测通过），Windows 上再跑完整功能测试。
- **零重依赖**：前端不引入 npm 构建链，HTTP/TLS 复用系统能力，不捆绑 ClamAV 二进制也不捆绑真实恶意样本。
- **C++ 当然能用**，但在这个无驱动 MVP 阶段，Rust 的开发效率与安全收益更高；若后期需要写内核驱动，可以按 advisor 建议再用 C 单独承载驱动模块，通过 IPC 与 Rust 核心通信，互不耦合。

## 目录结构

```text
BaokanSecuritySoftware/
├── Cargo.toml                     # Cargo workspace
├── crates/baokan-core/            # Rust 核心引擎（可独立使用）
│   └── src/
│       ├── signature/             # yara 子集解析、clamav HDB/LDB、规则匹配、扫描器
│       ├── guard.rs               # 系统关键路径保护（所有破坏性操作必经）
│       ├── quarantine.rs          # 隔离区
│       ├── cloud.rs               # 可选云哈希查询
│       ├── model.rs               # 跨平台 DTO
│       └── windows/               # traffic / popup / context_menu / destroy
├── apps/baokan-desktop/           # Tauri v2 桌面端
│   ├── src/lib.rs                 # Tauri 命令桥接
│   ├── web/                       # 原生 HTML/CSS/JS 界面（零 npm 依赖）
│   └── icons/                     # 盾形堡坎护墙图标（脚本生成）
├── rules/                         # 内置 YARA / IOC / ClamAV HDB 示例
├── scripts/gen_icon.py            # 纯标准库图标生成脚本
└── docs/ARCHITECTURE.md           # 架构与边界说明
```

## 在 Windows 上编译运行

环境要求：Windows 10/11（自带 WebView2）、Rust 1.75+。

```powershell
git clone https://github.com/likeweixue/BaokanSecuritySoftware.git
cd BaokanSecuritySoftware
cargo run -p baokan-desktop
```

打包安装包：

```powershell
cargo build -p baokan-desktop --release
```

> 若要禁用/恢复右键扩展或强力结束占用进程，建议以管理员身份运行；扫描与流量监控普通权限即可使用。

单元测试：`cargo test -p baokan-core`

## 扩展病毒库

把规则文件放进 `rules/`（或可执行文件同级的 `rules/`）后，在界面点「重载规则」即可：

- `*.yar` / `*.yara`：YARA 子集（`meta` / `strings` / `condition`，支持 `any of them`、`all of them`、`$a or ($b and $hash0)`、文本与 `{ 58 35 ?? 4F }` 十六进制通配符、`wide` 宽字符）
- `*.hdb`：ClamAV 哈希库 `sha256:size:Name`（MD5 行自动跳过，避免碰撞误报）
- `*.ldb`：ClamAV 简单十六进制特征 `Name={58 35 ?? 4F}:min:max`
- `ioc_hashes.txt`：每行一个 SHA-256（`#` 注释）

可自行从 ClamAV 官网获取 `main.hdb` / `main.ldb` 放入目录；**本仓库不捆绑真实恶意样本**。

## 安全红线与已知限制

1. **不写驱动**：不做内核 Hook、不做实时行为拦截；进程退出或句柄释放后连接统计不再增长。
2. **不碰系统关键文件**：`C:\Windows`、`Program Files`、启动文件、页面文件、堡坎自身程序与数据目录，均禁止删除/隔离/禁用。
3. **误报控制**：宁可漏报，不可误杀；`info` 级别（含 EICAR 测试文件）永不自动隔离。
4. **流量统计边界**：Windows 无逐 PID 字节计数 API，本实现基于 TCP 连接 ESTATS 增量归属；UDP 仅显示连接数，不含字节数。
5. **覆盖擦除边界**：SSD 有磨损均衡与超额配置，覆盖遍数不能保证物理层面完全抹除；敏感数据请优先依赖 BitLocker 等全盘加密。
6. **右键禁用可逆**：仅重命名注册表项并保存备份到 `config.json`，不删除 CLSID 内容；如备份丢失，可手动去掉键名末尾的 `__baokan_disabled` 恢复。
7. **云查询默认关闭**：仅发送文件 SHA-256，不发送文件内容与路径；开启前请确认隐私与合规要求。

## 路线图

- [x] v0.1.0 用户态 MVP：特征扫描 / 隔离区 / 流量监控 / 弹窗管理 / 右键管理 / 文件毁灭
- [ ] v0.2.0：扫描进度事件与暂停、右键扩展数字签名（WinVerifyTrust）校验、弹窗常驻守护
- [ ] v0.3.0：扫描计划任务、规则订阅更新、日志与导出报告
- [ ] 远期：如确有行为拦截需求，再评估独立 C 驱动模块（签名成本与兼容性需专项论证）

## 署名

由 **WorkBuddy & likeweixue** 共同开发 · MIT License
