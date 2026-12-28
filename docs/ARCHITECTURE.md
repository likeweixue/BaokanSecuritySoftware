# 堡坎安全软件 · 架构说明

## 分层

```
┌─────────────────────────────────────────────────────────────┐
│  apps/baokan-desktop · Tauri v2 桌面端                      │
│  ├─ web/（原生 HTML/CSS/JS，无 npm 构建链）                 │
│  └─ src/lib.rs（22 个 #[tauri::command] 桥接命令）          │
└───────────────────────────┬─────────────────────────────────┘
                            │ Rust API（baokan-core）
┌───────────────────────────▼─────────────────────────────────┐
│  crates/baokan-core · 核心引擎（纯用户态）                   │
│  ├─ signature/   YARA 子集 / ClamAV HDB·LDB / IOC / 扫描器  │
│  ├─ guard.rs     系统关键路径红线（所有破坏性操作必经）       │
│  ├─ quarantine.rs 隔离区与还原                               │
│  ├─ cloud.rs     可选云哈希查询（默认关闭）                   │
│  └─ windows/     traffic · popup · context_menu · destroy   │
└───────────────────────────┬─────────────────────────────────┘
                            │ Win32 API（windows 0.61 crate）
┌───────────────────────────▼─────────────────────────────────┐
│  Windows 10/11 用户态系统接口（无内核驱动）                  │
└─────────────────────────────────────────────────────────────┘
```

## 关键设计取舍

1. **先用户态，不写驱动**：驱动签名门槛高、兼容性风险大。用 IP Helper、Win32 窗口消息、注册表、Restart Manager 即可覆盖 MVP 五大能力。
2. **规则引擎自研子集而非立刻接 yara-x**：零 C 依赖、可在 macOS 交叉编译检查；保留 `signature::rule::Rule` 与 `Scanner` 接口，后续可无缝替换为完整 YARA 引擎。
3. **误报控制**：只内置 EICAR 测试标准；`info` 级命中永不自动隔离；ClamAV HDB 跳过 MD5 行避免碰撞误报；破坏性动作强制走 `guard::ensure_safe`。
4. **可逆性优先**：右键扩展禁用通过 `RegRenameKey` 追加 `__baokan_disabled` 并保存备份到 `config.json`；隔离区归档后校验 SHA-256 才删除原件；文件毁灭支持先移入隔离区。
5. **流量增量模型**：`GetPerTcpConnectionEStats` 返回的是连接自建立以来的累计字节数，直接相加会重复计数。核心内维护 `TrafficTracker`：按 `(localAddr, localPort, remoteAddr, remotePort, pid)` 记录上次采样值，只对正增量按 PID 累加，并容忍 2 轮短连接抖动后清理。

## 数据目录

默认 `%LOCALAPPDATA%\BaokanSecurity`（非 Windows 为 `~/.local/share/baokan-security`）：

```text
BaokanSecurity/
├── config.json          # 配置、弹窗黑名单、右键禁用备份
└── quarantine/          # <id>.qtn 归档文件 + <id>.json 元数据
```

## 可在非 Windows 上验证什么

- `cargo test -p baokan-core`：规则引擎、扫描器、路径保护、哈希、云查询降级等单元测试
- `cargo check --target x86_64-pc-windows-gnu -p baokan-core`：验证全部 Win32 模块类型与调用签名
- `cargo check --workspace`：验证桌面端与前端配置一致性

实际运行五类防护功能需在 Windows 10/11 上执行 `cargo run -p baokan-desktop`。
