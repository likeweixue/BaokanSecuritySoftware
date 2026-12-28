# 更新日志

## v0.1.0 — 2026-12-28

首个用户态 MVP，纪念第一份代码推送至 `likeweixue/BaokanSecuritySoftware`。

### 新增
- **核心引擎 `baokan-core`（Rust）**
  - YARA 子集规则解析器（meta / strings / condition，含布尔表达式与十六进制通配符）
  - ClamAV HDB / LDB 特征导入、公开 IOC 哈希清单、EICAR 无害内置基线规则
  - 流式 SHA-256 哈希与可配置大小上限的内容特征扫描
  - 隔离区：归档校验、按原路径还原、单项/全部清除
  - 系统关键路径保护（`guard.rs`），所有破坏性操作前置校验
  - 可选云哈希查询（默认关闭，仅上传 SHA-256）
- **Windows 用户态模块（无驱动）**
  - 流量监控：`GetExtendedTcpTable` + `GetPerTcpConnectionEStats` + `GetIfTable2`
  - 弹窗管理：`EnumWindows` 窗口枚举、可疑度判断、关闭/最小化/黑名单规则
  - 右键管理：Shell 扩展枚举、风险分级、注册表键重命名式可逆禁用/恢复
  - 文件毁灭：Restart Manager 查占用、1/3 遍安全覆盖、`FileDispositionInfo` 延迟删除
- **桌面端 `baokan-desktop`（Tauri v2 + 原生 HTML/CSS/JS）**
  - 中文界面：概览、病毒扫描、流量监控、弹窗管理、右键管理、文件毁灭、隔离区、设置
  - 22 个 Tauri 命令桥接核心能力；零 npm 依赖
  - 盾形「堡坎护墙」图标（纯 Python 标准库生成）

### 校验
- macOS `cargo test -p baokan-core`：12 项测试全部通过
- macOS `cargo check --workspace`：通过
- Windows `x86_64-pc-windows-gnu` 交叉 `cargo check --workspace`：通过
- 前端 `node --check`：通过

### 已知限制
- UDP 仅显示连接数，无逐进程字节统计；无驱动不做实时行为拦截
- 覆盖擦除不能保证 SSD 物理层完全抹除；禁用部分右键扩展/结束占用进程需管理员权限

---
WorkBuddy & likeweixue
