//! 跨平台共享的数据传输对象（供 Tauri 命令签名与 Windows 模块共同使用）

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize)]
pub struct ProcessTraffic {
    pub pid: u32,
    pub process_name: String,
    pub process_path: String,
    pub bytes_sent: u64,
    pub bytes_received: u64,
    pub connections: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct InterfaceTraffic {
    pub name: String,
    pub index: u32,
    pub bytes_sent: u64,
    pub bytes_received: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct TrafficSnapshot {
    pub timestamp: String,
    pub processes: Vec<ProcessTraffic>,
    pub interfaces: Vec<InterfaceTraffic>,
    pub total_bytes_sent: u64,
    pub total_bytes_received: u64,
    pub note: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct PopupWindow {
    pub hwnd: String,
    pub title: String,
    pub class_name: String,
    pub pid: u32,
    pub process_name: String,
    pub process_path: String,
    pub topmost: bool,
    pub suspicious: bool,
    pub suspicion_reason: String,
    pub matched_rule: Option<String>,
    pub width: i32,
    pub height: i32,
}

#[derive(Debug, Clone, Serialize)]
pub struct PopupCloseResult {
    pub hwnd: String,
    pub title: String,
    pub closed: bool,
    pub reason: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum HandlerRisk {
    System,
    Normal,
    Suspicious,
    Missing,
}

#[derive(Debug, Clone, Serialize)]
pub struct ContextHandler {
    pub reg_path: String,
    pub hive: String,
    pub subkey_path: String,
    pub key_name: String,
    pub clsid: String,
    pub display_name: String,
    pub dll_path: String,
    pub risk: HandlerRisk,
    pub risk_reason: String,
    pub disabled: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct LockingProcess {
    pub pid: u32,
    pub process_name: String,
    pub app_name: String,
    pub service_name: String,
    pub restartable: bool,
    pub trusted: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct DestroyInspection {
    pub path: String,
    pub exists: bool,
    pub is_file: bool,
    pub size: u64,
    pub guarded: bool,
    pub guard_reason: Option<String>,
    pub locks: Vec<LockingProcess>,
    pub can_wipe: bool,
    pub advice: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DestroyOptions {
    pub wipe_passes: u8,
    pub close_locks: bool,
    pub quarantine_backup: bool,
}

impl Default for DestroyOptions {
    fn default() -> Self {
        Self {
            wipe_passes: 1,
            close_locks: false,
            quarantine_backup: false,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct DestroyReport {
    pub path: String,
    pub success: bool,
    pub method: String,
    pub bytes_wiped: u64,
    pub locks: Vec<LockingProcess>,
    pub backup_id: Option<String>,
    pub message: String,
}
