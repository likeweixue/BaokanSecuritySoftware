use crate::error::Result;
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};

/// 弹窗匹配方式
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PopupMatch {
    /// 窗口标题包含关键字（不区分大小写）
    TitleContains,
    /// 进程路径包含关键字
    ProcessPathContains,
    /// 窗口类名精确匹配（不区分大小写）
    ClassEquals,
    /// 窗口句柄（重启后失效，仅当次会话有效）
    Hwnd,
}

/// 用户自定义的弹窗管控规则
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PopupRule {
    pub key: String,
    pub match_type: PopupMatch,
    pub pattern: String,
    pub note: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    pub created_at: String,
}

fn default_true() -> bool {
    true
}

/// 被禁用的右键菜单扩展备份（用于一键恢复）
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DisabledHandler {
    /// 注册表完整路径，如 HKCU\Software\Classes\*\shellex\ContextMenuHandlers\XXX
    pub reg_path: String,
    /// 禁用后实际存在的键名（原名 + __baokan_disabled）
    pub disabled_key: String,
    /// 扩展显示名
    pub display_name: String,
    /// 原始 CLSID
    pub clsid: String,
    pub disabled_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BaokanConfig {
    /// 数据目录（隔离区、配置、日志）
    pub data_dir: PathBuf,
    /// 单文件内容特征扫描上限（MB），超过仅做哈希比对
    pub max_scan_file_size_mb: u64,
    /// 单次目录扫描文件数上限
    pub max_scan_files: usize,
    /// 扫描排除路径
    pub excluded_paths: Vec<String>,
    /// 是否自动关闭命中规则的广告弹窗
    pub popup_auto_close: bool,
    /// 弹窗黑名单
    pub popup_rules: Vec<PopupRule>,
    /// 被禁用的右键菜单项备份
    pub disabled_handlers: Vec<DisabledHandler>,
    /// 是否启用可选云哈希查询（仅上传 SHA-256，不上传文件内容）
    pub cloud_lookup_enabled: bool,
    pub cloud_endpoint: String,
    /// 文件毁灭时的覆盖遍数（0=不覆盖直接删除，1=填零，3=零/FF/随机）
    pub secure_wipe_passes: u8,
}

impl Default for BaokanConfig {
    fn default() -> Self {
        let data_dir = default_data_dir();
        Self {
            data_dir,
            max_scan_file_size_mb: 64,
            max_scan_files: 200_000,
            excluded_paths: vec![],
            popup_auto_close: false,
            popup_rules: Vec::new(),
            disabled_handlers: Vec::new(),
            cloud_lookup_enabled: false,
            cloud_endpoint: "https://www.virustotal.com/api/v3/files/".to_string(),
            secure_wipe_passes: 1,
        }
    }
}

pub fn default_data_dir() -> PathBuf {
    #[cfg(windows)]
    {
        if let Ok(local) = std::env::var("LOCALAPPDATA") {
            return PathBuf::from(local).join("BaokanSecurity");
        }
    }
    #[cfg(not(windows))]
    {
        if let Ok(home) = std::env::var("HOME") {
            return PathBuf::from(home)
                .join(".local")
                .join("share")
                .join("baokan-security");
        }
    }
    PathBuf::from("./baokan-data")
}

impl BaokanConfig {
    pub fn config_path(&self) -> PathBuf {
        self.data_dir.join("config.json")
    }

    pub fn quarantine_dir(&self) -> PathBuf {
        self.data_dir.join("quarantine")
    }

    pub fn load() -> Result<Self> {
        let default = Self::default();
        let path = default.config_path();
        if !path.exists() {
            fs::create_dir_all(&default.data_dir)?;
            fs::create_dir_all(default.quarantine_dir())?;
            default.save()?;
            return Ok(default);
        }
        let content = fs::read_to_string(&path)?;
        let mut cfg: BaokanConfig = serde_json::from_str(&content)?;
        // 老版本配置文件可能缺少字段时保持默认目录
        if cfg.data_dir.as_os_str().is_empty() {
            cfg.data_dir = default.data_dir;
        }
        Ok(cfg)
    }

    pub fn save(&self) -> Result<()> {
        fs::create_dir_all(&self.data_dir)?;
        fs::create_dir_all(self.quarantine_dir())?;
        fs::write(self.config_path(), serde_json::to_string_pretty(self)?)?;
        Ok(())
    }

    /// 返回破坏性操作需要额外保护的路径集合
    pub fn protected_paths(&self) -> Vec<PathBuf> {
        vec![self.data_dir.clone()]
    }

    pub fn is_excluded(&self, path: &Path) -> bool {
        let target = path.to_string_lossy().to_lowercase().replace('/', "\\");
        self.excluded_paths.iter().any(|ex| {
            let ex = ex.trim().to_lowercase().replace('/', "\\");
            !ex.is_empty() && target.starts_with(&ex)
        })
    }
}

pub fn now_iso() -> String {
    chrono::Local::now().to_rfc3339()
}
