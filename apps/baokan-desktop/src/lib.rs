//! 堡坎安全软件桌面端（Tauri v2 命令桥接层）
//! 所有实际逻辑都在 baokan-core，界面只负责展示与触发。

use baokan_core::cloud::{lookup_hash, CloudLookupResult};
use baokan_core::config::{BaokanConfig, PopupRule};
use baokan_core::model::{
    ContextHandler, DestroyInspection, DestroyOptions, DestroyReport, PopupCloseResult,
    PopupWindow, TrafficSnapshot,
};
use baokan_core::quarantine::{self, QuarantineItem};
use baokan_core::signature::{RuleSummary, ScanOptions, ScanReport, Scanner};
use baokan_core::{EngineInfo, ENGINE_VERSION};
use std::path::PathBuf;
use std::sync::{Mutex, OnceLock};
use tauri::{Manager, State};

struct AppState {
    config: Mutex<BaokanConfig>,
}

impl AppState {
    fn config_clone(&self) -> Result<BaokanConfig, String> {
        self.config
            .lock()
            .map(|c| c.clone())
            .map_err(|e| format!("配置读取失败: {e}"))
    }
}

static APP_STATE: OnceLock<AppState> = OnceLock::new();

/// 展开常用 Windows 环境变量与 ~，让用户在输入框里可以直接填 %USERPROFILE%\Desktop
fn expand_path(raw: &str) -> PathBuf {
    let mut s = raw.trim().trim_matches('"').to_string();
    if s == "~" || s.starts_with("~/") || s.starts_with("~\\") {
        if let Ok(home) = std::env::var("USERPROFILE").or_else(|_| std::env::var("HOME")) {
            s = format!("{home}{}", &s[1..]);
        }
    }
    for (k, v) in [
        ("%USERPROFILE%", "USERPROFILE"),
        ("%LOCALAPPDATA%", "LOCALAPPDATA"),
        ("%APPDATA%", "APPDATA"),
        ("%TEMP%", "TEMP"),
        ("%TMP%", "TMP"),
        ("%SystemDrive%", "SystemDrive"),
    ] {
        if let Ok(val) = std::env::var(v) {
            s = s.replace(k, &val);
        }
    }
    PathBuf::from(s)
}

fn cfg_err(e: impl std::fmt::Display) -> String {
    e.to_string()
}

#[tauri::command]
fn engine_info(state: State<'_, AppState>) -> Result<EngineInfo, String> {
    let cfg = state.config_clone()?;
    let scanner = Scanner::new(cfg.clone()).map_err(cfg_err)?;
    Ok(EngineInfo {
        name: "堡坎安全软件".into(),
        version: ENGINE_VERSION.into(),
        platform: std::env::consts::OS.into(),
        arch: std::env::consts::ARCH.into(),
        user_mode_only: true,
        data_dir: cfg.data_dir.display().to_string(),
        rules: scanner.rule_summary(),
    })
}

#[tauri::command]
fn get_config(state: State<'_, AppState>) -> Result<BaokanConfig, String> {
    state.config_clone()
}

#[tauri::command]
fn save_config(config: BaokanConfig, state: State<'_, AppState>) -> Result<(), String> {
    config.save().map_err(cfg_err)?;
    *state.config.lock().map_err(|e| e.to_string())? = config;
    Ok(())
}

#[tauri::command]
fn reload_rules(state: State<'_, AppState>) -> Result<Vec<RuleSummary>, String> {
    let cfg = state.config_clone()?;
    let mut scanner = Scanner::new(cfg).map_err(cfg_err)?;
    scanner.reload_rules().map_err(cfg_err)?;
    Ok(scanner.rule_summary())
}

#[tauri::command]
fn scan_path(
    target: String,
    recursive: bool,
    auto_quarantine: bool,
    state: State<'_, AppState>,
) -> Result<ScanReport, String> {
    let cfg = state.config_clone()?;
    let scanner = Scanner::new(cfg).map_err(cfg_err)?;
    let path = expand_path(&target);
    let options = ScanOptions {
        recursive,
        auto_quarantine,
        max_files: None,
    };
    scanner.scan_path(&path, &options, None).map_err(cfg_err)
}

#[tauri::command]
fn cloud_lookup(sha256: String, state: State<'_, AppState>) -> Result<CloudLookupResult, String> {
    let cfg = state.config_clone()?;
    let api_key = std::env::var("BAOKAN_VT_API_KEY").ok();
    Ok(lookup_hash(
        &sha256,
        cfg.cloud_lookup_enabled,
        &cfg.cloud_endpoint,
        api_key.as_deref(),
    ))
}

#[tauri::command]
fn list_quarantine(state: State<'_, AppState>) -> Result<Vec<QuarantineItem>, String> {
    let cfg = state.config_clone()?;
    quarantine::list(&cfg).map_err(cfg_err)
}

#[tauri::command]
fn restore_quarantine(id: String, state: State<'_, AppState>) -> Result<String, String> {
    let cfg = state.config_clone()?;
    quarantine::restore(&id, &cfg)
        .map(|p| p.display().to_string())
        .map_err(cfg_err)
}

#[tauri::command]
fn delete_quarantine(id: String, state: State<'_, AppState>) -> Result<(), String> {
    let cfg = state.config_clone()?;
    quarantine::delete(&id, &cfg).map_err(cfg_err)
}

#[tauri::command]
fn empty_quarantine(state: State<'_, AppState>) -> Result<usize, String> {
    let cfg = state.config_clone()?;
    quarantine::clear(&cfg).map_err(cfg_err)
}

// ---------- 以下为 Windows 用户态能力 ----------

#[cfg(not(windows))]
fn unsupported() -> String {
    "此功能仅支持 Windows 端（当前为跨平台编译校验环境）".into()
}

#[cfg(windows)]
#[allow(dead_code)]
fn unsupported() -> String {
    "功能暂不可用".into()
}

#[tauri::command]
fn traffic_snapshot() -> Result<TrafficSnapshot, String> {
    #[cfg(windows)]
    {
        baokan_core::windows::traffic::snapshot().map_err(cfg_err)
    }
    #[cfg(not(windows))]
    {
        Err(unsupported())
    }
}

#[tauri::command]
fn list_popups(state: State<'_, AppState>) -> Result<Vec<PopupWindow>, String> {
    #[cfg(windows)]
    {
        let cfg = state.config_clone()?;
        baokan_core::windows::popup::list_popups(&cfg).map_err(cfg_err)
    }
    #[cfg(not(windows))]
    {
        let _ = state;
        Err(unsupported())
    }
}

#[tauri::command]
fn close_popup(
    hwnd: String,
    state: State<'_, AppState>,
) -> Result<PopupCloseResult, String> {
    #[cfg(windows)]
    {
        let cfg = state.config_clone()?;
        baokan_core::windows::popup::close_popup(&hwnd, &cfg).map_err(cfg_err)
    }
    #[cfg(not(windows))]
    {
        let _ = (hwnd, state);
        Err(unsupported())
    }
}

#[tauri::command]
fn minimize_popup(
    hwnd: String,
    state: State<'_, AppState>,
) -> Result<PopupCloseResult, String> {
    #[cfg(windows)]
    {
        let cfg = state.config_clone()?;
        baokan_core::windows::popup::minimize_popup(&hwnd, &cfg).map_err(cfg_err)
    }
    #[cfg(not(windows))]
    {
        let _ = (hwnd, state);
        Err(unsupported())
    }
}

#[tauri::command]
fn popup_auto_close(state: State<'_, AppState>) -> Result<Vec<PopupCloseResult>, String> {
    #[cfg(windows)]
    {
        let cfg = state.config_clone()?;
        baokan_core::windows::popup::auto_close(&cfg).map_err(cfg_err)
    }
    #[cfg(not(windows))]
    {
        let _ = state;
        Err(unsupported())
    }
}

#[tauri::command]
fn add_popup_rule(rule: PopupRule, state: State<'_, AppState>) -> Result<(), String> {
    let mut cfg = state.config_clone()?;
    cfg.popup_rules.push(rule);
    cfg.save().map_err(cfg_err)?;
    *state.config.lock().map_err(|e| e.to_string())? = cfg;
    Ok(())
}

#[tauri::command]
fn remove_popup_rule(key: String, state: State<'_, AppState>) -> Result<(), String> {
    let mut cfg = state.config_clone()?;
    cfg.popup_rules.retain(|r| r.key != key);
    cfg.save().map_err(cfg_err)?;
    *state.config.lock().map_err(|e| e.to_string())? = cfg;
    Ok(())
}

#[tauri::command]
fn list_context_handlers(
    state: State<'_, AppState>,
) -> Result<Vec<ContextHandler>, String> {
    #[cfg(windows)]
    {
        let cfg = state.config_clone()?;
        baokan_core::windows::context_menu::list_handlers(&cfg).map_err(cfg_err)
    }
    #[cfg(not(windows))]
    {
        let _ = state;
        Err(unsupported())
    }
}

#[tauri::command]
fn toggle_context_handler(
    reg_path: String,
    enable: bool,
    state: State<'_, AppState>,
) -> Result<String, String> {
    #[cfg(windows)]
    {
        let mut cfg = state.config_clone()?;
        let msg = baokan_core::windows::context_menu::toggle_handler(&mut cfg, &reg_path, enable)
            .map_err(cfg_err)?;
        *state.config.lock().map_err(|e| e.to_string())? = cfg;
        Ok(msg)
    }
    #[cfg(not(windows))]
    {
        let _ = (reg_path, enable, state);
        Err(unsupported())
    }
}

#[tauri::command]
fn inspect_destroy(
    path: String,
    state: State<'_, AppState>,
) -> Result<DestroyInspection, String> {
    #[cfg(windows)]
    {
        let cfg = state.config_clone()?;
        baokan_core::windows::destroy::inspect_file(&expand_path(&path), &cfg).map_err(cfg_err)
    }
    #[cfg(not(windows))]
    {
        let _ = (path, state);
        Err(unsupported())
    }
}

#[tauri::command]
fn destroy_file(
    path: String,
    options: DestroyOptions,
    state: State<'_, AppState>,
) -> Result<DestroyReport, String> {
    #[cfg(windows)]
    {
        let cfg = state.config_clone()?;
        baokan_core::windows::destroy::destroy_file(&expand_path(&path), options, &cfg)
            .map_err(cfg_err)
    }
    #[cfg(not(windows))]
    {
        let _ = (path, options, state);
        Err(unsupported())
    }
}

#[tauri::command]
fn reveal_data_dir(state: State<'_, AppState>) -> Result<String, String> {
    let cfg = state.config_clone()?;
    Ok(cfg.data_dir.display().to_string())
}

pub fn run() {
    let cfg = BaokanConfig::load().expect("初始化堡坎配置目录失败");
    let _ = APP_STATE.set(AppState {
        config: Mutex::new(cfg),
    });
    tauri::Builder::default()
        .invoke_handler(tauri::generate_handler![
            engine_info,
            get_config,
            save_config,
            reload_rules,
            scan_path,
            cloud_lookup,
            list_quarantine,
            restore_quarantine,
            delete_quarantine,
            empty_quarantine,
            traffic_snapshot,
            list_popups,
            close_popup,
            minimize_popup,
            popup_auto_close,
            add_popup_rule,
            remove_popup_rule,
            list_context_handlers,
            toggle_context_handler,
            inspect_destroy,
            destroy_file,
            reveal_data_dir,
        ])
        .setup(|app| {
            let _ = app.get_webview_window("main");
            Ok(())
        })
        .run(tauri::generate_context!())
        .expect("启动堡坎安全软件失败");
}
