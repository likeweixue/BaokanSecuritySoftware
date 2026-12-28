//! 右键管理：枚举资源管理器 Shell 扩展（ContextMenuHandlers），
//! 支持可逆禁用/恢复（重命名注册表键，保留原始 CLSID，不删除用户数据）。

use super::{last_win_error, pcwstr, to_wide, wide_to_string};
use crate::config::{now_iso, BaokanConfig, DisabledHandler};
use crate::error::{BaokanError, Result};
use crate::model::{ContextHandler, HandlerRisk};
use windows::core::PWSTR;
use windows::Win32::Foundation::ERROR_SUCCESS;
use windows::Win32::System::Registry::{
    RegCloseKey, RegEnumKeyExW, RegOpenKeyExW, RegQueryValueExW, RegRenameKey, HKEY,
    HKEY_CLASSES_ROOT, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_READ, KEY_SET_VALUE,
    REG_SAM_FLAGS,
};

const DISABLED_SUFFIX: &str = "__baokan_disabled";

const CLASS_ROOTS: &[&str] = &[
    r"Software\Classes\*\shellex\ContextMenuHandlers",
    r"Software\Classes\Directory\shellex\ContextMenuHandlers",
    r"Software\Classes\Directory\Background\shellex\ContextMenuHandlers",
    r"Software\Classes\Folder\shellex\ContextMenuHandlers",
    r"Software\Classes\Drive\shellex\ContextMenuHandlers",
    r"Software\Classes\AllFilesystemObjects\shellex\ContextMenuHandlers",
    r"Software\Classes\exefile\shellex\ContextMenuHandlers",
];

fn hive_from_str(hive: &str) -> Option<HKEY> {
    match hive.to_uppercase().as_str() {
        "HKCU" | "HKEY_CURRENT_USER" => Some(HKEY_CURRENT_USER),
        "HKLM" | "HKEY_LOCAL_MACHINE" => Some(HKEY_LOCAL_MACHINE),
        _ => None,
    }
}

fn open_key(root: HKEY, path: &str) -> Option<HKEY> {
    open_key_with_access(root, path, KEY_READ)
}

fn open_key_with_access(root: HKEY, path: &str, access: REG_SAM_FLAGS) -> Option<HKEY> {
    let wide = to_wide(path);
    let mut key = HKEY::default();
    unsafe {
        if RegOpenKeyExW(root, pcwstr(&wide), None, access, &mut key) != ERROR_SUCCESS {
            return None;
        }
    }
    Some(key)
}

fn read_default_value(key: HKEY) -> Option<String> {
    let mut buf = [0u8; 4096];
    let mut len = buf.len() as u32;
    unsafe {
        if RegQueryValueExW(key, None, None, None, Some(buf.as_mut_ptr()), Some(&mut len))
            != ERROR_SUCCESS
        {
            return None;
        }
    }
    let units = (len as usize) / 2;
    let wide: Vec<u16> = buf[..units * 2]
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .collect();
    let value = wide_to_string(&wide);
    if value.is_empty() {
        None
    } else {
        Some(value)
    }
}

fn enum_subkeys(key: HKEY) -> Vec<String> {
    let mut names = Vec::new();
    let mut idx = 0u32;
    loop {
        let mut buf = [0u16; 256];
        let mut len = buf.len() as u32;
        unsafe {
            if RegEnumKeyExW(
                key,
                idx,
                Some(PWSTR(buf.as_mut_ptr())),
                &mut len,
                None,
                None,
                None,
                None,
            ) != ERROR_SUCCESS
            {
                break;
            }
        }
        names.push(wide_to_string(&buf));
        idx += 1;
        if idx > 4096 {
            break;
        }
    }
    names
}

fn resolve_clsid(clsid: &str) -> (String, String) {
    let clean = clsid.trim();
    if !clean.starts_with('{') || !clean.ends_with('}') {
        return (String::new(), String::new());
    }
    let base = format!(r"Software\Classes\CLSID\{clean}");
    unsafe {
        let Some(key) = open_key(HKEY_CLASSES_ROOT, &base) else {
            return (String::new(), String::new());
        };
        let display = read_default_value(key).unwrap_or_default();
        let _ = RegCloseKey(key);

        let inproc = format!(r"{base}\InprocServer32");
        let dll = open_key(HKEY_CLASSES_ROOT, &inproc)
            .and_then(|k| {
                let v = read_default_value(k);
                let _ = RegCloseKey(k);
                v
            })
            .unwrap_or_default();
        (display, dll)
    }
}

fn assess_risk(display: &str, dll: &str) -> (HandlerRisk, String) {
    let root = std::env::var("SystemRoot")
        .unwrap_or_else(|_| r"C:\Windows".to_string())
        .to_lowercase();
    let d = dll.to_lowercase().replace('/', "\\");
    let name = display.to_lowercase();

    if !d.is_empty() && !std::path::Path::new(dll).exists() {
        return (
            HandlerRisk::Missing,
            "扩展 DLL 文件不存在，疑似卸载残留".into(),
        );
    }
    if d.starts_with(&format!("{root}\\")) {
        return (HandlerRisk::System, "位于系统目录的内置扩展".into());
    }
    if d.contains("\\appdata\\") || d.contains("\\temp\\") || d.contains("\\programdata\\") {
        return (
            HandlerRisk::Suspicious,
            "扩展 DLL 位于用户可写目录，流氓软件常用位置".into(),
        );
    }
    if display.is_empty() || ["广告", "推广", "弹窗", "推荐", "ad", "promo", "sponsor"].iter().any(|k| name.contains(k)) {
        return (HandlerRisk::Suspicious, "缺少显示名或名称含推广特征".into());
    }
    (HandlerRisk::Normal, "常规第三方扩展".into())
}

/// 枚举 HKCU / HKLM 下所有资源管理器右键菜单扩展
pub fn list_handlers(cfg: &BaokanConfig) -> Result<Vec<ContextHandler>> {
    let mut result = Vec::new();
    let disabled_keys: std::collections::HashSet<&str> = cfg
        .disabled_handlers
        .iter()
        .map(|d| d.reg_path.as_str())
        .collect();

    for (hive_name, root) in [("HKCU", HKEY_CURRENT_USER), ("HKLM", HKEY_LOCAL_MACHINE)] {
        for class_root in CLASS_ROOTS {
            let Some(parent_key) = open_key(root, class_root) else {
                continue;
            };
            let names = enum_subkeys(parent_key);
            unsafe { let _ = RegCloseKey(parent_key); }

            for name in names {
                let is_disabled = name.ends_with(DISABLED_SUFFIX);
                let original_name = name
                    .strip_suffix(DISABLED_SUFFIX)
                    .unwrap_or(&name)
                    .to_string();
                let original_path = format!("{hive_name}\\{class_root}\\{original_name}");
                let subkey_path = format!("{class_root}\\{name}");

                let Some(handler_key) = open_key(root, &subkey_path) else {
                    continue;
                };
                let clsid = read_default_value(handler_key).unwrap_or_default();
                unsafe { let _ = RegCloseKey(handler_key); }

                // 有些扩展键下没有默认值，而是以 CLSID 作为子键名
                let clsid = if clsid.is_empty() {
                    open_key(root, &subkey_path)
                        .map(|k| {
                            let names = enum_subkeys(k);
                            unsafe { let _ = RegCloseKey(k); }
                            names
                        })
                        .unwrap_or_default()
                        .into_iter()
                        .find(|s| s.starts_with('{') && s.ends_with('}'))
                        .unwrap_or_default()
                } else {
                    clsid
                };
                let (display_name, dll_path) = if clsid.is_empty() {
                    (String::new(), String::new())
                } else {
                    resolve_clsid(&clsid)
                };
                let (risk, risk_reason) = assess_risk(&display_name, &dll_path);
                result.push(ContextHandler {
                    reg_path: original_path.clone(),
                    hive: hive_name.to_string(),
                    subkey_path: subkey_path.clone(),
                    key_name: original_name.clone(),
                    clsid,
                    display_name: if display_name.is_empty() {
                        original_name.clone()
                    } else {
                        display_name
                    },
                    dll_path,
                    risk,
                    risk_reason,
                    disabled: is_disabled || disabled_keys.contains(original_path.as_str()),
                });
            }
        }
    }
    result.sort_by(|a, b| {
        b.disabled
            .cmp(&a.disabled)
            .then(a.hive.cmp(&b.hive))
            .then(a.reg_path.cmp(&b.reg_path))
    });
    Ok(result)
}

fn split_reg_path(reg_path: &str) -> Result<(String, String, String)> {
    // 形如 HKCU\Software\Classes\*\shellex\ContextMenuHandlers\Foo
    let mut parts = reg_path.splitn(2, '\\');
    let hive = parts.next().unwrap_or("").to_string();
    let tail = parts.next().unwrap_or("").to_string();
    let (parent, key) = match tail.rsplit_once('\\') {
        Some((p, k)) => (p.to_string(), k.to_string()),
        None => return Err(BaokanError::Other("右键扩展路径格式错误".into())),
    };
    if hive_from_str(&hive).is_none() || key.is_empty() {
        return Err(BaokanError::Other("右键扩展路径格式错误".into()));
    }
    Ok((hive, parent, key))
}

/// 禁用或恢复一个右键菜单扩展（重命名键，可逆）
pub fn toggle_handler(cfg: &mut BaokanConfig, reg_path: &str, enable: bool) -> Result<String> {
    let (hive, parent, key) = split_reg_path(reg_path)?;
    let root = hive_from_str(&hive).ok_or_else(|| BaokanError::Other("不支持的注册表根键".into()))?;

    if enable {
        let pos = cfg
            .disabled_handlers
            .iter()
            .position(|d| d.reg_path.eq_ignore_ascii_case(reg_path))
            .ok_or_else(|| BaokanError::NotFound(format!("备份记录 {reg_path}")))?;
        let disabled_key = cfg.disabled_handlers[pos].disabled_key.clone();
        let parent_key = open_key_with_access(root, &parent, KEY_READ | KEY_SET_VALUE)
            .ok_or_else(|| BaokanError::Windows("无法打开注册表父键（可能需要管理员权限）".into()))?;
        let from = to_wide(&disabled_key);
        let to = to_wide(&key);
        let rc = unsafe { RegRenameKey(parent_key, pcwstr(&from), pcwstr(&to)) };
        unsafe { let _ = RegCloseKey(parent_key); }
        if rc != ERROR_SUCCESS {
            return Err(BaokanError::Windows(format!("恢复失败: {}", last_win_error())));
        }
        cfg.disabled_handlers.remove(pos);
        cfg.save()?;
        Ok(format!("已恢复右键菜单项：{key}"))
    } else {
        // 不允许禁用系统内置扩展
        let current = list_handlers(cfg)?;
        let target = current
            .iter()
            .find(|h| h.reg_path.eq_ignore_ascii_case(reg_path))
            .ok_or_else(|| BaokanError::NotFound(reg_path.to_string()))?;
        if target.disabled {
            return Err(BaokanError::Other("该扩展已处于禁用状态".into()));
        }
        if target.risk == HandlerRisk::System {
            return Err(BaokanError::Protected(
                "系统内置右键扩展受保护，禁止禁用".into(),
            ));
        }
        let backup_key = format!("{key}{DISABLED_SUFFIX}");
        let parent_key = open_key_with_access(root, &parent, KEY_READ | KEY_SET_VALUE)
            .ok_or_else(|| BaokanError::Windows("无法打开注册表父键（可能需要管理员权限）".into()))?;
        let from = to_wide(&key);
        let to = to_wide(&backup_key);
        let rc = unsafe { RegRenameKey(parent_key, pcwstr(&from), pcwstr(&to)) };
        unsafe { let _ = RegCloseKey(parent_key); }
        if rc != ERROR_SUCCESS {
            return Err(BaokanError::Windows(format!("禁用失败（需要管理员权限？）: {}", last_win_error())));
        }
        cfg.disabled_handlers.retain(|d| !d.reg_path.eq_ignore_ascii_case(reg_path));
        cfg.disabled_handlers.push(DisabledHandler {
            reg_path: reg_path.to_string(),
            disabled_key: format!("{parent}\\{backup_key}"),
            display_name: target.display_name.clone(),
            clsid: target.clsid.clone(),
            disabled_at: now_iso(),
        });
        cfg.save()?;
        Ok(format!("已禁用右键菜单项：{}（可随时恢复）", target.display_name))
    }
}
