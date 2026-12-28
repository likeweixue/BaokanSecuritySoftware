//! 系统关键路径保护（"不碰系统关键文件"红线）
//!
//! 所有删除、隔离、覆盖、关闭窗口、禁用右键等破坏性操作，都必须先经过本模块校验。
//! 扫描本身允许读取这些路径以便排查，但不会对其执行任何变更。

use crate::error::{BaokanError, Result};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, serde::Serialize)]
pub struct GuardDecision {
    pub allowed: bool,
    pub reason: Option<String>,
}

/// 大小写不敏感的路径规范化（Windows 场景）
fn normalize(path: &Path) -> String {
    let s = path.to_string_lossy().replace('/', "\\");
    let mut out = String::with_capacity(s.len());
    let mut prev_was_sep = false;
    for c in s.chars() {
        if c == '\\' {
            if !prev_was_sep {
                out.push('\\');
            }
            prev_was_sep = true;
        } else {
            out.extend(c.to_lowercase());
            prev_was_sep = false;
        }
    }
    // 去掉 UNC 前缀前面的多余分隔符影响
    out.trim_end_matches('\\').to_string()
}

fn protected_prefixes() -> Vec<String> {
    let root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_string());
    let program_files = std::env::var("ProgramFiles").unwrap_or_else(|_| r"C:\Program Files".to_string());
    let program_files_x86 = std::env::var("ProgramFiles(x86)")
        .unwrap_or_else(|_| r"C:\Program Files (x86)".to_string());
    let mut list = vec![
        normalize(Path::new(&root)),
        normalize(Path::new(&program_files)),
        normalize(Path::new(&program_files_x86)),
        r"c:\boot".to_string(),
        r"c:\efi".to_string(),
        r"c:\bootmgr".to_string(),
        r"c:\bootmgr.efi".to_string(),
        r"c:\pagefile.sys".to_string(),
        r"c:\hiberfil.sys".to_string(),
        r"c:\swapfile.sys".to_string(),
        r"c:\$recycle.bin".to_string(),
        r"c:\system volume information".to_string(),
    ];
    // 常见系统盘符下的启动文件
    for drive in ['C', 'D', 'E', 'F'] {
        list.push(format!("{drive}:\\bootmgr"));
        list.push(format!("{drive}:\\boot"));
        list.push(format!("{drive}:\\efi"));
    }
    #[cfg(not(windows))]
    {
        list.extend([
            "/system".to_string(),
            "/usr".to_string(),
            "/bin".to_string(),
            "/sbin".to_string(),
            "/etc".to_string(),
            "/dev".to_string(),
            "/proc".to_string(),
            "/lib".to_string(),
            "/library".to_string(),
        ]);
    }
    list
}

/// 判断路径是否属于禁止变更的系统关键区域
pub fn check_path(path: &Path, extra_protected: &[PathBuf]) -> GuardDecision {
    if path.as_os_str().is_empty() {
        return GuardDecision {
            allowed: false,
            reason: Some("路径为空".to_string()),
        };
    }
    let target = normalize(path);

    // 保护当前运行的可执行文件自身
    if let Ok(self_exe) = std::env::current_exe() {
        let self_path = normalize(&self_exe);
        if target == self_path {
            return GuardDecision {
                allowed: false,
                reason: Some("禁止操作堡坎安全软件自身程序".to_string()),
            };
        }
    }

    for extra in extra_protected {
        let p = normalize(extra);
        if target == p || target.starts_with(&format!("{p}\\")) {
            return GuardDecision {
                allowed: false,
                reason: Some("路径位于受保护的应用数据区".to_string()),
            };
        }
    }

    for prefix in protected_prefixes() {
        if target == prefix
            || target.starts_with(&format!("{prefix}\\"))
            // 非 Windows 平台也用反斜杠统一化后的前缀比较
            || (cfg!(not(windows)) && target.starts_with(&prefix))
        {
            return GuardDecision {
                allowed: false,
                reason: Some(format!("系统关键路径受保护：{prefix}")),
            };
        }
    }

    GuardDecision {
        allowed: true,
        reason: None,
    }
}

/// 破坏性操作前置校验，不通过直接返回错误
pub fn ensure_safe(path: &Path, extra_protected: &[PathBuf]) -> Result<()> {
    let decision = check_path(path, extra_protected);
    if decision.allowed {
        Ok(())
    } else {
        Err(BaokanError::Protected(
            decision.reason.unwrap_or_else(|| "路径受保护".to_string()),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn protects_windows_system_paths() {
        let decision = check_path(Path::new(r"C:\Windows\System32\kernel32.dll"), &[]);
        assert!(!decision.allowed, "系统目录必须被保护");
        assert!(decision.reason.unwrap().contains("系统关键路径"));
    }

    #[test]
    fn allows_user_documents() {
        let decision = check_path(Path::new(r"C:\Users\likeweixue\Desktop\test.txt"), &[]);
        assert!(decision.allowed);
    }

    #[test]
    fn respects_extra_protected() {
        let extra = vec![PathBuf::from("/tmp/baokan/quarantine")];
        let decision = check_path(Path::new("/tmp/baokan/quarantine/file.qtn"), &extra);
        assert!(!decision.allowed);
    }
}
