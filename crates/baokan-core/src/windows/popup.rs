//! 弹窗管理：枚举顶层窗口，识别疑似广告弹窗，支持手动关闭与规则自动关闭。
//! 纯用户态通过 Win32 窗口消息实现，不挂钩、不注入、不拦截系统窗口。

use super::{file_name_from_path, is_trusted_process_path, last_win_error, process_path, wide_to_string};
use crate::config::{BaokanConfig, PopupMatch, PopupRule};
use crate::error::Result;
use crate::model::{PopupCloseResult, PopupWindow};
use windows::core::BOOL;
use windows::Win32::Foundation::{HWND, LPARAM, RECT};
use windows::Win32::UI::WindowsAndMessaging::{
    GetClassNameW, GetWindowLongPtrW, GetWindowRect, GetWindowTextW, GetWindowThreadProcessId,
    IsWindowVisible, PostMessageW, ShowWindow, EnumWindows, GWL_EXSTYLE, SW_MINIMIZE, WM_CLOSE,
    WS_EX_TOOLWINDOW, WS_EX_TOPMOST,
};

const AD_KEYWORDS: &[&str] = &[
    "广告", "推广", "优惠", "促销", "中奖", "免费领", "弹窗", "领取", "立即安装",
    "一键安装", "升级提醒", "新版发布", "赞助", "特惠", "红包", "ad", "advert", "promo", "sponsor",
];

struct EnumCtx<'a> {
    found: Vec<PopupWindow>,
    rules: &'a [PopupRule],
}

/// 枚举当前可见的顶层窗口
pub fn list_popups(cfg: &BaokanConfig) -> Result<Vec<PopupWindow>> {
    let rules: Vec<PopupRule> = cfg
        .popup_rules
        .iter()
        .filter(|r| r.enabled)
        .cloned()
        .collect();
    let mut ctx = EnumCtx {
        found: Vec::new(),
        rules: &rules,
    };
    unsafe {
        let _ = EnumWindows(
            Some(enum_callback),
            LPARAM(&mut ctx as *mut EnumCtx<'_> as isize),
        );
    }
    // 疑似弹窗优先显示
    ctx.found
        .sort_by(|a, b| b.suspicious.cmp(&a.suspicious).then(a.title.cmp(&b.title)));
    Ok(ctx.found)
}

unsafe extern "system" fn enum_callback(hwnd: HWND, lparam: LPARAM) -> BOOL {
    let ctx = &mut *(lparam.0 as *mut EnumCtx<'_>);
    if let Some(item) = inspect_window(hwnd, ctx.rules) {
        ctx.found.push(item);
    }
    true.into()
}

fn inspect_window(hwnd: HWND, rules: &[PopupRule]) -> Option<PopupWindow> {
    unsafe {
        if !IsWindowVisible(hwnd).as_bool() {
            return None;
        }
        let ex_style = GetWindowLongPtrW(hwnd, GWL_EXSTYLE);
        if ex_style & (WS_EX_TOOLWINDOW.0 as isize) != 0 {
            return None; // 工具窗口 / 隐藏宿主
        }
        let mut title_buf = [0u16; 512];
        let title_len = GetWindowTextW(hwnd, &mut title_buf);
        if title_len <= 0 {
            return None;
        }
        let title = wide_to_string(&title_buf);
        let mut class_buf = [0u16; 256];
        let class_len = GetClassNameW(hwnd, &mut class_buf);
        let class_name = if class_len > 0 {
            wide_to_string(&class_buf)
        } else {
            String::new()
        };
        let mut rect = RECT::default();
        if GetWindowRect(hwnd, &mut rect).is_err() {
            return None;
        }
        let width = rect.right - rect.left;
        let height = rect.bottom - rect.top;
        if width < 120 || height < 60 || width > 4000 || height > 3000 {
            return None;
        }
        let mut pid = 0u32;
        GetWindowThreadProcessId(hwnd, Some(&mut pid));
        let path = process_path(pid).unwrap_or_default();
        let process_name = file_name_from_path(&path);
        let topmost = ex_style & (WS_EX_TOPMOST.0 as isize) != 0;

        let mut reasons = Vec::new();
        let lower_title = title.to_lowercase();
        if AD_KEYWORDS.iter().any(|kw| lower_title.contains(kw)) {
            reasons.push("标题含广告/推广关键词".to_string());
        }
        let lower_path = path.to_lowercase();
        if !path.is_empty() && !is_trusted_process_path(&path) {
            if lower_path.contains("\\appdata\\")
                || lower_path.contains("\\temp\\")
                || lower_path.contains("\\programdata\\")
            {
                reasons.push("进程位于用户可写目录".to_string());
            }
            if topmost && class_name.eq_ignore_ascii_case("#32770") {
                reasons.push("非系统进程置顶对话框".to_string());
            }
        }
        let matched_rule = rules
            .iter()
            .find(|r| rule_matches(r, &title, &path, &class_name, hwnd))
            .map(|r| r.key.clone());

        let suspicious = !reasons.is_empty() || matched_rule.is_some();
        Some(PopupWindow {
            hwnd: format!("0x{:X}", hwnd.0 as usize),
            title,
            class_name,
            pid,
            process_name,
            process_path: path,
            topmost,
            suspicious,
            suspicion_reason: reasons.join("；"),
            matched_rule,
            width,
            height,
        })
    }
}

pub fn rule_matches(rule: &PopupRule, title: &str, path: &str, class_name: &str, hwnd: HWND) -> bool {
    let pat = rule.pattern.to_lowercase();
    match rule.match_type {
        PopupMatch::TitleContains => title.to_lowercase().contains(&pat),
        PopupMatch::ProcessPathContains => path.to_lowercase().contains(&pat),
        PopupMatch::ClassEquals => class_name.eq_ignore_ascii_case(&rule.pattern),
        PopupMatch::Hwnd => {
            let target = rule.pattern.trim().trim_start_matches("0x");
            u64::from_str_radix(target, 16)
                .map(|v| v == hwnd.0 as u64)
                .unwrap_or(false)
        }
    }
}

/// 安全校验：绝不关闭系统进程、受信任目录进程与堡坎自身窗口
fn can_close(path: &str, title: &str, cfg: &BaokanConfig) -> std::result::Result<(), String> {
    if title.contains("堡坎安全软件") {
        return Err("禁止关闭堡坎安全软件自身窗口".into());
    }
    if path.is_empty() {
        return Err("无法确认窗口所属进程，已跳过".into());
    }
    if is_trusted_process_path(path) {
        return Err("系统/受信任进程窗口受保护".into());
    }
    let lower = path.to_lowercase().replace('/', "\\");
    if lower.starts_with(&cfg.data_dir.to_string_lossy().to_lowercase().replace('/', "\\")) {
        return Err("禁止关闭堡坎自身相关窗口".into());
    }
    Ok(())
}

pub fn close_popup(hwnd_str: &str, cfg: &BaokanConfig) -> Result<PopupCloseResult> {
    let hwnd_val = u64::from_str_radix(hwnd_str.trim().trim_start_matches("0x"), 16)
        .map_err(|_| crate::error::BaokanError::Other("窗口句柄格式错误".into()))?;
    let hwnd = HWND(hwnd_val as *mut core::ffi::c_void);
    let info = inspect_window(hwnd, &cfg.popup_rules).ok_or_else(|| {
        crate::error::BaokanError::NotFound(format!("窗口 {hwnd_str} 不存在或不可见"))
    })?;
    match can_close(&info.process_path, &info.title, cfg) {
        Ok(()) => unsafe {
            let ok = PostMessageW(Some(hwnd), WM_CLOSE, Default::default(), Default::default()).is_ok();
            Ok(PopupCloseResult {
                hwnd: hwnd_str.to_string(),
                title: info.title,
                closed: ok,
                reason: if ok { "已发送关闭消息".into() } else { last_win_error() },
            })
        },
        Err(reason) => Ok(PopupCloseResult {
            hwnd: hwnd_str.to_string(),
            title: info.title,
            closed: false,
            reason,
        }),
    }
}

pub fn minimize_popup(hwnd_str: &str, cfg: &BaokanConfig) -> Result<PopupCloseResult> {
    let hwnd_val = u64::from_str_radix(hwnd_str.trim().trim_start_matches("0x"), 16)
        .map_err(|_| crate::error::BaokanError::Other("窗口句柄格式错误".into()))?;
    let hwnd = HWND(hwnd_val as *mut core::ffi::c_void);
    let info = inspect_window(hwnd, &cfg.popup_rules).ok_or_else(|| {
        crate::error::BaokanError::NotFound(format!("窗口 {hwnd_str} 不存在或不可见"))
    })?;
    match can_close(&info.process_path, &info.title, cfg) {
        Ok(()) => unsafe {
            let ok = ShowWindow(hwnd, SW_MINIMIZE).as_bool();
            Ok(PopupCloseResult {
                hwnd: hwnd_str.to_string(),
                title: info.title,
                closed: ok,
                reason: if ok { "已最小化".into() } else { last_win_error() },
            })
        },
        Err(reason) => Ok(PopupCloseResult {
            hwnd: hwnd_str.to_string(),
            title: info.title,
            closed: false,
            reason,
        }),
    }
}

/// 按黑名单自动关闭命中的广告弹窗
pub fn auto_close(cfg: &BaokanConfig) -> Result<Vec<PopupCloseResult>> {
    if !cfg.popup_auto_close {
        return Ok(Vec::new());
    }
    let windows = list_popups(cfg)?;
    let mut results = Vec::new();
    for w in windows {
        if w.matched_rule.is_none() {
            continue;
        }
        let hwnd_val = u64::from_str_radix(w.hwnd.trim_start_matches("0x"), 16).unwrap_or(0);
        let hwnd = HWND(hwnd_val as *mut core::ffi::c_void);
        match can_close(&w.process_path, &w.title, cfg) {
            Ok(()) => unsafe {
                let ok = PostMessageW(Some(hwnd), WM_CLOSE, Default::default(), Default::default()).is_ok();
                results.push(PopupCloseResult {
                    hwnd: w.hwnd,
                    title: w.title,
                    closed: ok,
                    reason: format!("命中规则 {}，{}", w.matched_rule.unwrap_or_default(), if ok { "已自动关闭" } else { "发送关闭失败" }),
                });
            },
            Err(reason) => results.push(PopupCloseResult {
                hwnd: w.hwnd,
                title: w.title,
                closed: false,
                reason,
            }),
        }
    }
    Ok(results)
}

/// 将窗口快速加入黑名单（按进程路径优先，其次按标题）
pub fn make_rule_from_window(w: &PopupWindow, by_path: bool) -> PopupRule {
    let (match_type, pattern, note) = if by_path && !w.process_path.is_empty() {
        (
            PopupMatch::ProcessPathContains,
            w.process_path.clone(),
            format!("来自窗口「{}」", w.title),
        )
    } else {
        (
            PopupMatch::TitleContains,
            w.title.clone(),
            format!("来自进程 {}", w.process_name),
        )
    };
    PopupRule {
        key: format!("PR-{}-{}", chrono::Utc::now().timestamp_millis(), &w.hwnd[2..].chars().take(4).collect::<String>()),
        match_type,
        pattern,
        note,
        enabled: true,
        created_at: crate::config::now_iso(),
    }
}
