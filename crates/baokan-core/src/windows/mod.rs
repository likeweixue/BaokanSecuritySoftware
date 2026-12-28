//! Windows 用户态防护模块（不加载任何内核驱动）
//!
//! - traffic：GetExtendedTcpTable + GetPerTcpConnectionEStats + GetIfTable2
//! - popup：EnumWindows + 窗口/进程特征识别 + WM_CLOSE
//! - context_menu：注册表 Shell 扩展枚举与可逆禁用
//! - destroy：Restart Manager 查占用 + FileDispositionInfo + 安全覆盖

pub mod context_menu;
pub mod destroy;
pub mod popup;
pub mod traffic;

use crate::error::BaokanError;
use windows::core::{PCWSTR, PWSTR};
use windows::Win32::Foundation::{CloseHandle, HANDLE};
use windows::Win32::System::Threading::{
    OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION, QueryFullProcessImageNameW,
};

pub fn to_wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

pub fn pcwstr(buf: &[u16]) -> PCWSTR {
    PCWSTR::from_raw(buf.as_ptr())
}

pub fn wide_to_string(buf: &[u16]) -> String {
    let len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    String::from_utf16_lossy(&buf[..len])
}

/// 查询进程完整可执行文件路径（失败时返回 None，不中断监控）
pub fn process_path(pid: u32) -> Option<String> {
    if pid == 0 || pid == u32::MAX {
        return None;
    }
    unsafe {
        let handle: HANDLE = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid).ok()?;
        let mut buf = [0u16; 1024];
        let mut len = buf.len() as u32;
        let ok = QueryFullProcessImageNameW(
            handle,
            Default::default(),
            PWSTR(buf.as_mut_ptr()),
            &mut len,
        );
        let _ = CloseHandle(handle);
        ok.ok()?;
        Some(wide_to_string(&buf))
    }
}

pub fn file_name_from_path(path: &str) -> String {
    path.rsplit(['\\', '/'])
        .next()
        .filter(|s| !s.is_empty())
        .unwrap_or("未知进程")
        .to_string()
}

/// 系统/受信任进程路径前缀（弹窗自动关闭永远不会触碰这些进程）
pub fn is_trusted_process_path(path: &str) -> bool {
    let p = path.to_lowercase().replace('/', "\\");
    let root = std::env::var("SystemRoot")
        .unwrap_or_else(|_| r"C:\Windows".to_string())
        .to_lowercase();
    p.starts_with(&format!("{root}\\"))
        || p.starts_with(r"c:\program files\\")
        || p.starts_with(r"c:\program files (x86)\\")
}

pub fn win_error(msg: impl std::fmt::Display) -> BaokanError {
    BaokanError::Windows(msg.to_string())
}

pub fn last_win_error() -> String {
    format!("{:?}", windows::core::Error::from_win32())
}
