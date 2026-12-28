//! 文件毁灭（强力粉碎删除）
//!
//! 用户态无驱动方案：
//! 1. Windows Restart Manager 查询占用文件的进程（含 PID / 服务名 / 是否可重启）；
//! 2. 可选的安全覆盖（0x00 / 0xFF / 伪随机，最多 3 遍，限制 256 MiB 以内）；
//! 3. DeleteFileW → 失败则用 FILE_SHARE_DELETE + FileDispositionInfo 延迟删除；
//! 4. 全程经过系统关键路径保护，绝不触碰系统文件与堡坎自身数据。

use super::{file_name_from_path, is_trusted_process_path, pcwstr, process_path, to_wide, wide_to_string};
use crate::config::BaokanConfig;
use crate::error::{BaokanError, Result};
use crate::guard::check_path;
use crate::model::{DestroyInspection, DestroyOptions, DestroyReport, LockingProcess};
use crate::quarantine;
use std::fs;
use std::path::Path;
use windows::core::PWSTR;
use windows::Win32::Foundation::{CloseHandle, ERROR_SUCCESS, GENERIC_WRITE, HANDLE};
use windows::Win32::Storage::FileSystem::{
    CreateFileW, DeleteFileW, FlushFileBuffers, SetFileInformationByHandle, SetFilePointerEx,
    WriteFile, DELETE, FILE_ATTRIBUTE_NORMAL, FILE_DISPOSITION_INFO, FILE_BEGIN, FILE_SHARE_DELETE,
    FILE_SHARE_READ, FILE_SHARE_WRITE, FileDispositionInfo, OPEN_EXISTING,
};
use windows::Win32::System::RestartManager::{
    RmEndSession, RmForceShutdown, RmGetList, RmRegisterResources, RmShutdown, RmStartSession,
    RM_PROCESS_INFO,
};

const MAX_WIPE_SIZE: u64 = 256 * 1024 * 1024;
const WIPE_CHUNK: usize = 1024 * 1024;

pub fn inspect_file(path: &Path, cfg: &BaokanConfig) -> Result<DestroyInspection> {
    let decision = check_path(path, &cfg.protected_paths());
    let exists = path.exists();
    let is_file = path.is_file();
    let size = fs::metadata(path).map(|m| m.len()).unwrap_or(0);
    let locks = if exists && is_file && decision.allowed {
        find_locks(path)
    } else {
        Vec::new()
    };
    let can_wipe = is_file && size <= MAX_WIPE_SIZE;
    let advice = if !decision.allowed {
        "系统关键路径或应用受保护目录，堡坎拒绝执行破坏性操作".to_string()
    } else if locks.is_empty() {
        "未检测到显式文件占用，可直接删除".to_string()
    } else {
        "检测到占用进程；可先关闭相关程序，或勾选「请求占用程序退出」".to_string()
    };
    Ok(DestroyInspection {
        path: path.display().to_string(),
        exists,
        is_file,
        size,
        guarded: !decision.allowed,
        guard_reason: decision.reason,
        locks,
        can_wipe,
        advice,
    })
}

pub fn destroy_file(path: &Path, options: DestroyOptions, cfg: &BaokanConfig) -> Result<DestroyReport> {
    let decision = check_path(path, &cfg.protected_paths());
    if !decision.allowed {
        return Err(BaokanError::Protected(
            decision.reason.unwrap_or_else(|| "路径受保护".into()),
        ));
    }
    if !path.is_file() {
        return Err(BaokanError::NotFound(path.display().to_string()));
    }
    let size = fs::metadata(path)?.len();
    let mut report = DestroyReport {
        path: path.display().to_string(),
        success: false,
        method: String::new(),
        bytes_wiped: 0,
        locks: Vec::new(),
        backup_id: None,
        message: String::new(),
    };

    let mut locks = find_locks(path);
    if options.close_locks && !locks.is_empty() {
        if locks.iter().any(|l| l.trusted) {
            report.locks = locks;
            report.message = "占用进程包含系统/受信任程序，已拒绝强制结束".into();
            return Ok(report);
        }
        let closed = shutdown_locks(path);
        if closed {
            std::thread::sleep(std::time::Duration::from_millis(300));
        }
        locks = find_locks(path);
    }
    report.locks = locks;

    // 可选：删除前备份到隔离区（本身经过 guard 校验）
    if options.quarantine_backup {
        let item = quarantine::quarantine_file(
            path,
            vec!["DESTROY-BACKUP".into()],
            "文件毁灭前的可选备份".into(),
            cfg,
        )?;
        report.backup_id = Some(item.id);
        report.success = true;
        report.method = "已移入隔离区（未直接粉碎）".into();
        report.message = "文件已安全转移至隔离区，可随时还原".into();
        return Ok(report);
    }

    let passes = options.wipe_passes.min(3);
    let wiped = if passes > 0 && size <= MAX_WIPE_SIZE {
        wipe_file(path, size, passes)?
    } else {
        0
    };
    report.bytes_wiped = wiped;

    // 先尝试常规删除
    let path_wide = to_wide(&path.display().to_string());
    let delete_ok = unsafe { DeleteFileW(pcwstr(&path_wide)).is_ok() };
    if delete_ok {
        report.success = true;
        report.method = if wiped > 0 {
            format!("覆盖 {passes} 遍后删除")
        } else {
            "常规删除".into()
        };
        report.message = "文件已彻底删除".into();
        return Ok(report);
    }

    // 回退：以 FILE_SHARE_DELETE 打开并标记删除（关闭最后句柄后生效）
    if let Ok(handle) = open_for_delete(path) {
        unsafe {
            let info = FILE_DISPOSITION_INFO { DeleteFile: true.into() };
            let rc = SetFileInformationByHandle(
                handle,
                FileDispositionInfo,
                &info as *const _ as *const std::ffi::c_void,
                std::mem::size_of::<FILE_DISPOSITION_INFO>() as u32,
            );
            let _ = CloseHandle(handle);
            if rc.is_ok() {
                report.success = true;
                report.method = "延迟删除（FILE_DISPOSITION_INFO）".into();
                report.message = "已标记删除，待占用它的进程关闭句柄后彻底消失".into();
                return Ok(report);
            }
        }
    }

    report.method = "删除失败".into();
    report.message = format!(
        "文件仍被占用或权限不足{}；请先关闭占用程序或以管理员身份运行",
        if report.locks.is_empty() {
            String::new()
        } else {
            format!("（占用进程：{}）", report.locks.iter().map(|l| l.process_name.as_str()).collect::<Vec<_>>().join("、"))
        }
    );
    Ok(report)
}

fn read_rm_process(info: &RM_PROCESS_INFO) -> LockingProcess {
    let pid = info.Process.dwProcessId;
    let path = process_path(pid).unwrap_or_default();
    let app = wide_to_string(&info.strAppName);
    let service = wide_to_string(&info.strServiceShortName);
    let name = if path.is_empty() {
        if app.is_empty() {
            format!("PID {pid}")
        } else {
            app.clone()
        }
    } else {
        file_name_from_path(&path)
    };
    LockingProcess {
        pid,
        process_name: name,
        app_name: app,
        service_name: service,
        restartable: info.bRestartable.as_bool(),
        trusted: !path.is_empty() && is_trusted_process_path(&path),
    }
}

fn find_locks(path: &Path) -> Vec<LockingProcess> {
    unsafe {
        let mut session = 0u32;
        let mut key = [0u16; 33];
        if RmStartSession(&mut session, None, PWSTR(key.as_mut_ptr())) != ERROR_SUCCESS {
            return Vec::new();
        }
        let wide = to_wide(&path.display().to_string());
        let files = [pcwstr(&wide)];
        let _ = RmRegisterResources(session, Some(&files), None, None);

        let mut needed = 0u32;
        let mut count = 0u32;
        let mut reason = 0u32;
        let _ = RmGetList(session, &mut needed, &mut count, None, &mut reason);
        let mut out = Vec::new();
        if needed > 0 && needed < 256 {
            let mut infos: Vec<RM_PROCESS_INFO> = vec![std::mem::zeroed(); needed as usize];
            count = needed;
            if RmGetList(session, &mut needed, &mut count, Some(infos.as_mut_ptr()), &mut reason)
                == ERROR_SUCCESS
            {
                for info in infos.iter().take(count as usize) {
                    out.push(read_rm_process(info));
                }
            }
        }
        let _ = RmEndSession(session);
        out
    }
}

fn shutdown_locks(path: &Path) -> bool {
    unsafe {
        let mut session = 0u32;
        let mut key = [0u16; 33];
        if RmStartSession(&mut session, None, PWSTR(key.as_mut_ptr())) != ERROR_SUCCESS {
            return false;
        }
        let wide = to_wide(&path.display().to_string());
        let files = [pcwstr(&wide)];
        let ok = RmRegisterResources(session, Some(&files), None, None) == ERROR_SUCCESS
            && RmShutdown(session, RmForceShutdown.0 as u32, None) == ERROR_SUCCESS;
        let _ = RmEndSession(session);
        ok
    }
}

fn open_for_delete(path: &Path) -> Result<HANDLE> {
    let wide = to_wide(&path.display().to_string());
    unsafe {
        CreateFileW(
            pcwstr(&wide),
            DELETE.0,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            None,
            OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL,
            None,
        )
        .map_err(|e| BaokanError::Windows(format!("打开文件失败: {e}")))
    }
}

fn wipe_file(path: &Path, size: u64, passes: u8) -> Result<u64> {
    let wide = to_wide(&path.display().to_string());
    let handle = unsafe {
        CreateFileW(
            pcwstr(&wide),
            GENERIC_WRITE.0,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            None,
            OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL,
            None,
        )
        .map_err(|e| BaokanError::Windows(format!("无法以写入方式打开文件: {e}")))?
    };
    let mut total = 0u64;
    let mut rng_state = (std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0x9E3779B9))
        | 1;

    unsafe {
        for pass in 0..passes {
            if SetFilePointerEx(handle, 0, None, FILE_BEGIN).is_err() {
                break;
            }
            let mut remaining = size;
            let mut chunk = vec![0u8; WIPE_CHUNK];
            while remaining > 0 {
                let n = remaining.min(WIPE_CHUNK as u64) as usize;
                match pass {
                    0 => chunk[..n].fill(0x00),
                    1 => chunk[..n].fill(0xFF),
                    _ => {
                        for b in chunk[..n].iter_mut() {
                            rng_state ^= rng_state << 13;
                            rng_state ^= rng_state >> 7;
                            rng_state ^= rng_state << 17;
                            *b = (rng_state >> 24) as u8;
                        }
                    }
                }
                let mut written = 0u32;
                if WriteFile(handle, Some(&chunk[..n]), Some(&mut written), None).is_err()
                    || written == 0
                {
                    let _ = CloseHandle(handle);
                    return Err(BaokanError::Windows("覆盖写入失败，原文件未被删除".into()));
                }
                remaining -= written as u64;
                total += written as u64;
            }
        }
        let _ = FlushFileBuffers(handle);
        let _ = CloseHandle(handle);
    }
    Ok(total)
}
