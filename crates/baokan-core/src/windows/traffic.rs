//! 流量监控（纯用户态）
//!
//! 通过 IP Helper API 获取每个 TCP 连接的归属 PID（GetExtendedTcpTable），
//! 再用 GetPerTcpConnectionEStats 读取连接累计收发字节，并在本进程内做增量累加，
//! 形成"每个进程的上传 / 下载流量"。同时通过 GetIfTable2 提供网卡总流量。
//!
//! 已知边界：UDP 连接无逐连接字节计数 API，因此 UDP 只计入活动连接数；
//! 进程退出后其连接统计会随采样周期清理。

use super::{file_name_from_path, process_path};
use crate::config::now_iso;
use crate::error::Result;
use crate::model::{InterfaceTraffic, ProcessTraffic, TrafficSnapshot};
use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};
use windows::Win32::Foundation::{ERROR_INSUFFICIENT_BUFFER, ERROR_SUCCESS};
use windows::Win32::NetworkManagement::IpHelper::{
    FreeMibTable, GetExtendedTcpTable, GetIfTable2, GetPerTcpConnectionEStats, MIB_IF_ROW2,
    MIB_IF_TABLE2, MIB_TCPROW_LH, MIB_TCPROW_OWNER_PID, MIB_TCPTABLE_OWNER_PID,
    TCP_TABLE_OWNER_PID_ALL, TcpConnectionEstatsData,
};

const AF_INET: u32 = 2;

#[derive(Hash, PartialEq, Eq, Clone)]
struct ConnKey {
    local_addr: u32,
    local_port: u32,
    remote_addr: u32,
    remote_port: u32,
    pid: u32,
}

#[derive(Clone, Copy, Default)]
struct Counters {
    sent: u64,
    received: u64,
}

#[derive(Default)]
struct TrafficTracker {
    /// 每条 TCP 连接上一次观测到的累计字节数
    conn_last: HashMap<ConnKey, Counters>,
    /// 每个 PID 自监控启动以来的累计增量
    pid_total: HashMap<u32, Counters>,
    /// 每个网卡上一次观测到的累计字节数
    iface_last: HashMap<u32, Counters>,
    iface_total: HashMap<u32, Counters>,
    /// 当前活跃连接数统计
    conn_active: HashMap<ConnKey, u8>,
    /// 上一次采样后未再出现的连接，最多保留几轮再清理（防止短连接抖动丢失）
    conn_stale_rounds: HashMap<ConnKey, u8>,
}

static TRACKER: OnceLock<Mutex<TrafficTracker>> = OnceLock::new();

pub fn snapshot() -> Result<TrafficSnapshot> {
    let mut tracker = TRACKER
        .get_or_init(|| Mutex::new(TrafficTracker::default()))
        .lock()
        .map_err(|e| crate::error::BaokanError::Windows(format!("监控状态锁异常: {e}")))?;

    // 1. 枚举 TCP 连接（含 PID）
    let rows = tcp_rows()?;
    let mut active_keys: HashMap<ConnKey, u8> = HashMap::new();
    let mut counts: HashMap<u32, usize> = HashMap::new();

    for row in &rows {
        let key = ConnKey {
            local_addr: row.dwLocalAddr,
            local_port: row.dwLocalPort,
            remote_addr: row.dwRemoteAddr,
            remote_port: row.dwRemotePort,
            pid: row.dwOwningPid,
        };
        active_keys.insert(key.clone(), 0);
        *counts.entry(row.dwOwningPid).or_insert(0) += 1;

        let current = estats_counters(row);
        let prev = tracker.conn_last.get(&key).copied().unwrap_or_default();
        let delta_sent = current.sent.saturating_sub(prev.sent);
        let delta_recv = current.received.saturating_sub(prev.received);
        let entry = tracker.pid_total.entry(row.dwOwningPid).or_default();
        entry.sent = entry.sent.saturating_add(delta_sent);
        entry.received = entry.received.saturating_add(delta_recv);
        tracker.conn_last.insert(key, current);
    }

    // 清理已消失连接（留 2 轮容忍短时重建）
    let mut to_remove = Vec::new();
    for (key, rounds) in &mut tracker.conn_stale_rounds {
        if active_keys.contains_key(key) {
            *rounds = 0;
        } else {
            *rounds += 1;
            if *rounds >= 2 {
                to_remove.push(key.clone());
            }
        }
    }
    for key in to_remove {
        tracker.conn_last.remove(&key);
        tracker.conn_stale_rounds.remove(&key);
    }
    tracker.conn_stale_rounds.retain(|k, _| active_keys.contains_key(k));
    tracker.conn_active = active_keys;

    let mut processes: Vec<ProcessTraffic> = tracker
        .pid_total
        .iter()
        .map(|(pid, c)| {
            let pid = *pid;
            let path = process_path(pid).unwrap_or_default();
            let name = if path.is_empty() {
                format!("PID {pid}")
            } else {
                file_name_from_path(&path)
            };
            ProcessTraffic {
                pid,
                process_name: name,
                process_path: path,
                bytes_sent: c.sent,
                bytes_received: c.received,
                connections: *counts.get(&pid).unwrap_or(&0),
            }
        })
        .collect();
    processes.sort_by_key(|p| std::cmp::Reverse(p.bytes_sent + p.bytes_received));

    // 2. 网卡总流量
    let interfaces = interface_rows();
    let mut iface_result = Vec::new();
    for (name, index, sent, recv) in interfaces {
        let prev = tracker.iface_last.get(&index).copied().unwrap_or_default();
        let entry = tracker.iface_total.entry(index).or_default();
        entry.sent = entry.sent.saturating_add(sent.saturating_sub(prev.sent));
        entry.received = entry
            .received
            .saturating_add(recv.saturating_sub(prev.received));
        let (total_sent, total_recv) = (entry.sent, entry.received);
        tracker.iface_last.insert(
            index,
            Counters {
                sent,
                received: recv,
            },
        );
        iface_result.push(InterfaceTraffic {
            name,
            index,
            bytes_sent: total_sent,
            bytes_received: total_recv,
        });
    }

    let total_sent = processes.iter().map(|p| p.bytes_sent).sum();
    let total_recv = processes.iter().map(|p| p.bytes_received).sum();

    Ok(TrafficSnapshot {
        timestamp: now_iso(),
        processes,
        interfaces: iface_result,
        total_bytes_sent: total_sent,
        total_bytes_received: total_recv,
        note: "基于 TCP 连接 ESTATS 增量统计；UDP 仅显示连接数，不含字节数".into(),
    })
}

#[repr(C)]
#[derive(Default, Clone, Copy)]
struct DataRosV0 {
    data_flags: u32,
    data_bytes_out: u32,
    data_bytes_sent: u32,
    data_bytes_in: u32,
    data_bytes_rcvd: u32,
    data_serialized: u32,
    data_dserialized: u32,
    data_window: u32,
}

fn estats_counters(row: &MIB_TCPROW_OWNER_PID) -> Counters {
    unsafe {
        // MIB_TCPROW_OWNER_PID 的前 5 个 u32 字段与 MIB_TCPROW_LH 完全一致
        let mut rw = [1u8]; // TCP_ESTATS_DATA_RW_v0.EnableCollection = TRUE
        let mut ros = [0u8; std::mem::size_of::<DataRosV0>()];
        let rc = GetPerTcpConnectionEStats(
            row as *const MIB_TCPROW_OWNER_PID as *const MIB_TCPROW_LH,
            TcpConnectionEstatsData,
            Some(&mut rw),
            0,
            Some(&mut ros),
            0,
            None,
            0,
        );
        if rc == ERROR_SUCCESS.0 {
            let parsed: DataRosV0 = std::ptr::read_unaligned(ros.as_ptr() as *const DataRosV0);
            Counters {
                sent: parsed.data_bytes_sent as u64,
                received: parsed.data_bytes_rcvd as u64,
            }
        } else {
            Counters::default()
        }
    }
}

fn tcp_rows() -> Result<Vec<MIB_TCPROW_OWNER_PID>> {
    unsafe {
        let mut size = 256 * 1024u32;
        let mut buf = vec![0u8; size as usize];
        let mut rc = GetExtendedTcpTable(
            Some(buf.as_mut_ptr() as *mut std::ffi::c_void),
            &mut size,
            false,
            AF_INET,
            TCP_TABLE_OWNER_PID_ALL,
            0,
        );
        if rc == ERROR_INSUFFICIENT_BUFFER.0 {
            buf.resize(size as usize, 0);
            rc = GetExtendedTcpTable(
                Some(buf.as_mut_ptr() as *mut std::ffi::c_void),
                &mut size,
                false,
                AF_INET,
                TCP_TABLE_OWNER_PID_ALL,
                0,
            );
        }
        if rc != ERROR_SUCCESS.0 {
            return Err(crate::error::BaokanError::Windows(format!(
                "GetExtendedTcpTable 失败，错误码 {rc}"
            )));
        }
        let table = &*(buf.as_ptr() as *const MIB_TCPTABLE_OWNER_PID);
        let count = table.dwNumEntries as usize;
        let rows_ptr = table.table.as_ptr();
        Ok((0..count).map(|i| *rows_ptr.add(i)).collect())
    }
}

fn interface_rows() -> Vec<(String, u32, u64, u64)> {
    unsafe {
        let mut table: *mut MIB_IF_TABLE2 = std::ptr::null_mut();
        if GetIfTable2(&mut table) != ERROR_SUCCESS || table.is_null() {
            return Vec::new();
        }
        let header = &*table;
        let count = header.NumEntries as usize;
        let first = std::ptr::addr_of!((*table).Table) as *const MIB_IF_ROW2;
        let mut out = Vec::with_capacity(count);
        for i in 0..count {
            let row = &*first.add(i);
            let name = super::wide_to_string(&row.Alias);
            out.push((name, row.InterfaceIndex, row.OutOctets, row.InOctets));
        }
        FreeMibTable(table as *const std::ffi::c_void);
        out
    }
}
