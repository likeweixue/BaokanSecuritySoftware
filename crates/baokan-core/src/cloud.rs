//! 可选云哈希查询：默认关闭，且仅上传文件 SHA-256，不上传文件内容或路径。
//! 为避免引入重型 TLS 依赖（ring/openssl），Windows 端复用系统 PowerShell + TLS 栈，
//! 任何失败都会降级为 unknown，绝不影响本地扫描主流程。

use crate::config::now_iso;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CloudLookupResult {
    pub sha256: String,
    pub status: String,
    pub malicious: u32,
    pub suspicious: u32,
    pub engine: String,
    pub detail: String,
    pub checked_at: String,
}

pub fn lookup_hash(
    sha256: &str,
    enabled: bool,
    endpoint: &str,
    api_key: Option<&str>,
) -> CloudLookupResult {
    let base = CloudLookupResult {
        sha256: sha256.to_string(),
        status: "unknown".into(),
        malicious: 0,
        suspicious: 0,
        engine: "none".into(),
        detail: String::new(),
        checked_at: now_iso(),
    };
    if !enabled {
        return CloudLookupResult {
            status: "disabled".into(),
            detail: "云查询默认关闭（仅上传哈希，需在设置中开启）".into(),
            ..base
        };
    }
    if sha256.len() != 64 || !sha256.chars().all(|c| c.is_ascii_hexdigit()) {
        return CloudLookupResult {
            detail: "SHA-256 格式非法".into(),
            ..base
        };
    }
    let endpoint = endpoint.trim();
    if !endpoint.starts_with("https://") && !endpoint.starts_with("http://") {
        return CloudLookupResult {
            detail: "云端地址必须以 http:// 或 https:// 开头".into(),
            ..base
        };
    }

    let is_vt = endpoint.contains("virustotal.com");
    let url = if is_vt {
        format!("{}{}", endpoint.trim_end_matches('/'), sha256)
    } else {
        endpoint.to_string()
    };

    let json = match fetch_json(&url, if is_vt { "GET" } else { "POST" }, sha256, api_key) {
        Ok(s) => s,
        Err(e) => {
            return CloudLookupResult {
                detail: format!("云端不可达，已降级为本地结果: {e}"),
                ..base
            };
        }
    };
    let value: serde_json::Value = match serde_json::from_str(&json) {
        Ok(v) => v,
        Err(e) => {
            return CloudLookupResult {
                detail: format!("云端响应解析失败: {e}"),
                ..base
            };
        }
    };

    let stats = value
        .pointer("/data/attributes/last_analysis_stats")
        .or_else(|| value.get("last_analysis_stats"))
        .or(Some(&value));
    let malicious = stats
        .and_then(|s| s.get("malicious"))
        .and_then(|v| v.as_u64())
        .unwrap_or(0) as u32;
    let suspicious = stats
        .and_then(|s| s.get("suspicious"))
        .and_then(|v| v.as_u64())
        .unwrap_or(0) as u32;
    let status = if malicious > 0 {
        "malicious"
    } else if suspicious > 0 {
        "suspicious"
    } else {
        "clean"
    };
    CloudLookupResult {
        status: status.into(),
        malicious,
        suspicious,
        engine: if is_vt {
            "VirusTotal v3".into()
        } else {
            "自定义情报源".into()
        },
        detail: "查询完成".into(),
        ..base
    }
}

#[cfg(windows)]
fn fetch_json(url: &str, method: &str, sha256: &str, api_key: Option<&str>) -> std::result::Result<String, String> {
    use std::process::{Command, Stdio};

    let key_literal = api_key
        .map(|k| {
            if k.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_') {
                format!("'{k}'")
            } else {
                String::new()
            }
        })
        .unwrap_or_default();
    let body_expr = if method == "POST" {
        format!("-Body (@{{ sha256 = '{sha256}' }} | ConvertTo-Json -Compress) -ContentType 'application/json'")
    } else {
        String::new()
    };
    let script = format!(
        "$ErrorActionPreference='Stop'; $h=@{{}}; if ('{key_literal}' -ne '') {{ $h['x-apikey']='{key_literal}' }}; \
         $r=Invoke-RestMethod -Uri '{url}' -Method {method} -Headers $h {body_expr} -TimeoutSec 8; \
         $r | ConvertTo-Json -Depth 10 -Compress"
    );
    // UTF-16LE + Base64 编码，避免 PowerShell 引号与中文编码问题
    let utf16: Vec<u8> = script.encode_utf16().flat_map(|u| u.to_le_bytes()).collect();
    let encoded = base64_encode(&utf16);
    let output = Command::new("powershell.exe")
        .args(["-NoProfile", "-NonInteractive", "-EncodedCommand", &encoded])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .map_err(|e| e.to_string())?;
    if !output.status.success() {
        return Err(String::from_utf8_lossy(&output.stderr).trim().to_string());
    }
    Ok(String::from_utf8_lossy(&output.stdout).trim().to_string())
}

#[cfg(not(windows))]
fn fetch_json(_url: &str, _method: &str, _sha256: &str, _api_key: Option<&str>) -> std::result::Result<String, String> {
    Err("非 Windows 平台未启用云查询（可在 Windows 桌面端使用）".into())
}

#[cfg(windows)]
fn base64_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity((input.len() + 2) / 3 * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = chunk.get(1).copied().unwrap_or(0) as u32;
        let b2 = chunk.get(2).copied().unwrap_or(0) as u32;
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((n >> 18) & 63) as usize] as char);
        out.push(TABLE[((n >> 12) & 63) as usize] as char);
        out.push(if chunk.len() > 1 {
            TABLE[((n >> 6) & 63) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            TABLE[(n & 63) as usize] as char
        } else {
            '='
        });
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn disabled_returns_disabled() {
        let r = lookup_hash("abc", false, "", None);
        assert_eq!(r.status, "disabled");
    }

    #[test]
    fn invalid_hash_rejected() {
        let r = lookup_hash("not-a-hash", true, "https://example.com", None);
        assert_eq!(r.status, "unknown");
        assert!(r.detail.contains("非法"));
    }
}
