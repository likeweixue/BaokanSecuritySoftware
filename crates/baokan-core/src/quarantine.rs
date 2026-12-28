//! 隔离区：将命中规则的文件移入受控目录，支持还原与彻底清除

use crate::config::{now_iso, BaokanConfig};
use crate::error::{BaokanError, Result};
use crate::guard::ensure_safe;
use crate::hash::sha256_file;
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QuarantineItem {
    pub id: String,
    pub original_path: String,
    pub file_name: String,
    pub sha256: String,
    pub size: u64,
    pub rule_ids: Vec<String>,
    pub reason: String,
    pub quarantined_at: String,
    #[serde(default)]
    pub archived_file: String,
}

fn meta_path(cfg: &BaokanConfig, id: &str) -> PathBuf {
    cfg.quarantine_dir().join(format!("{id}.json"))
}

pub fn list(cfg: &BaokanConfig) -> Result<Vec<QuarantineItem>> {
    let dir = cfg.quarantine_dir();
    if !dir.exists() {
        return Ok(Vec::new());
    }
    let mut items = Vec::new();
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        if path.extension().and_then(|s| s.to_str()) != Some("json") {
            continue;
        }
        if let Ok(content) = fs::read_to_string(&path) {
            if let Ok(mut item) = serde_json::from_str::<QuarantineItem>(&content) {
                if item.archived_file.is_empty() {
                    item.archived_file = format!("{}.qtn", item.id);
                }
                items.push(item);
            }
        }
    }
    items.sort_by(|a, b| b.quarantined_at.cmp(&a.quarantined_at));
    Ok(items)
}

/// 将文件复制进隔离区后删除原文件；任一步失败时不破坏原文件
pub fn quarantine_file(
    path: &Path,
    rule_ids: Vec<String>,
    reason: String,
    cfg: &BaokanConfig,
) -> Result<QuarantineItem> {
    ensure_safe(path, &cfg.protected_paths())?;
    if !path.is_file() {
        return Err(BaokanError::NotFound(path.display().to_string()));
    }
    let sha256 = sha256_file(path)?;
    let size = fs::metadata(path)?.len();
    let stamp = chrono::Utc::now().timestamp_millis();
    let id = format!("{stamp}_{}", &sha256[..12]);
    fs::create_dir_all(cfg.quarantine_dir())?;

    let archived_name = format!("{id}.qtn");
    let archived = cfg.quarantine_dir().join(&archived_name);
    fs::copy(path, &archived)?;
    // 校验归档副本完整性，防止复制中途出错导致原件丢失
    if sha256_file(&archived)? != sha256 {
        let _ = fs::remove_file(&archived);
        return Err(BaokanError::Other("隔离副本校验失败，原文件未改动".into()));
    }

    let item = QuarantineItem {
        id: id.clone(),
        original_path: path.to_string_lossy().into_owned(),
        file_name: path
            .file_name()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_else(|| "unnamed".into()),
        sha256,
        size,
        rule_ids,
        reason,
        quarantined_at: now_iso(),
        archived_file: archived_name,
    };
    fs::write(meta_path(cfg, &id), serde_json::to_string_pretty(&item)?)?;
    fs::remove_file(path)?;
    Ok(item)
}

pub fn restore(id: &str, cfg: &BaokanConfig) -> Result<PathBuf> {
    let meta = meta_path(cfg, id);
    if !meta.exists() {
        return Err(BaokanError::NotFound(format!("隔离记录 {id}")));
    }
    let item: QuarantineItem = serde_json::from_str(&fs::read_to_string(&meta)?)?;
    let archived = cfg.quarantine_dir().join(&item.archived_file);
    if !archived.exists() {
        return Err(BaokanError::NotFound(format!("隔离文件 {}", archived.display())));
    }
    let original = PathBuf::from(&item.original_path);
    if original.exists() {
        return Err(BaokanError::Other(format!(
            "原始路径已存在同名文件，请先手动处理：{}",
            original.display()
        )));
    }
    if let Some(parent) = original.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::copy(&archived, &original)?;
    if sha256_file(&original)? != item.sha256 {
        let _ = fs::remove_file(&original);
        return Err(BaokanError::Other("还原后哈希校验失败".into()));
    }
    fs::remove_file(&archived)?;
    fs::remove_file(&meta)?;
    Ok(original)
}

pub fn delete(id: &str, cfg: &BaokanConfig) -> Result<()> {
    let meta = meta_path(cfg, id);
    if !meta.exists() {
        return Err(BaokanError::NotFound(format!("隔离记录 {id}")));
    }
    let item: QuarantineItem = serde_json::from_str(&fs::read_to_string(&meta)?)?;
    let archived = cfg.quarantine_dir().join(&item.archived_file);
    if archived.exists() {
        fs::remove_file(archived)?;
    }
    fs::remove_file(meta)?;
    Ok(())
}

pub fn clear(cfg: &BaokanConfig) -> Result<usize> {
    let items = list(cfg)?;
    let n = items.len();
    for item in items {
        delete(&item.id, cfg)?;
    }
    Ok(n)
}
