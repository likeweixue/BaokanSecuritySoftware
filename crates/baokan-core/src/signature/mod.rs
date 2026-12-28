//! 特征扫描引擎：YARA 子集规则 + ClamAV HDB/LDB + 公开 IOC 哈希
//! 纯用户态只读扫描，默认不修改任何文件；隔离需显式开启并经过关键路径保护校验。

pub mod builtin;
pub mod clamav;
pub mod rule;
pub mod yara;

use crate::config::{now_iso, BaokanConfig};
use crate::error::{BaokanError, Result};
use crate::hash::sha256_file;
use crate::quarantine::{self, QuarantineItem};
use rule::{Rule, RuleSource, Severity};
use serde::Serialize;
use std::fs;
use std::path::{Path, PathBuf};
use walkdir::WalkDir;

#[derive(Debug, Clone, Serialize)]
pub struct Detection {
    pub path: String,
    pub file_name: String,
    pub sha256: String,
    pub size: u64,
    pub rule_id: String,
    pub rule_name: String,
    pub severity: Severity,
    pub category: String,
    pub description: String,
    pub source: RuleSource,
    pub quarantined: bool,
    pub quarantine_id: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ScanReport {
    pub target: String,
    pub started_at: String,
    pub finished_at: String,
    pub files_scanned: usize,
    pub files_skipped: usize,
    pub bytes_scanned: u64,
    pub rule_count: usize,
    pub detections: Vec<Detection>,
    pub quarantined_items: Vec<QuarantineItem>,
    pub errors: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct ScanOptions {
    pub recursive: bool,
    /// 命中后自动隔离；Info 级别（如 EICAR 测试文件）永不自动隔离
    pub auto_quarantine: bool,
    pub max_files: Option<usize>,
}

impl Default for ScanOptions {
    fn default() -> Self {
        Self {
            recursive: true,
            auto_quarantine: false,
            max_files: None,
        }
    }
}

pub struct Scanner {
    pub rules: Vec<Rule>,
    config: BaokanConfig,
}

impl Scanner {
    pub fn new(config: BaokanConfig) -> Result<Self> {
        let mut scanner = Self {
            rules: Vec::new(),
            config,
        };
        scanner.reload_rules()?;
        Ok(scanner)
    }

    pub fn config(&self) -> &BaokanConfig {
        &self.config
    }

    /// 载入内置规则 + rules/ 目录下的 YARA / ClamAV / IOC 文件
    pub fn reload_rules(&mut self) -> Result<()> {
        let mut rules = builtin::builtin_rules()?;
        for dir in candidate_rule_dirs() {
            if !dir.is_dir() {
                continue;
            }
            let entries = match fs::read_dir(&dir) {
                Ok(e) => e,
                Err(_) => continue,
            };
            for entry in entries.flatten() {
                let path = entry.path();
                if !path.is_file() {
                    continue;
                }
                let ext = path
                    .extension()
                    .and_then(|s| s.to_str())
                    .unwrap_or("")
                    .to_lowercase();
                let text = match fs::read_to_string(&path) {
                    Ok(t) => t,
                    Err(e) => {
                        eprintln!("[Baokan] 无法读取规则 {}: {e}", path.display());
                        continue;
                    }
                };
                let parsed = match ext.as_str() {
                    "yar" | "yara" => yara::parse_yara(&text, RuleSource::UserYara),
                    "hdb" => clamav::parse_hdb(&text),
                    "ldb" => clamav::parse_ldb(&text),
                    "txt" if path.file_name().and_then(|s| s.to_str()) == Some("ioc_hashes.txt") => {
                        Ok(parse_ioc_list(&text))
                    }
                    _ => Ok(Vec::new()),
                };
                match parsed {
                    Ok(mut list) => rules.append(&mut list),
                    Err(e) => eprintln!("[Baokan] 规则解析失败 {}: {e}", path.display()),
                }
            }
            break; // 只使用第一个存在的规则目录
        }
        // 按 ID 去重，保留先加载的（内置优先）
        let mut seen = std::collections::HashSet::new();
        rules.retain(|r| seen.insert(r.id.clone()));
        self.rules = rules;
        Ok(())
    }

    pub fn rule_summary(&self) -> Vec<RuleSummary> {
        let mut map: std::collections::BTreeMap<String, RuleSummary> = std::collections::BTreeMap::new();
        for r in &self.rules {
            let entry = map.entry(r.source.label().to_string()).or_insert(RuleSummary {
                source: r.source.label().to_string(),
                count: 0,
                hash_indicators: 0,
                pattern_indicators: 0,
            });
            entry.count += 1;
            entry.hash_indicators += r.hashes_sha256.len();
            entry.pattern_indicators += r.patterns.len();
        }
        map.into_values().collect()
    }

    pub fn scan_file(&self, path: &Path, options: &ScanOptions) -> Result<ScanReport> {
        self.scan(path, options, false, None)
    }

    pub fn scan_path(
        &self,
        root: &Path,
        options: &ScanOptions,
        on_progress: Option<Box<dyn Fn(usize, &str) + Send>>,
    ) -> Result<ScanReport> {
        if !root.exists() {
            return Err(BaokanError::NotFound(root.display().to_string()));
        }
        let recursive = options.recursive && root.is_dir();
        self.scan(root, options, recursive, on_progress)
    }

    fn scan(
        &self,
        root: &Path,
        options: &ScanOptions,
        recursive: bool,
        on_progress: Option<Box<dyn Fn(usize, &str) + Send>>,
    ) -> Result<ScanReport> {
        let started = now_iso();
        let limit = options
            .max_files
            .unwrap_or(self.config.max_scan_files)
            .max(1);
        let max_content = self.config.max_scan_file_size_mb * 1024 * 1024;

        let mut report = ScanReport {
            target: root.display().to_string(),
            started_at: started,
            finished_at: String::new(),
            files_scanned: 0,
            files_skipped: 0,
            bytes_scanned: 0,
            rule_count: self.rules.len(),
            detections: Vec::new(),
            quarantined_items: Vec::new(),
            errors: Vec::new(),
        };

        let walker = WalkDir::new(root)
            .follow_links(false)
            .max_depth(if recursive { usize::MAX } else { 1 });

        for entry in walker.into_iter() {
            if report.files_scanned + report.files_skipped >= limit {
                report.errors.push(format!("已达文件数量上限 {limit}，扫描提前结束"));
                break;
            }
            let entry = match entry {
                Ok(e) => e,
                Err(e) => {
                    report.errors.push(format!("遍历失败: {e}"));
                    continue;
                }
            };
            if !entry.file_type().is_file() {
                continue;
            }
            let path = entry.path();
            if self.config.is_excluded(path) {
                report.files_skipped += 1;
                continue;
            }
            let meta = match entry.metadata() {
                Ok(m) => m,
                Err(e) => {
                    report.errors.push(format!("{}: {e}", path.display()));
                    continue;
                }
            };
            let size = meta.len();
            let sha256 = match sha256_file(path) {
                Ok(h) => h,
                Err(e) => {
                    report.errors.push(format!("{}: {e}", path.display()));
                    continue;
                }
            };
            let content = if size <= max_content {
                fs::read(path).ok()
            } else {
                None // 超大文件仅做哈希比对
            };
            let content_ref = content.as_deref();

            for rule in &self.rules {
                if rule.matches(&sha256, size, content_ref) {
                    let severity = rule.severity;
                    let mut detection = Detection {
                        path: path.display().to_string(),
                        file_name: path
                            .file_name()
                            .map(|s| s.to_string_lossy().into_owned())
                            .unwrap_or_default(),
                        sha256: sha256.clone(),
                        size,
                        rule_id: rule.id.clone(),
                        rule_name: rule.name.clone(),
                        severity,
                        category: rule.category.clone(),
                        description: rule.description.clone(),
                        source: rule.source,
                        quarantined: false,
                        quarantine_id: None,
                    };
                    // 保守策略：Info 级别（含测试样本）不自动隔离；关键路径不隔离
                    if options.auto_quarantine && severity >= Severity::Low {
                        match quarantine::quarantine_file(
                            path,
                            vec![rule.id.clone()],
                            rule.description.clone(),
                            &self.config,
                        ) {
                            Ok(item) => {
                                detection.quarantined = true;
                                detection.quarantine_id = Some(item.id.clone());
                                report.quarantined_items.push(item);
                            }
                            Err(e) => report.errors.push(format!("隔离跳过 {}: {e}", path.display())),
                        }
                    }
                    report.detections.push(detection);
                }
            }
            report.files_scanned += 1;
            report.bytes_scanned += size;
            if let Some(cb) = &on_progress {
                cb(report.files_scanned, &path.display().to_string());
            }
        }

        report.finished_at = now_iso();
        Ok(report)
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct RuleSummary {
    pub source: String,
    pub count: usize,
    pub hash_indicators: usize,
    pub pattern_indicators: usize,
}

fn parse_ioc_list(text: &str) -> Vec<Rule> {
    let mut rules = Vec::new();
    for (idx, line) in text.lines().enumerate() {
        let l = line.trim();
        if l.is_empty() || l.starts_with('#') {
            continue;
        }
        let hash = l.split_whitespace().next().unwrap_or("").to_lowercase();
        if hash.len() != 64 || !hash.chars().all(|c| c.is_ascii_hexdigit()) {
            continue;
        }
        rules.push(Rule {
            id: format!("IOC-{idx}-{}", &hash[..8]),
            name: format!("公开 IOC 哈希 {}", &hash[..12]),
            severity: Severity::High,
            category: "ioc".into(),
            description: "命中公开威胁情报哈希".into(),
            reference: String::new(),
            source: RuleSource::IocHash,
            hashes_sha256: vec![hash],
            patterns: Vec::new(),
            condition: rule::RuleCondition::AnyOfThem,
            file_size_min: None,
            file_size_max: None,
        });
    }
    rules
}

fn candidate_rule_dirs() -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    if let Ok(exe) = std::env::current_exe() {
        if let Some(parent) = exe.parent() {
            dirs.push(parent.join("rules"));
            if let Some(grand) = parent.parent() {
                dirs.push(grand.join("rules"));
            }
        }
    }
    if let Ok(cwd) = std::env::current_dir() {
        dirs.push(cwd.join("rules"));
    }
    dirs.push(PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("rules"));
    dirs
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn detects_eicar_file() {
        let dir = std::env::temp_dir().join("baokan_test_eicar");
        fs::create_dir_all(&dir).unwrap();
        let file = dir.join("eicar.txt");
        let mut f = fs::File::create(&file).unwrap();
        f.write_all(b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*")
            .unwrap();
        drop(f);

        let cfg = BaokanConfig::default();
        let scanner = Scanner::new(cfg).unwrap();
        let report = scanner.scan_file(&file, &ScanOptions::default()).unwrap();
        assert_eq!(report.files_scanned, 1);
        assert!(!report.detections.is_empty(), "应命中内置 EICAR 规则");
        assert!(report.detections.iter().any(|d| d.rule_id == "BK-BUILTIN-EICAR"));
        fs::remove_file(file).unwrap();
    }
}
