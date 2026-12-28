//! ClamAV 开源特征导入（HDB 哈希库 / LDB 基础十六进制库）
//!
//! 不捆绑 ClamAV 二进制，也不捆绑真实恶意样本；用户可自行下载官方
//! `main.hdb` / `main.ldb` 放入规则目录，由本模块解析为堡坎规则。

use super::rule::{Pattern, PatternKind, Rule, RuleCondition, RuleSource, Severity};
use crate::error::{BaokanError, Result};

/// 解析 ClamAV `.hdb`：`sha256:size:Malware.Name`
/// MD5 形式的行会被跳过（本引擎仅使用 SHA-256，避免哈希碰撞误报）
pub fn parse_hdb(text: &str) -> Result<Vec<Rule>> {
    let mut rules = Vec::new();
    for (idx, raw) in text.lines().enumerate() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let parts: Vec<&str> = line.split(':').collect();
        if parts.len() < 3 {
            continue;
        }
        let hash = parts[0].trim().to_lowercase();
        if hash.len() != 64 || !hash.chars().all(|c| c.is_ascii_hexdigit()) {
            continue; // 跳过 MD5 / 非法行
        }
        let size = parts[1].trim().parse::<u64>().unwrap_or(0);
        let name = parts[2].trim().to_string();
        if name.is_empty() {
            continue;
        }
        rules.push(Rule {
            id: format!("CLAMHDB-{idx}-{}", &hash[..8]),
            name: name.clone(),
            severity: Severity::High,
            category: "clamav-hash".into(),
            description: format!("命中 ClamAV HDB 特征：{name}"),
            reference: "https://www.clamav.net/".into(),
            source: RuleSource::ClamAvHdb,
            hashes_sha256: vec![hash],
            patterns: Vec::new(),
            condition: RuleCondition::AnyOfThem,
            file_size_min: if size > 0 { Some(size) } else { None },
            file_size_max: if size > 0 { Some(size) } else { None },
        });
    }
    Ok(rules)
}

/// 解析 ClamAV `.ldb` 的基础十六进制形式：`Name={58 35 ?? 4F}:min:max`
/// 只支持无逻辑运算符的纯十六进制模式，复杂 LDB 表达式会被安全跳过。
pub fn parse_ldb(text: &str) -> Result<Vec<Rule>> {
    let mut rules = Vec::new();
    for (idx, raw) in text.lines().enumerate() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((name, rhs)) = line.split_once('=') else {
            continue;
        };
        let name = name.trim();
        if name.is_empty() {
            continue;
        }
        let mut pieces = rhs.splitn(3, ':');
        let hex_body = pieces.next().unwrap_or("").trim();
        if !hex_body.starts_with('{') || !hex_body.contains('}') {
            continue; // 跳过含 AND/OR 等逻辑表达式的复杂规则
        }
        let hex_inner = &hex_body[1..hex_body.find('}').unwrap_or(hex_body.len())];
        let (bytes, wildcard) = match parse_clam_hex(hex_inner) {
            Ok(v) => v,
            Err(_) => continue,
        };
        if bytes.is_empty() {
            continue;
        }
        let min_size = pieces.next().and_then(|s| s.trim().parse::<u64>().ok());
        let max_size = pieces.next().and_then(|s| s.trim().parse::<u64>().ok());
        rules.push(Rule {
            id: format!("CLAMLDB-{idx}"),
            name: name.to_string(),
            severity: Severity::Medium,
            category: "clamav-pattern".into(),
            description: format!("命中 ClamAV LDB 特征：{name}"),
            reference: "https://www.clamav.net/".into(),
            source: RuleSource::ClamAvLdb,
            hashes_sha256: Vec::new(),
            patterns: vec![Pattern {
                id: "$clam".into(),
                kind: PatternKind::Hex,
                bytes,
                wildcard,
                wide: false,
            }],
            condition: RuleCondition::AnyOfThem,
            file_size_min: min_size,
            file_size_max: max_size,
        });
    }
    Ok(rules)
}

fn parse_clam_hex(s: &str) -> Result<(Vec<u8>, Vec<bool>)> {
    let mut bytes = Vec::new();
    let mut wildcard = Vec::new();
    let mut half: Option<char> = None;
    for c in s.chars() {
        if c.is_whitespace() {
            continue;
        }
        if c == '?' {
            match half.take() {
                None => {
                    bytes.push(0);
                    wildcard.push(true);
                }
                Some(h) => {
                    if !h.is_ascii_hexdigit() {
                        return Err(BaokanError::Rule("非法十六进制半字节".into()));
                    }
                    bytes.push(h.to_digit(16).unwrap_or(0) as u8);
                    wildcard.push(false);
                }
            }
        } else if c.is_ascii_hexdigit() {
            if let Some(h) = half.take() {
                bytes.push(u8::from_str_radix(&format!("{h}{c}"), 16)?);
                wildcard.push(false);
            } else {
                half = Some(c);
            }
        } else {
            return Err(BaokanError::Rule(format!("非法字符 {c}")));
        }
    }
    Ok((bytes, wildcard))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_hdb_and_skips_md5() {
        let hdb = "# comment\nd41d8cd98f00b204e9800998ecf8427e:0:Old.MD5\n275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f:68:Eicar-Test-Signature\n";
        let rules = parse_hdb(hdb).unwrap();
        assert_eq!(rules.len(), 1);
        assert_eq!(rules[0].name, "Eicar-Test-Signature");
        assert!(rules[0].matches(
            "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f",
            68,
            None
        ));
    }

    #[test]
    fn parses_ldb_hex() {
        let ldb = "Test.Pattern={58 35 4F 21}:0:1024\nComplex=(0&1)\n";
        let rules = parse_ldb(ldb).unwrap();
        assert_eq!(rules.len(), 1);
        assert!(rules[0].matches("anything", 10, Some(b"X5O!P%")));
    }
}
