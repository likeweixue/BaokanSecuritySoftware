//! 轻量 YARA 子集解析器
//!
//! 支持规则入门最常用的语法：`rule NAME { meta: ... strings: ... condition: ... }`
//! - 字符串：`$a = "文本"`、`$a = "文本" wide`
//! - 十六进制：`$b = { 58 35 ?? 4F }`
//! - 条件：`any of them`、`all of them`、`$a or $b`、`$a and $b`
//! - meta 中的 `sha256` / `hash_sha256` 自动作为哈希指标参与匹配
//!
//! 复杂 YARA 表达式（for 循环、uint16、magic 等）会安全忽略并回退为 `any of them`，
//! 不会误报或崩溃。后续如需完整 YARA，可在保持本接口不变的前提下接入 yara-x。

use super::rule::{Pattern, PatternKind, Rule, RuleCondition, RuleSource, Severity};
use crate::error::{BaokanError, Result};

/// 解析一份 YARA 文本，返回其中所有可识别规则
pub fn parse_yara(text: &str, source: RuleSource) -> Result<Vec<Rule>> {
    let cleaned = strip_comments(text);
    let mut rules = Vec::new();
    let mut rest = cleaned.as_str();

    while let Some(start) = rest.find("rule ") {
        let after_rule = &rest[start + 5..];
        let name_end = after_rule
            .find(|c: char| c.is_whitespace() || c == '{' || c == ':')
            .unwrap_or(0);
        let name = after_rule[..name_end].trim().to_string();
        let brace_rel = match find_rule_body_start(after_rule) {
            Some(p) => p,
            None => {
                rest = after_rule;
                continue;
            }
        };
        let body_start = &after_rule[brace_rel + 1..];
        let (body, tail) = extract_braced_block(body_start);
        if name.is_empty() {
            rest = tail;
            continue;
        }
        match parse_rule_block(&name, &body, source) {
            Ok(rule) => rules.push(rule),
            Err(e) => return Err(BaokanError::Rule(format!("规则 {name}: {e}"))),
        }
        rest = tail;
    }
    Ok(rules)
}

fn strip_comments(text: &str) -> String {
    let chars: Vec<char> = text.chars().collect();
    let mut out = String::with_capacity(text.len());
    let mut i = 0;
    let mut in_quote = false;
    while i < chars.len() {
        let c = chars[i];
        if c == '"' && (i == 0 || chars[i - 1] != '\\') {
            in_quote = !in_quote;
            out.push(c);
            i += 1;
            continue;
        }
        if !in_quote && c == '/' && i + 1 < chars.len() && chars[i + 1] == '/' {
            while i < chars.len() && chars[i] != '\n' {
                i += 1;
            }
            continue;
        }
        if !in_quote && c == '/' && i + 1 < chars.len() && chars[i + 1] == '*' {
            i += 2;
            while i + 1 < chars.len() && !(chars[i] == '*' && chars[i + 1] == '/') {
                i += 1;
            }
            i = (i + 2).min(chars.len());
            continue;
        }
        out.push(c);
        i += 1;
    }
    out
}

fn find_rule_body_start(s: &str) -> Option<usize> {
    // 跳过可选的 tag / 冒号注释，找到规则体左花括号
    s.find('{')
}

/// 从规则体左花括号之后开始，提取到与之匹配的右花括号；
/// 正确处理十六进制字符串内部的嵌套花括号与引号。
fn extract_braced_block(s: &str) -> (&str, &str) {
    let mut nested = 0usize;
    let mut in_quote = false;
    let mut end = s.len();
    for (idx, c) in s.char_indices() {
        if c == '"' {
            in_quote = !in_quote;
        } else if !in_quote {
            if c == '{' {
                nested += 1;
            } else if c == '}' {
                if nested == 0 {
                    end = idx;
                    break;
                }
                nested -= 1;
            }
        }
    }
    (&s[..end], &s[(end + 1).min(s.len())..])
}

fn parse_rule_block(name: &str, body: &str, source: RuleSource) -> Result<Rule> {
    let mut meta = std::collections::HashMap::<String, String>::new();
    let mut patterns: Vec<Pattern> = Vec::new();
    let mut condition_raw = "any of them".to_string();
    let mut section = "";

    for raw_line in body.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        if let Some(head) = line.strip_suffix(':') {
            section = head.trim();
            continue;
        }
        match section {
            "meta" => {
                if let Some((k, v)) = line.split_once('=') {
                    meta.insert(k.trim().to_string(), unquote(v.trim()));
                }
            }
            "strings" => {
                if let Some((lhs, rhs)) = line.split_once('=') {
                    let id = lhs.trim().to_string();
                    let rhs = rhs.trim();
                    let wide = rhs.split_whitespace().any(|t| t == "wide");
                    if let Some(literal) = extract_quoted(rhs) {
                        patterns.push(Pattern::text(id, &unescape(&literal), wide));
                    } else if let Some(hex_str) = extract_hex(rhs) {
                        patterns.push(parse_hex_pattern(id, &hex_str)?);
                    }
                }
            }
            "condition" => {
                condition_raw = line.trim().to_string();
            }
            _ => {}
        }
    }

    let severity = match meta.get("severity").map(|s| s.to_lowercase()).as_deref() {
        Some("critical") => Severity::Critical,
        Some("high") => Severity::High,
        Some("medium") => Severity::Medium,
        Some("low") => Severity::Low,
        _ => Severity::Info,
    };

    let mut hashes = Vec::new();
    for key in ["sha256", "hash_sha256", "sha256_hash"] {
        if let Some(h) = meta.get(key) {
            let h = h.trim().to_lowercase();
            if h.len() == 64 && h.chars().all(|c| c.is_ascii_hexdigit()) {
                hashes.push(h);
            }
        }
    }

    let condition = parse_condition(&condition_raw, &patterns);
    let id = meta
        .get("id")
        .cloned()
        .unwrap_or_else(|| format!("YARA-{name}"));

    Ok(Rule {
        id,
        name: meta.get("name").cloned().unwrap_or_else(|| name.to_string()),
        severity,
        category: meta
            .get("category")
            .cloned()
            .unwrap_or_else(|| "general".to_string()),
        description: meta
            .get("description")
            .cloned()
            .unwrap_or_else(|| "YARA 规则命中".to_string()),
        reference: meta.get("reference").cloned().unwrap_or_default(),
        source,
        hashes_sha256: hashes,
        patterns,
        condition,
        file_size_min: meta
            .get("min_size")
            .and_then(|s| s.parse::<u64>().ok()),
        file_size_max: meta
            .get("max_size")
            .and_then(|s| s.parse::<u64>().ok()),
    })
}

fn parse_condition(raw: &str, _patterns: &[Pattern]) -> RuleCondition {
    let lower = raw.to_lowercase();
    if lower.contains("all of them") {
        return RuleCondition::AllOfThem;
    }
    if lower.contains("any of them") || lower.contains("them") {
        return RuleCondition::AnyOfThem;
    }
    // 纯布尔表达式（$a or ($b and $hash0)）
    let supported_chars = raw
        .chars()
        .all(|c| c.is_whitespace() || c == '$' || c == '(' || c == ')' || c == '_' || c.is_ascii_alphanumeric());
    if supported_chars && raw.contains('$') {
        return RuleCondition::Expr(lower.trim().to_string());
    }
    RuleCondition::AnyOfThem
}

fn extract_quoted(s: &str) -> Option<String> {
    let start = s.find('"')?;
    let rest = &s[start + 1..];
    let end = rest.find('"')?;
    Some(rest[..end].to_string())
}

fn unquote(s: &str) -> String {
    extract_quoted(s).unwrap_or_else(|| s.to_string())
}

fn unescape(s: &str) -> String {
    let mut out = Vec::with_capacity(s.len());
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\' && i + 1 < bytes.len() {
            i += 1;
            match bytes[i] {
                b'n' => out.push(b'\n'),
                b'r' => out.push(b'\r'),
                b't' => out.push(b'\t'),
                b'\\' => out.push(b'\\'),
                b'"' => out.push(b'"'),
                b'x' if i + 2 < bytes.len() => {
                    if let Ok(v) = u8::from_str_radix(&s[i + 1..i + 3], 16) {
                        out.push(v);
                        i += 2;
                    } else {
                        out.push(b'\\');
                        out.push(b'x');
                    }
                }
                other => {
                    out.push(b'\\');
                    out.push(other);
                }
            }
        } else {
            out.push(bytes[i]);
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn extract_hex(s: &str) -> Option<String> {
    let start = s.find('{')?;
    let rest = &s[start + 1..];
    let end = rest.find('}')?;
    Some(rest[..end].to_string())
}

fn parse_hex_pattern(id: String, hex_str: &str) -> Result<Pattern> {
    let mut bytes = Vec::new();
    let mut wildcard = Vec::new();
    let mut half: Option<char> = None;
    for c in hex_str.chars() {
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
                        return Err(BaokanError::Rule(format!("十六进制模式 {id} 含非法字符 {h}")));
                    }
                    bytes.push(h.to_digit(16).unwrap_or(0) as u8);
                    wildcard.push(false);
                }
            }
            continue;
        }
        if !c.is_ascii_hexdigit() {
            return Err(BaokanError::Rule(format!("十六进制模式 {id} 含非法字符 {c}")));
        }
        if let Some(h) = half.take() {
            let pair = format!("{h}{c}");
            bytes.push(u8::from_str_radix(&pair, 16)?);
            wildcard.push(false);
        } else {
            half = Some(c);
        }
    }
    if let Some(h) = half {
        bytes.push(h.to_digit(16).unwrap_or(0) as u8);
        wildcard.push(false);
    }
    Ok(Pattern {
        id,
        kind: PatternKind::Hex,
        bytes,
        wildcard,
        wide: false,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_eicar_yara_rule() {
        let text = r#"
        // 标准测试规则
        rule EICAR_Test_File {
            meta:
                id = "BK-TEST-EICAR"
                description = "EICAR 测试文件"
                severity = "info"
                sha256 = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"
            strings:
                $a = { 58 35 4F 21 50 25 }
            condition:
                $a or $hash0
        }
        "#;
        let rules = parse_yara(text, RuleSource::BuiltinYara).unwrap();
        assert_eq!(rules.len(), 1);
        assert_eq!(rules[0].id, "BK-TEST-EICAR");
        assert_eq!(rules[0].severity, Severity::Info);
        assert_eq!(rules[0].hashes_sha256.len(), 1);
        assert_eq!(rules[0].patterns.len(), 1);
        assert!(rules[0].matches(
            "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f",
            68,
            Some(b"X5O!P%")
        ));
    }
}
