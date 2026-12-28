use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    pub fn label(&self) -> &'static str {
        match self {
            Severity::Info => "提示",
            Severity::Low => "低危",
            Severity::Medium => "中危",
            Severity::High => "高危",
            Severity::Critical => "严重",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleSource {
    BuiltinYara,
    UserYara,
    ClamAvHdb,
    ClamAvLdb,
    IocHash,
}

impl RuleSource {
    pub fn label(&self) -> &'static str {
        match self {
            RuleSource::BuiltinYara => "内置 YARA",
            RuleSource::UserYara => "自定义 YARA",
            RuleSource::ClamAvHdb => "ClamAV HDB",
            RuleSource::ClamAvLdb => "ClamAV LDB",
            RuleSource::IocHash => "公开 IOC",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum PatternKind {
    Text,
    Hex,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Pattern {
    pub id: String,
    pub kind: PatternKind,
    pub bytes: Vec<u8>,
    /// 与 bytes 等长；true 表示该字节为通配符（?? / ?）
    pub wildcard: Vec<bool>,
    /// 是否同时匹配 UTF-16LE 宽字符形式
    pub wide: bool,
}

impl Pattern {
    pub fn text(id: impl Into<String>, s: &str, wide: bool) -> Self {
        Self {
            id: id.into(),
            kind: PatternKind::Text,
            bytes: s.as_bytes().to_vec(),
            wildcard: vec![false; s.len()],
            wide,
        }
    }

    /// 在 haystack 中查找模式（支持通配符与 UTF-16LE）
    pub fn find_in(&self, haystack: &[u8]) -> bool {
        if self.bytes.is_empty() || haystack.len() < self.bytes.len() {
            return false;
        }
        if find_masked(haystack, &self.bytes, &self.wildcard) {
            return true;
        }
        if self.wide && matches!(self.kind, PatternKind::Text) {
            let wide_bytes: Vec<u8> = self
                .bytes
                .iter()
                .flat_map(|b| [*b, 0u8])
                .collect();
            let wide_mask: Vec<bool> = self
                .wildcard
                .iter()
                .flat_map(|w| [*w, false])
                .collect();
            return find_masked(haystack, &wide_bytes, &wide_mask);
        }
        false
    }
}

/// 带通配符的字节序列查找（逐字节线性扫描，规则集规模小时足够快）
fn find_masked(haystack: &[u8], needle: &[u8], wildcard: &[bool]) -> bool {
    let n = needle.len();
    if n == 0 || haystack.len() < n {
        return false;
    }
    'outer: for start in 0..=(haystack.len() - n) {
        for i in 0..n {
            if !wildcard[i] && haystack[start + i] != needle[i] {
                continue 'outer;
            }
        }
        return true;
    }
    false
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum RuleCondition {
    AnyOfThem,
    AllOfThem,
    Or(Vec<String>),
    And(Vec<String>),
    /// YARA 子集布尔表达式，如 `$hash0 or ($eicar and $header)`
    Expr(String),
}

impl Default for RuleCondition {
    fn default() -> Self {
        RuleCondition::AnyOfThem
    }
}

impl RuleCondition {
    pub fn evaluate(&self, matched: &std::collections::HashSet<String>, total_indicators: usize) -> bool {
        match self {
            RuleCondition::AnyOfThem => !matched.is_empty(),
            RuleCondition::AllOfThem => total_indicators > 0 && matched.len() == total_indicators,
            RuleCondition::Or(ids) => ids.iter().any(|id| matched.contains(id)),
            RuleCondition::And(ids) => !ids.is_empty() && ids.iter().all(|id| matched.contains(id)),
            RuleCondition::Expr(expr) => eval_expr(expr, matched).unwrap_or(!matched.is_empty()),
        }
    }
}

/// 递归下降求值：`or` / `and` / 括号 / `$标识符` / `true` / `false`
fn eval_expr(expr: &str, matched: &std::collections::HashSet<String>) -> Option<bool> {
    let mut tokens = Vec::new();
    let chars: Vec<char> = expr.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        if c.is_whitespace() {
            i += 1;
        } else if c == '(' || c == ')' {
            tokens.push(c.to_string());
            i += 1;
        } else if c == '$' || c.is_ascii_alphanumeric() || c == '_' {
            let mut tok = String::new();
            while i < chars.len() && (chars[i] == '$' || chars[i].is_ascii_alphanumeric() || chars[i] == '_') {
                tok.push(chars[i]);
                i += 1;
            }
            tokens.push(tok);
        } else {
            return None; // 不支持的表达式（如 uint16(0)==...）
        }
    }
    let mut pos = 0;
    let result = parse_or(&tokens, &mut pos, matched)?;
    if pos != tokens.len() {
        return None;
    }
    Some(result)
}

fn parse_or(tokens: &[String], pos: &mut usize, matched: &std::collections::HashSet<String>) -> Option<bool> {
    let mut left = parse_and(tokens, pos, matched)?;
    while tokens.get(*pos).map(|s| s.as_str()) == Some("or") {
        *pos += 1;
        let right = parse_and(tokens, pos, matched)?;
        left = left || right;
    }
    Some(left)
}

fn parse_and(tokens: &[String], pos: &mut usize, matched: &std::collections::HashSet<String>) -> Option<bool> {
    let mut left = parse_atom(tokens, pos, matched)?;
    while tokens.get(*pos).map(|s| s.as_str()) == Some("and") {
        *pos += 1;
        let right = parse_atom(tokens, pos, matched)?;
        left = left && right;
    }
    Some(left)
}

fn parse_atom(tokens: &[String], pos: &mut usize, matched: &std::collections::HashSet<String>) -> Option<bool> {
    let tok = tokens.get(*pos)?;
    if tok == "(" {
        *pos += 1;
        let v = parse_or(tokens, pos, matched)?;
        if tokens.get(*pos).map(|s| s.as_str()) != Some(")") {
            return None;
        }
        *pos += 1;
        Some(v)
    } else {
        *pos += 1;
        match tok.as_str() {
            "true" => Some(true),
            "false" => Some(false),
            s if s.starts_with('$') => Some(matched.contains(s)),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Rule {
    pub id: String,
    pub name: String,
    pub severity: Severity,
    pub category: String,
    pub description: String,
    pub reference: String,
    pub source: RuleSource,
    pub hashes_sha256: Vec<String>,
    pub patterns: Vec<Pattern>,
    pub condition: RuleCondition,
    #[serde(default)]
    pub file_size_min: Option<u64>,
    #[serde(default)]
    pub file_size_max: Option<u64>,
}

impl Rule {
    pub fn indicator_count(&self) -> usize {
        self.hashes_sha256.len() + self.patterns.len()
    }

    pub fn matches(&self, sha256: &str, size: u64, content: Option<&[u8]>) -> bool {
        if let Some(min) = self.file_size_min {
            if size < min {
                return false;
            }
        }
        if let Some(max) = self.file_size_max {
            if size > max {
                return false;
            }
        }
        let mut matched = std::collections::HashSet::new();
        for (i, hash) in self.hashes_sha256.iter().enumerate() {
            if hash.eq_ignore_ascii_case(sha256) {
                matched.insert(format!("$hash{i}"));
            }
        }
        if let Some(bytes) = content {
            for p in &self.patterns {
                if p.find_in(bytes) {
                    matched.insert(p.id.clone());
                }
            }
        }
        self.condition.evaluate(&matched, self.indicator_count())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hex_wildcard_works() {
        let p = Pattern {
            id: "$a".into(),
            kind: PatternKind::Hex,
            bytes: vec![0x58, 0x35, 0x4F, 0x21],
            wildcard: vec![false, true, false, false],
            wide: false,
        };
        assert!(p.find_in(&[0x00, 0x58, 0x99, 0x4F, 0x21, 0x00]));
        assert!(!p.find_in(&[0x00, 0x58, 0x99, 0x4E, 0x21, 0x00]));
    }

    #[test]
    fn wide_text_matches_utf16le() {
        let p = Pattern::text("$a", "Baokan", true);
        let mut data = vec![0u8; 4];
        for b in "Baokan".bytes() {
            data.push(b);
            data.push(0);
        }
        assert!(p.find_in(&data));
    }
}
