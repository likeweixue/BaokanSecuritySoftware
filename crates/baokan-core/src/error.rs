use std::fmt;

/// 堡坎核心引擎统一错误类型
#[derive(Debug)]
pub enum BaokanError {
    Io(std::io::Error),
    Json(serde_json::Error),
    /// 规则文件解析或特征格式错误
    Rule(String),
    /// 目标命中系统关键路径保护
    Protected(String),
    /// Windows API 调用失败
    Windows(String),
    /// 目标不存在
    NotFound(String),
    /// 其他业务错误
    Other(String),
}

impl fmt::Display for BaokanError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            BaokanError::Io(e) => write!(f, "文件操作失败: {e}"),
            BaokanError::Json(e) => write!(f, "数据格式错误: {e}"),
            BaokanError::Rule(s) => write!(f, "规则错误: {s}"),
            BaokanError::Protected(s) => write!(f, "安全保护：{s}"),
            BaokanError::Windows(s) => write!(f, "Windows 接口错误: {s}"),
            BaokanError::NotFound(s) => write!(f, "未找到: {s}"),
            BaokanError::Other(s) => write!(f, "{s}"),
        }
    }
}

impl std::error::Error for BaokanError {}

impl From<std::io::Error> for BaokanError {
    fn from(e: std::io::Error) -> Self {
        BaokanError::Io(e)
    }
}

impl From<serde_json::Error> for BaokanError {
    fn from(e: serde_json::Error) -> Self {
        BaokanError::Json(e)
    }
}

impl From<std::num::ParseIntError> for BaokanError {
    fn from(e: std::num::ParseIntError) -> Self {
        BaokanError::Rule(format!("十六进制数值解析失败: {e}"))
    }
}

pub type Result<T> = std::result::Result<T, BaokanError>;

/// 将核心错误转换为前端可直接展示的字符串
pub fn err_str(e: impl fmt::Display) -> String {
    e.to_string()
}
