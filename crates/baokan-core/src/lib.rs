//! 堡坎安全软件（Baokan Security Software）核心引擎
//!
//! "堡坎"是贵州山地民居中保护宅基地、防止垮塌的护墙——不是用来住人的堡垒。
//! 本软件同样定位为系统边界的"护墙"：纯用户态、保守克制、不碰系统关键文件。

pub mod cloud;
pub mod config;
pub mod error;
pub mod guard;
pub mod hash;
pub mod model;
pub mod quarantine;
pub mod signature;
#[cfg(windows)]
pub mod windows;

pub const ENGINE_VERSION: &str = env!("CARGO_PKG_VERSION");

#[derive(Debug, Clone, serde::Serialize)]
pub struct EngineInfo {
    pub name: String,
    pub version: String,
    pub platform: String,
    pub arch: String,
    pub user_mode_only: bool,
    pub data_dir: String,
    pub rules: Vec<signature::RuleSummary>,
}
