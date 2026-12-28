//! 内置保守规则：仅包含国际标准 EICAR 反病毒测试样本，绝不捆绑真实恶意代码。
//! 设计原则：宁可漏报，不可误杀（误报代价远高于漏报）。

use crate::error::Result;
use super::rule::{Rule, RuleSource};
use super::yara::parse_yara;

pub const BUILTIN_YARA: &str = r#"
/*
 * 堡坎安全软件 - 内置基线规则
 * EICAR 标准测试文件由欧洲计算机防病毒研究所发布，是无害的 68 字节文本，
 * 供用户验证扫描链路是否正常工作，不属于真实恶意软件。
 */
rule EICAR_Standard_Test_File
{
    meta:
        id = "BK-BUILTIN-EICAR"
        name = "EICAR 标准反病毒测试文件"
        description = "国际通用的无害反病毒测试样本，用于验证引擎可用性"
        category = "test"
        severity = "info"
        reference = "https://www.eicar.org/download-anti-malware-testfile/"
        sha256 = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"
    strings:
        $eicar = "EICAR-STANDARD-ANTIVIRUS-TEST-FILE"
        $header = { 58 35 4F 21 50 25 40 41 50 5B 34 5C 50 5A 58 35 34 }
    condition:
        $hash0 or ($eicar and $header)
}
"#;

pub fn builtin_rules() -> Result<Vec<Rule>> {
    parse_yara(BUILTIN_YARA, RuleSource::BuiltinYara)
}
