/*
 * 堡坎安全软件 - 内置基线 YARA 规则
 * 仅包含 EICAR 无害测试标准，用于校验扫描链路，不包含任何真实恶意代码。
 * 误报控制原则：宁可漏报，不可误杀。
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
