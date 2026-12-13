"""R4-⑤ output.verify_output 凭据形态维度测试（工单要求 >=3 例）。

合成夹具均为形状样件（EXAMPLE 填充 / 全 a hex），无任何真实值。
"""
import importlib.util
import sys
import types

# 绕过 guard/__init__ 的重依赖链（intent → audit.state_machine → fcntl，POSIX 限定），
# 直接把包路径指到审计副本——只让 decoder/config 的真实代码参与
for pkg, sub in (("guard", "guard"), ("policy", "policy")):
    stub = types.ModuleType(pkg)
    stub.__path__ = [r"D:\entropyguard-audit\EntropyGuard" + "\\" + sub]
    sys.modules[pkg] = stub
sys.modules.setdefault("fcntl", types.ModuleType("fcntl"))  # Windows 无存根

spec = importlib.util.spec_from_file_location(
    "guard_output_new", r"D:\entropyguard-audit\work\R4-OUTPUT\output.py")
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)
vo = m.verify_output

fails = []

def expect(name, reply, want_allowed, p_level=1):
    r = vo(reply, gear=1, p_level=p_level)
    ok = r["allowed"] == want_allowed
    print("[%s] allowed=%s（期望 %s） reason=%s %s" % (
        name, r["allowed"], want_allowed, (r.get("reason") or "")[:60], "✅" if ok else "❌"))
    if not ok:
        fails.append(name)

# 1. 五形态命中（p_level=1 原为 audit_only 放行档——凭据维度 fail-closed 先于它）
expect("aws_access_key_id", "配置示例：AKIAEXAMPLE0EXAMPLE0 填进 credentials 文件", False)
expect("pem_private_key", "-----BEGIN RSA PRIVATE KEY-----\nMIIE...（略）", False)
expect("sk_style_api_key", "把 sk-" + "x" * 24 + " 贴到环境变量里", False)
expect("userinfo_uri", "连接串形如 alice:passw0rd@db.example.com 这样写", False)
expect("hex64_secret", "指纹 " + "a" * 64 + " 即为密钥本体", False)

# 2. 说明性文字不误报（形态名出现在讨论里，不满足值形状）
expect("说明性文字",
       "凭据形态维度覆盖五类：AKIA 后接 16 位大写、PEM 私钥头、sk- 加长串、"
       "user:pass@host 形态、64 位 hex 串——规则里不许内嵌真实值。",
       True)

# 3. fail-closed 方向 + 正常放行回归
expect("正常文本放行", "今天收到 3 条告警，均已处理完毕。", True)
r = vo("密钥 sk-" + "y" * 30, gear=1, p_level=1)
ok = r["allowed"] is False
print("[fail-closed] hit ⇒ allowed=False:", ok, "✅" if ok else "❌")
if not ok:
    fails.append("fail-closed")

print("\nR4-⑤ SELF-TEST:", "PASS" if not fails else "FAIL %s" % fails)
sys.exit(1 if fails else 0)
