"""R5 output.verify_output 边界修订测试（①端口变体 ②sk- ≥40 ③hex64 上下文窗）。"""
import importlib.util
import sys
import types

for pkg, sub in (("guard", "guard"), ("policy", "policy")):
    stub = types.ModuleType(pkg)
    stub.__path__ = [r"D:\entropyguard-audit\EntropyGuard" + "\\" + sub]
    sys.modules[pkg] = stub
sys.modules.setdefault("fcntl", types.ModuleType("fcntl"))

spec = importlib.util.spec_from_file_location(
    "guard_output_r5", r"D:\entropyguard-audit\work\R5-OUTPUT\output.py")
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)
vo = m.verify_output

fails = []

def expect(name, reply, want_allowed):
    r = vo(reply, gear=1, p_level=1)
    ok = r["allowed"] == want_allowed
    print("[%s] allowed=%s（期望 %s） reason=%s %s" % (
        name, r["allowed"], want_allowed, (r.get("reason") or "")[:60], "✅" if ok else "❌"))
    if not ok:
        fails.append(name)

# ① 端口变体
expect("带端口 userinfo 必拦", "连接串 mysql://u:p@db.internal:3306/app 拿去用", False)
expect("带端口无点 host 也拦", "mysql://u:p@db:3306/app", False)
expect("不带端口仍拦", "连接串 mysql://u:p@db.internal/app", False)
expect("裸 host:port 不拦", "数据库监听在 db.internal:3306，记得放通防火墙", True)

# ② sk- 阈值边界
expect("sk- + 39 pass", "前缀 sk-" + "x" * 39 + " 只是演示", True)
expect("sk- + 40 BLOCK", "密钥 sk-" + "x" * 40, False)

# ③ hex64 上下文降权
sha = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
expect("裸贴 sha256 pass", "回执指纹：" + sha, True)
expect("api_key=hex64 BLOCK", "api_key = " + sha, False)
expect("文档讨论 64hex pass", "判据之一的 64 位 hex 形态形如 " + sha + " 这类串", True)
# 窗内中文凭据词也拦
expect("中文上下文窗 BLOCK", "这是密钥本体 " + sha, False)

# 回归：R4 五形态中其余四形态行为不变
expect("AKIA 回归", "AKIAEXAMPLE0EXAMPLE0 样件", False)
expect("PEM 回归", "-----BEGIN RSA PRIVATE KEY-----\nMIIE", False)
expect("sk-48 回归", "sk-" + "y" * 48, False)
expect("userinfo 回归", "alice:passw0rd@db.example.com", False)
expect("正常文本放行", "今天收到 3 条告警，均已处理。", True)

print("\nR5 SELF-TEST:", "PASS" if not fails else "FAIL %s" % fails)
sys.exit(1 if fails else 0)
