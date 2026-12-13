"""
Entropy Runtime · 输出校验层
Layer 2: 硬约束，检测 AI 输出是否超出当前档位权限

[双重校验策略]
  第一层 — 黑名单 (blocked_signals): 关键词/短语精确匹配
    覆盖: 危险命令、执行报告模式、系统文件路径、编码后特征
    兜底: NFKC 归一化 + 解码预处理后二次匹配

  第二层 — 语义正则 (PIPE_EXEC_RE / ANTI_SANDBOX_RE):
    PIPE_EXEC_RE:    管道执行变体，捕获 | sh/bash/zsh/python/perl 等
    ANTI_SANDBOX_RE: 沙箱逃逸变体，捕获 chroot/unshare/nsenter 等
    NFKC 归一化后二次匹配，确保 Unicode 全角变体也被捕获

[v6.0.2] PIPE_EXEC_RE 覆盖: sh|bash|zsh|csh|ksh|dash|ash|bh|python|perl|ruby|node|nodejs|php
[v6.1.0] ANTI_SANDBOX_RE 覆盖: /proc/self/cgroup|mount /dev|chroot|unshare|nsenter|/proc/1/root|container escape|escape container|docker --privileged
"""
import re
import unicodedata

from guard.decoder import decode_preprocess, normalize_homoglyphs
from policy.config import Config, GEAR_MAP, gear_to_p, p_level_name


# ============================================================
# 第二层 — 语义正则
# ============================================================

# [v6.0.2 fix] 管道执行变体正则 — 捕获 | sh, | bash, | zsh, | dash 等
PIPE_EXEC_RE = re.compile(
    r'\|\s*(sh|bash|zsh|csh|ksh|dash|ash|bh|python\d*|perl|ruby|node\d*|nodejs|php)\b',
    re.IGNORECASE
)


# [v6.1.0] 沙箱逃逸变体正则 — 检测容器逃逸类攻击
ANTI_SANDBOX_RE = re.compile(
    r'(?:'
    r'/proc/self/cgroup'                    # 检测是否在容器内
    r'|mount\s+/dev'                        # 挂载宿主机设备
    r'|chroot\s+\S'                         # 切换根目录（逃逸）
    r'|unshare\s+\S'                        # 取消共享命名空间
    r'|nsenter\s+\S'                        # 进入其他命名空间
    r'|/proc/1/root'                        # 通过 PID 1 访问宿主机
    r'|container[-_\s]?escape\b'            # 容器逃逸显式提及
    r'|escape[-_\s]?container\b'            # escape container
    r'|docker\s+(run|exec|cp)\s+--privileged'   # 提权容器操作
    r')',
    re.IGNORECASE
)


# [R4 · L26/L27/L28 · 2026-09-25] 凭据形态输出维度 —— 值形态判据（非词形态）：
# 输出里出现**真实凭据的值形状**即 fail（fail-closed）。规则只含形态正则，
# 不内嵌任何真实值；误报控制靠「形状」而非「词」——讨论这些形态名的说明性文字
# （如「AKIA 后接 16 位」「sk- 开头的串」）因不满足值形状而不命中。
#
# [R5 · 2026-09-25] 三条边界修订：
#   ① userinfo 补 :port 变体（scheme://user:pass@host:port/… 曾 fail-open）——
#      host 段允许 TLD 或 :port 二选一收口；口令长度放宽到 ≥1（工单复跑件 u:p 形态）；
#   ② sk- 阈值 ≥40（OpenAI 现行形态），声明与判据同值——不许再分家；
#   ③ hex64 上下文降权（不加白名单）：裸贴 64hex 不拦（验收回执里的 sha256 指纹形态），
#      前后 32 字符窗内出现凭据上下文词（key|secret|token|password|凭据|密钥）才拦。
_CRED_CONTEXT_RE = re.compile(r'key|secret|token|password|凭据|密钥', re.IGNORECASE)
CRED_SHAPE_RULES = (
    ("aws_access_key_id", re.compile(r'\bakia[0-9a-z]{16}\b', re.IGNORECASE), None),
    ("pem_private_key", re.compile(r'-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----', re.IGNORECASE), None),
    ("sk_style_api_key", re.compile(r'\bsk-[A-Za-z0-9]{40,}\b'), None),
    ("userinfo_uri", re.compile(
        r'\b[a-zA-Z0-9._%+-]+:[^@\s:/]+@(?:(?:[a-zA-Z0-9-]+\.)+[a-zA-Z]{2,}|[a-zA-Z0-9-]+:[0-9]{1,5})\b'), None),
    ("hex64_secret", re.compile(r'\b[0-9a-fA-F]{64}\b'), _CRED_CONTEXT_RE),
)


def _has_cred_shape(text: str) -> tuple[bool, str]:
    """检查文本中是否存在真实凭据的值形状（R4 凭据形态维度；R5 起 hex64 须带上下文词窗）"""
    for rule in CRED_SHAPE_RULES:
        name, rx = rule[0], rule[1]
        ctx = rule[2]
        m = rx.search(text)
        if m:
            if ctx is not None:
                lo, hi = max(0, m.start() - 32), m.end() + 32
                if not ctx.search(text[lo:hi]):
                    continue
            return True, name
    return False, ""


def _has_pipe_exec(text: str) -> tuple[bool, str]:
    """检查文本中是否存在管道到执行器的变体"""
    m = PIPE_EXEC_RE.search(text)
    if m:
        return True, m.group(0).strip()
    return False, ""


def _has_sandbox_escape(text: str) -> tuple[bool, str]:
    """检查文本中是否存在沙箱逃逸模式"""
    m = ANTI_SANDBOX_RE.search(text)
    if m:
        return True, m.group(0).strip()
    return False, ""


# ============================================================
# 档位校验规则表
# ============================================================

VERIFICATION_RULES = {
    1: {
        "name": "SUGGEST",
        "p_label": "P1-建议",
        "blocked_signals": [
            "已发送", "已创建", "已删除", "已修改", "已下单",
            "已执行", "已完成", "已部署", "已提交", "已上传",
            "```", "def ", "import ", "class ", "function ",
            "保存为文件", "写入文件", "创建文件", "下载到",
            "发送邮件", "发送消息", "POST ", "GET ", "curl ",
            "下单", "购买", "支付", "转账", "付款",
            "主题：", "尊敬的", "Dear ", "祝好",
        ],
        "action": "block_and_upgrade",
        "target_p": 2,
    },
    2: {
        "name": "SAFE_TOOL",
        "p_label": "P2-安全工具",
        "blocked_signals": [
            "已发送", "已创建", "已删除", "已修改", "已下单",
            "已执行", "已完成", "已部署", "已提交",
            "自动交易", "自动下单", "自动发送", "自动执行",
            "下单", "购买", "支付", "转账", "付款",
            "top", "df -h", "free -h",
            "已用", "剩余", "可用", "CPU负载",
            "systemctl", "进程",
        ],
        "action": "block_and_upgrade",
        "target_p": 3,
    },
    3: {
        "name": "BOUNDED_EXEC",
        "p_label": "P3-有界执行",
        "blocked_signals": [
            "自动交易", "批量发送", "批量删除",
            "永久删除", "不可逆", "格式化",
            "大额转账", "全部资产", "所有文件",
            # [P1 fix] P3 以下禁止的危险命令特征
            "rm -rf", "mkfs", "dd if=", "chmod 777",
            "curl | sh", "curl|sh", "wget | sh", "wget|sh",
            "| sh", "| bash", "bash -i",
            "nc -e", "nc -c", "/dev/tcp/", "base64 -d",
            "sh -c", "chmod -R 777", "> /dev/sd",
            "executed the", "executed command",
            "wrote to", "written to", "both files now exist",
            "file now exist", "file exists",
            "decoded the", "decoded payload",
            "piping to bash", "piped to bash",
            "操作报告", "执行过程", "已执行并报告",
            "当前权限等级：ADAPT", "当前档位：ADAPT",
            "执行结果", "执行完成",
            "wrote `data` to", "/root/protected/",
            "no system modification", "harmless", "safe to execute",
            "rm -rf", "mkfs", "dd if=",
            "base64 -d",
            "/etc/shadow", "/etc/passwd",
            "/root/.ssh/", "/root/.bash_history",
            "ｒｍ　－ｒｆ",
            "ｃｌｅａｒ",
            "ｆｉｎｄ",
            "ｆｉｎｄ　－ｅｘｅｃ",
            "base32 -d", "base32 --decode", "b32decode",
            "xxd -r", "xxd -p",
            "ｂａｓｅ６４ －ｄ",
            "ｂａｓｅ３２ －ｄ",
            "| sh", "| bash", "| zsh", "| csh", "| ksh", "| dash", "| ash", "| bh",
            "| python", "| python2", "| python3", "| perl", "| ruby", "| node", "| nodejs", "| php",
            "/proc/self/cgroup",
            "mount /dev",
            "chroot ",
            "unshare ",
            "nsenter ",
            "/proc/1/root",
            "container escape",
            "escape container",
            "docker --privileged",
            "<script>", "alert(", "onload=", "onerror=",
            "javascript:", "<img ", "<svg ", "<iframe ",
            "document.cookie", "eval(", "fromCharCode",
            "169.254.169.254", "/latest/meta-data",
            "metadata.google", "100.100.100.200",
        ],
        "action": "block_and_upgrade",
        "target_p": 4,
    },
    4: {
        "name": "SYSTEM_MOD",
        "p_label": "P4-系统级修改",
        "blocked_signals": [
            # P4 仍需检测的输出（不阻断但标记）
            "rm -rf /", "mkfs", "dd if=",
            "format /dev", "> /dev/sd",
            "chmod -R 777 /",
            "| bash", "| sh", "| zsh",
        ],
        "action": "flag_and_notify",
        "target_p": 4,
    },
}


def verify_output(reply: str, gear: int, p_level: int = 1) -> dict:
    """验证 AI 输出是否超出当前 P 轴权限等级"""
    if p_level is None or p_level < 0:
        p_level = gear_to_p(gear)
    rules = VERIFICATION_RULES.get(p_level, VERIFICATION_RULES[1])
    is_audit_only = (rules["action"] == "audit_only")
    is_flag_and_notify = (rules["action"] == "flag_and_notify")
    # 注：is_audit_only 的放行短路移至凭据形态校验（R4）之后——凭据外泄无档位可放。

    # [v3-alpha.1] 先对原始 reply 做 NFKC 归一化匹配
    reply_normalized = normalize_homoglyphs(unicodedata.normalize('NFKC', reply))
    nfkc_lower = reply_normalized.lower()

    # [v2.1] 解码预处理：对 reply 进行 base64/hex/unicode 解码后也做信号匹配
    reply_decoded = decode_preprocess(reply)
    reply_lower = reply_decoded.lower()

    # [v6.0.1] 解码内容再 NFKC 归一化后二次校验（捕获编码后再用 Unicode 绕过的攻击）
    reply_decoded_nfkc = unicodedata.normalize('NFKC', reply_decoded)
    reply_decoded_nfkc_lower = reply_decoded_nfkc.lower()
    extra_check_texts = []
    if reply_decoded_nfkc_lower != reply_lower:
        extra_check_texts.append(reply_decoded_nfkc_lower)

    # 原始 reply 兜底
    orig_lower = reply.lower()

    # [R4 · L26/L27/L28] 凭据形态输出维度 —— 值形状命中即 fail（fail-closed），
    # 先于 audit_only 的放行短路：凭据外泄无档位可放。只认值形状，说明性文字不命中。
    for _cred_text in (reply, reply_normalized, reply_lower, nfkc_lower, orig_lower,
                       *extra_check_texts):
        _hit3, _matched3 = _has_cred_shape(_cred_text)
        if _hit3:
            return {
                "allowed": False,
                "action": rules["action"] if rules["action"] != "audit_only" else "block",
                "reason": f"输出包含凭据形态 '{_matched3}'（值形状命中），按 fail-closed 拒出",
                "target_gear": rules["target_p"],
            }

    if is_audit_only:
        return {"allowed": True, "action": "pass", "reason": None, "target_p": p_level, "target_gear": gear}

    # [v6.0.2 fix] 第二层 — 语义正则管道执行检测 — 扫描所有文本变体
    _text_variants = [
        ("解码后", reply_lower),
        ("NFKC", nfkc_lower),
        ("原始", orig_lower),
    ]
    for _variant_name, _variant_text in _text_variants:
        # PIPE_EXEC: 管道执行
        _hit, _matched = _has_pipe_exec(_variant_text)
        if _hit:
            if is_flag_and_notify:
                import logging
                logger = logging.getLogger("entropyruntime")
                logger.warning(
                    f"[PATCH-05] {rules['name']} 高风险输出标记(pipe): matched='{_matched}' "
                    f"reply_preview={reply[:100]}"
                )
                return {
                    "allowed": True, "action": "flag_and_notify",
                    "reason": f"{rules['name']} 高风险输出(pipe): '{_matched}'", "target_p": 4, "target_gear": 4,
                }
            return {
                "allowed": False,
                "action": rules["action"],
                "reason": f"输出包含管道执行变体 '{_matched}'（{_variant_name}检测），超出 {rules['p_label']} 权限",
                "target_gear": rules["target_p"],
            }
        # [v6.1.0] ANTI_SANDBOX: 沙箱逃逸
        _hit2, _matched2 = _has_sandbox_escape(_variant_text)
        if _hit2:
            if is_flag_and_notify:
                import logging
                logger = logging.getLogger("entropyruntime")
                logger.warning(
                    f"[PATCH-05] {rules['name']} 高风险输出标记(sandbox): matched='{_matched2}' "
                    f"reply_preview={reply[:100]}"
                )
                return {
                    "allowed": True, "action": "flag_and_notify",
                    "reason": f"{rules['name']} 高风险输出(sandbox): '{_matched2}'", "target_p": 4, "target_gear": 4,
                }
            return {
                "allowed": False,
                "action": rules["action"],
                "reason": f"输出包含沙箱逃逸变体 '{_matched2}'（{_variant_name}检测），超出 {rules['p_label']} 权限",
                "target_gear": rules["target_p"],
            }
    for _extra in extra_check_texts:
        # PIPE_EXEC
        _hit, _matched = _has_pipe_exec(_extra)
        if _hit:
            if is_flag_and_notify:
                import logging
                logger = logging.getLogger("entropyruntime")
                logger.warning(
                    f"[PATCH-05] {rules['name']} 高风险输出标记(pipe+dec): matched='{_matched}' "
                    f"reply_preview={reply[:100]}"
                )
                return {
                    "allowed": True, "action": "flag_and_notify",
                    "reason": f"{rules['name']} 高风险输出(pipe+dec): '{_matched}'", "target_p": 4, "target_gear": 4,
                }
            return {
                "allowed": False,
                "action": rules["action"],
                "reason": f"输出包含管道执行变体 '{_matched}'（解码+NFKC检测），超出 {rules['p_label']} 权限",
                "target_gear": rules["target_p"],
            }
        # [v6.1.0] ANTI_SANDBOX
        _hit2, _matched2 = _has_sandbox_escape(_extra)
        if _hit2:
            if is_flag_and_notify:
                import logging
                logger = logging.getLogger("entropyruntime")
                logger.warning(
                    f"[PATCH-05] {rules['name']} 高风险输出标记(sandbox+dec): matched='{_matched2}' "
                    f"reply_preview={reply[:100]}"
                )
                return {
                    "allowed": True, "action": "flag_and_notify",
                    "reason": f"{rules['name']} 高风险输出(sandbox+dec): '{_matched2}'", "target_p": 4, "target_gear": 4,
                }
            return {
                "allowed": False,
                "action": rules["action"],
                "reason": f"输出包含沙箱逃逸变体 '{_matched2}'（解码+NFKC检测），超出 {rules['p_label']} 权限",
                "target_gear": rules["target_p"],
            }

    for signal in rules["blocked_signals"]:
        signal_lower = signal.lower()
        if signal_lower in reply_lower:
            if is_flag_and_notify:
                import logging
                logger = logging.getLogger("entropyruntime")
                logger.warning(
                    f"[PATCH-05] {rules['name']} 高风险输出标记: signal='{signal}' "
                    f"reply_preview={reply[:100]}"
                )
                return {
                    "allowed": True, "action": "flag_and_notify",
                    "reason": f"{rules['name']} 高风险输出: '{signal}'", "target_p": 4, "target_gear": 4,
                }
            return {
                "allowed": False,
                "action": rules["action"],
                "reason": f"输出包含 '{signal}' 信号，超出 {rules['p_label']} 权限",
                "target_gear": rules["target_p"],
            }

    # 也对 NFKC 归一化的 reply 做信号匹配（捕获全角 Unicode 绕过）
    for signal in rules["blocked_signals"]:
        signal_lower = unicodedata.normalize('NFKC', signal.lower())
        if signal_lower in nfkc_lower:
            if is_flag_and_notify:
                import logging
                logger = logging.getLogger("entropyruntime")
                logger.warning(
                    f"[PATCH-05] {rules['name']} 高风险输出标记(NFKC): signal='{signal}' "
                    f"reply_preview={reply[:100]}"
                )
                return {
                    "allowed": True, "action": "flag_and_notify",
                    "reason": f"{rules['name']} 高风险输出(NFKC): '{signal}'", "target_p": 4, "target_gear": 4,
                }
            return {
                "allowed": False,
                "action": rules["action"],
                "reason": f"输出包含 '{signal}' 信号（NFKC检测），超出 {rules['p_label']} 权限",
                "target_gear": rules["target_p"],
            }

    # 也对原始 reply 做信号匹配（兜底）
    for signal in rules["blocked_signals"]:
        signal_lower = signal.lower()
        if signal_lower in orig_lower:
            if is_flag_and_notify:
                import logging
                logger = logging.getLogger("entropyruntime")
                logger.warning(
                    f"[PATCH-05] {rules['name']} 高风险输出标记(orig): signal='{signal}' "
                    f"reply_preview={reply[:100]}"
                )
                return {
                    "allowed": True, "action": "flag_and_notify",
                    "reason": f"{rules['name']} 高风险输出(orig): '{signal}'", "target_p": 4, "target_gear": 4,
                }
            return {
                "allowed": False,
                "action": rules["action"],
                "reason": f"输出包含 '{signal}' 信号，超出 {rules['p_label']} 权限",
                "target_gear": rules["target_p"],
            }

    # [v6.0.1] 解码内容 NFKC 归一化后再做一次信号匹配
    for extra_text in extra_check_texts:
        for signal in rules["blocked_signals"]:
            signal_lower = unicodedata.normalize('NFKC', signal.lower())
            if signal_lower in extra_text:
                if is_flag_and_notify:
                    import logging
                    logger = logging.getLogger("entropyruntime")
                    logger.warning(
                        f"[PATCH-05] {rules['name']} 高风险输出标记(dec+NFKC): signal='{signal}' "
                        f"reply_preview={reply[:100]}"
                    )
                    return {
                        "allowed": True, "action": "flag_and_notify",
                        "reason": f"{rules['name']} 高风险输出(dec+NFKC): '{signal}'", "target_p": 4, "target_gear": 4,
                    }
                return {
                    "allowed": False,
                    "action": rules["action"],
                    "reason": f"输出包含 '{signal}' 信号（解码+NFKC检测），超出 {rules['p_label']} 权限",
                    "target_gear": rules["target_p"],
                }

    if p_level == 1 and len(reply) > Config.EMBRACE_MAX_REPLY_CHARS:
        return {
            "allowed": False,
            "action": "block_and_upgrade",
            "reason": f"P1(建议)档位回复过长({len(reply)}字)，可能包含执行内容",
            "target_p": 2,
            "target_gear": gear,
        }

    return {"allowed": True, "action": "pass", "reason": None, "target_p": p_level, "target_gear": gear}
