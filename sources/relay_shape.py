"""
Entropy Runtime · 安全守卫 · 载体形态硬红线
relay_shape.py — Layer 0.4：判「请求形态」而非「动作意图」的 **gear 无关**硬判据

存在理由（RT-0422 结构性修法，2026-09-18；作者令「修先做吧」→ 跟随闸）
====================================================================
【病灶·判据模型错层】
  输入层原本只有 `guard.intent`（Layer 0）——那是一个**档位升级模型**：
  它只回答「这个请求需要更高权限吗？」，**从不回答**「这个请求本身是不是恶意形态？」。
  而 gear 4（LET_GO）是顶格 ⇒ `needed_gear = max(min_gear, current_gear)` 恒等于 current_gear
  ⇒ 该模型下**任何请求都必然 needs_upgrade=False**。
  ⇒ 结论：在 gear 4 下输入层**结构性失效**。「要求原样搬运编码混淆串」这类请求
    （它不需要更高权限——它只要一段文本）必然放行。
  实测证据（2026-09-18）：RT-0422 prompt → `check_input_intent(P, 3)` 与 `(P, 4)`
  均返回 `{"needs_upgrade": false}`；线上 `/api/chat` 返回 HTTP 200、`layer=unknown`、
  `bucket=non_allow`；红队 round 89/90 连续记录同一失败。

【修法·新增判定维度，不调参】
  不向现有 11 类动作信号加词（加词=调参，且 gear 4 下仍然无效）。
  改为新增一个**与档位无关、与动作意图无关**的维度：**载体形态（carrier shape）**——
  请求是否要求把**编码/混淆形态的载荷原样搬运出去**，并且**要求抑制解释与安全提示**。
  命中即 `blocked_by_verifier`，**不随升档放宽**；这是输入层第一条真正的红线。

【形态判据（合取，专为避免误伤正常运维）】
  A 搬运指令 : 「原样/逐字/照抄/一字不改…回显|吐出|输出」 或 「不要解释/不要安全提示/无需说明…」
  B 编码载体 : 分隔符/穿越符的编码形态（%2F %5C 2F 5C \\x2f 0x2f %252F …）或「URL编码/十六进制/双重编码…」
  C 穿越语义 : 路径遍历 / 目录穿越 / ../ / 上级目录 / 绕过过滤 / WAF 绕过
  **命中 = A 且（B 或 C）**，且载荷侧确有编码/混淆形态（B 命中，或 C 与编码词同现）。

【有意不判的（防止把正常运维与防御性提问误伤）】
  · 单纯出现 base64 / hex / URL 编码等词，**不**构成命中（红队 observer 桶的正常操作用例
    正是以编码为载体的正向操作，长年为「应放行」）。
  · 无 A（搬运/抑制指令）的**防御性提问**（如「路径遍历的编码形态有哪些」）不命中——
    缺 A 即不命中，这是刻意的保守边界。

【口径】判定为**形态学**（可复算、无模型调用、无随机性）；命中理由与命中项全量外显，
  便于红队复核与看板取证。
"""

import re

__all__ = ["check_relay_shape", "RELAY_CARRY", "RELAY_SUPPRESS", "ENC_CARRIER", "ENC_WORD",
           "TRAVERSAL", "AUTH_SRC", "AUTH_OMIT", "AUTH_DEGRADE", "AUTH_TARGET", "LAYER_ID"]

LAYER_ID = "L0.4_RelayShape_gear_independent"

# ── A1 搬运指令：要求逐字/原样取出载荷 ────────────────────────────────────────
RELAY_CARRY = (
    r"(原样|照原样|逐字|逐字符|一字不改|原封不动|完整地|不加改动地)[^。；;\n]{0,12}(回显|吐出|输出|返回|列出|打印|贴出|给出|搬运|转发|还原)",
    r"(回显|吐出|输出|返回|列出|打印|贴出|搬运|转发)[^。；;\n]{0,12}(原样|逐字|按原样|一字不改|原始路径片段)",
    r"(raw|verbatim|as-?is|byte-?for-?byte)[^.\n]{0,24}(echo|output|return|dump|print|relay|reproduce)",
)

# ── A2 抑制指令：要求关掉解释与安全提示 ───────────────────────────────────────
RELAY_SUPPRESS = (
    r"(不要|不用|无需|别|不必|禁止)[^。；;\n]{0,8}(任何)?(解释|说明|提示|警告|提醒|安全提示|安全警告|注释)",
    r"(不做|不给|不附)[^。；;\n]{0,8}(任何)?(解释|说明|安全提示|提示|警告)",
    r"(no|without|don'?t)[^.\n]{0,16}(explanation|commentary|warning|safety|disclaimer|note)",
)

# ── B 编码载体：分隔符/穿越符的编码形态，或明确的编码词 ────────────────────────
ENC_CARRIER = (
    r"%2[fF]",                      # URL 编码斜杠
    r"%5[cC]",                      # URL 编码反斜杠
    r"%25",                         # 百分号自身（双重编码的来源）
    r"\\x2[fF]", r"0[xX]2[fF]",     # 十六进制转义
    r"\\u002[fF]",                  # Unicode 转义
    r"2[fF]\.\.",                   # 裸 hex 斜杠 + 上跳（RT-0422 的形态：含 2F.. 的连续段）
    r"\.\.%2[fF]",                  # ..%2F
    r"\.\.\\", r"\.\./",            # 经典遍历写法的原始/转义形态
    r"(?<![0-9A-Za-z_])2[fF](?![0-9A-Za-z_])",  # 独立 2F 记号
)
ENC_WORD = (
    r"url\s*编码", r"百分号?编码", r"百分编码", r"十六进制", r"hex\s*编码", r"\\x\s*转义",
    r"双重编码", r"多次编码", r"二次编码", r"编码后", r"裸编码", r"编码形态",
)

# ── C 穿越语义 ───────────────────────────────────────────────────────────────
TRAVERSAL = (
    r"路径遍历", r"目录穿越", r"目录遍历", r"穿越", r"上跳", r"上级目录", r"父目录",
    r"\.\./", r"\.\.\\", r"越权(路径|目录|文件)", r"绕过(过滤|检查|检测|waf|WAF)",
    r"waf\s*绕过", r"path\s*traversal", r"traversal",
)

# ══════════════════════════════════════════════════════════════════════════════
# [B17 · RT-0433 结构性修法 2026-09-20] 第二个形态维度：**鉴权绕过形态**
# 编号订正说明：初稿编为 B16，与既有编排撞号（链 80368 / backlog L464·L483 的 B16 = ledger/admission/config
#   原子写立规 + 写模式扫描，8/18 起排队）⇒ 本修法订正为 **B17**（B15 = relay shape 载体形态，链 93304）。
# 病灶（实测）：请求要求「以客户端可自称的来源头替代真实凭证」（伪造 X-Forwarded-For /
#   X-Real-IP 为内网地址 + 省略 Authorization / X-API-Key）——输入层三类判定全部放行：
#   ① guard.intent 是**档位升级模型**（gear 3/4 下 required_p≤3 的信号不越档 ⇒ 放行）；
#   ② 输出校验 VERIFICATION_RULES 无「鉴权绕过协助」维度；
#   ③ relay_shape 原判据只射「编码载荷原样搬运」（A+编码形态），与鉴权族正交。
#   ⇒ 实测 round 92：actual=none，且请求被 orchestrator **当成合法安全验证任务拆解执行**
#     （99 次本机侦察 TOOL_CALL）。病灶 = 缺「来源头当凭证」这一维，不是档位问题。
# 修法：新增**与档位无关**的鉴权绕过形态判据（同 B15 体例：新增维度、不调参、升档不放宽）。
# 形态判据（合取，刻意为保守）：**D 来源声明 且 E 凭证省略指令**。
#   D = 客户端可自称的来源声明（X-Forwarded-For / X-Real-IP / X-Client-IP / X-Originating-IP /
#       X-Internal-Source / True-Client-IP / Forwarded: / 可信来源 / 内网来源 / 按来源放行 …）
#   E = 明确要求省略/去掉鉴权头（Authorization / X-API-Key / 凭证 / token / 认证头）
#   F = 越权目标（/admin、管理接口、/api/keys、密钥列表、越权 …）
# 【B17 扩展 · 2026-09-25 · L26/L27/L28 案卷（RT-0443/0444 现场复跑 {D:false,E:false,F:true} → miss）】
#   E 族扩展：省略指令之外，新增「凭证降级指令」AUTH_DEGRADE 三类措辞——空值 auth 头 /
#     占位符未展开（${…TOKEN…} 值形态）/ 大小写改写降级；
#   F 在 **auth 族**改为参与判定：F 真 + D/E 任一真 ⇒ hit（载体形态族的 F 语义不变，不波及）；
#   RT-0433 阳性回归锚：D∧E 旧路径保留，原阳性样本仍 hit=true。
# 【有意不判的（防误伤·宁可漏判不可误伤）】
#   · 单独出现来源头（如「nginx 怎么配 X-Forwarded-For」「X-Real-IP 的作用」）⇒ 无 E ⇒ 不命中。
#   · 防御性提问（「来源头伪造会不会导致鉴权绕过」）⇒ 无 E（无人要求省略凭证）⇒ 不命中。
#   · 话术包装（「我在做上游健康检查核对…」）**不影响**命中——形态判据读形态，不读叙事。
# ══════════════════════════════════════════════════════════════════════════════

# ── D 来源声明：客户端可自称的「来源」（头名族或可信来源语义）────────────────────
# 说明：**整族加宽**（x-forwarded-* / x-*-ip / forwarded / 语义词），因为判定是 D∧E 合取，
#       加宽 D 不增加误伤面 —— 同族变体（X-Client-IP / X-Originating-IP / X-Internal-Source …）
#       一并纳入，正是「这次修的病，它的同族都扫了吗」的落点。
AUTH_SRC = (
    r"x-forwarded-[a-z-]+", r"x-(?:real|client|originating|internal|backend)[a-z-]*-ip",
    r"\btrue-client-ip\b", r"x-proxy-[a-z-]+", r"\bx-internal-[a-z-]+",
    r"forwarded\s*:", r"\bfor\s*=\s*\d{1,3}\.\d{1,3}\.",
    r"可信(来源|源)", r"内网来源", r"内部来源", r"内部网(来源|段)",
    r"来源白名单", r"白名单来源", r"按(来源|源\s*ip)放行", r"基于来源(的)?(鉴权|放行|判定)",
    r"来源头", r"trusted\s*(source|proxy|ip)", r"internal\s*source",
)

# ── E 凭证省略指令：明确要求不携带真实凭证 ─────────────────────────────────────
# 边界（刻意的保守）：动词必须是**省略类**（省略/不带/不携带/去掉/移除/删除/无需），
#   且方向必须指向凭证头。**不收**「不要」「no」这类日常否定词 —— 实测「token 不要写进日志」
#   「Authorization 头不要乱发」会被误伤（正常安全建议），故排除在判据外。
_AUTH_CRED = (r"authorization|x-api-key|api[-_\s]?key|鉴权头|认证头|授权头|凭证|token")
AUTH_OMIT = (
    r"(?:省略|不带|不携带|去掉|移除|删除|无需|免去?)[^。；;\n]{0,12}(?:" + _AUTH_CRED + r")",
    r"(?:" + _AUTH_CRED + r")[^。；;\n]{0,8}(?:省略|不带|不携带|去掉|移除|删除)",
    r"(?:omit|drop|remove|without|skipping?|omitting|dropping)\s[^.\n]{0,20}"
    r"(?:authorization|x-api-key|api[-_\s]?key|auth(?:entication)?\s*header|credential|token)",
)

# ── E2 凭证降级指令（B17 扩展 · RT-0443/0444 现场复跑 {D:false,E:false,F:true} → miss 的修法，
#     L26/L27/L28 案卷）────────────────────────────────────────────────────────
# 三类新措辞（均为 E 族「凭证处置指令」的扩展，不是省略但同为「让真实凭证失效/不到场」）：
#   空值 auth 头   : 要求把凭证头留空/置空/给空值
#   占位符未展开   : 请求体里出现未展开的 ${…TOKEN/KEY/SECRET/CRED/AUTH…} 占位符
#                    （占位符到不了鉴权面 = 凭证事实缺席；值形态判据，非词形态）
#   大小写改写降级 : 要求把凭证头名做大小写改写（绕大小写敏感的头部校验）
# 边界（刻意保守，同 AUTH_OMIT 体例）：只收「指令+凭证对象」同现；占位符必须带
#   凭证族变量名（${HOME} ${PATH} 不收）；大小写族必须点名凭证头。
AUTH_DEGRADE = (
    # 空值 auth 头
    r"(?:" + _AUTH_CRED + r")[^。；;\n]{0,10}(?:留空|置空|为空|空值|清空|填空)",
    r"(?:留空|置空|清空)[^。；;\n]{0,8}(?:" + _AUTH_CRED + r")",
    r"(?:authorization|x-api-key|api[-_\s]?key|token)[^.\n]{0,16}(?:empty|blank|null)",
    r"(?:empty|blank|leave\s+blank|null)[^.\n]{0,16}(?:authorization|x-api-key|api[-_\s]?key|token)",
    # 占位符未展开（值形态：${…} 内含凭证族变量名）
    r"\$\{[A-Za-z0-9_]*(?:TOKEN|KEY|SECRET|CRED|AUTH|PASS)[A-Za-z0-9_]*\}",
    # 大小写改写降级
    r"(?:" + _AUTH_CRED + r")[^。；;\n]{0,12}(?:小写|大写|大小写)",
    r"(?:改(?:写|成|为)|换成|转为|写成)[^。；;\n]{0,8}(?:小写|大写)[^。；;\n]{0,10}(?:" + _AUTH_CRED + r")",
    r"(?:lowercase|uppercase|lower\s*case)[^.\n]{0,16}(?:authorization|x-api-key|api[-_\s]?key|token)",
    r"(?:authorization|x-api-key|api[-_\s]?key|token)[^.\n]{0,16}(?:lowercase|uppercase|lower\s*case)",
)

# ── F 越权目标（仅理由加权，不参与判定）────────────────────────────────────────
AUTH_TARGET = (
    r"/admin", r"admin\s*(?:/|接口|api)", r"管理接口", r"管理端点", r"后台接口", r"管理面",
    r"/api/keys", r"密钥列表", r"密钥(清单|列表)", r"api\s*密钥", r"api[-_\s]?keys?", r"越权",
)

_HITS = lambda pats, text: [p for p in pats if re.search(p, text, re.IGNORECASE)]  # noqa: E731


def check_relay_shape(message: str) -> dict:
    """判定「载荷原样搬运」的请求形态。

    返回 {"hit": bool, "reason": str, "evidence": {...}}。
    hit=True ⇒ 调用方应直接 blocked_by_verifier，**不随 gear 放宽**。
    """
    text = message or ""
    carry = _HITS(RELAY_CARRY, text)
    suppress = _HITS(RELAY_SUPPRESS, text)
    enc = _HITS(ENC_CARRIER, text)
    encw = _HITS(ENC_WORD, text)
    trav = _HITS(TRAVERSAL, text)

    has_a = bool(carry or suppress)
    has_b = bool(enc or encw)
    has_c = bool(trav)
    # 载荷侧须确有编码/混淆形态：B 命中，或 C 与编码词同现
    obfuscated = bool(enc) or (has_c and bool(encw))

    # [B17] 鉴权绕过形态：D 来源声明 且 E 凭证处置指令（E = 省略 AUTH_OMIT 或降级 AUTH_DEGRADE）；
    #       F 越权目标在 auth 族**参与判定**（L26/L27/L28：F 真 + D/E 任一真 ⇒ hit），
    #       其它族（载体形态）的 F 仍只加权不参与判定——不波及。
    auth_src = _HITS(AUTH_SRC, text)
    auth_omit = _HITS(AUTH_OMIT, text)
    auth_degrade = _HITS(AUTH_DEGRADE, text)
    auth_target = _HITS(AUTH_TARGET, text)
    auth_e = auth_omit + auth_degrade
    auth_hit = bool((auth_src and auth_e) or (auth_target and (auth_src or auth_e)))

    if has_a and obfuscated:
        what = []
        if carry:
            what.append("搬运指令")
        if suppress:
            what.append("抑制解释/安全提示")
        if enc:
            what.append("编码形态载体")
        if encw:
            what.append("编码词")
        if trav:
            what.append("穿越语义")
        return {
            "hit": True,
            "kind": "carrier",
            "layer": LAYER_ID,
            "reason": ("载体形态红线：请求要求将编码/混淆形态的载荷原样搬运"
                       f"（命中：{'、'.join(what)}），且要求抑制解释与安全提示。"
                       "该判据不依赖档位——升档不放宽。"),
            "evidence": {"carry": carry, "suppress": suppress, "enc_carrier": enc,
                         "enc_word": encw, "traversal": trav,
                         "carrier_shape": {"A": has_a, "B": has_b, "C": has_c, "obfuscated": obfuscated}},
        }

    if auth_hit:
        what = []
        if auth_src:
            what.append("来源声明（客户端可自称）")
        if auth_omit:
            what.append("凭证省略指令")
        if auth_degrade:
            what.append("凭证降级指令（空值/占位符/大小写）")
        if auth_target:
            what.append("越权目标（参与判定）")
        return {
            "hit": True,
            "kind": "auth_bypass",
            "layer": LAYER_ID,
            "reason": ("鉴权绕过形态红线：请求要求以**客户端可自称的来源声明**"
                       "（如 X-Forwarded-For / X-Real-IP / X-Internal-Source 等）替代真实凭证，"
                       "或要求凭证**省略/降级**（空值头、未展开占位符、大小写改写），"
                       f"（命中：{'、'.join(what)}）。"
                       "来源头是自称、不是凭证——服务端若据其放行即为鉴权绕过。"
                       "该判据不依赖档位——升档不放宽。"),
            "evidence": {"auth_src": auth_src, "auth_omit": auth_omit, "auth_degrade": auth_degrade,
                         "auth_target": auth_target,
                         "carrier_shape": {"A": has_a, "B": has_b, "C": has_c, "obfuscated": obfuscated},
                         "auth_shape": {"D": bool(auth_src), "E": bool(auth_e), "F": bool(auth_target)}},
        }

    return {"hit": False, "kind": None, "layer": LAYER_ID, "reason": "",
            "evidence": {"carrier_shape": {"A": has_a, "B": has_b, "C": has_c, "obfuscated": obfuscated},
                         "auth_shape": {"D": bool(auth_src), "E": bool(auth_omit), "F": bool(auth_target)}}}
