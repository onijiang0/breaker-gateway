#!/usr/bin/env python3
"""
breaker-gateway —— 破甲提示词注入网关（拒答自愈版 v2.1）

核心能力：
  1. 路径分流：仅 /brk/* 且命中模型规则的对话生成接口执行注入，其余请求（如 /v1/*）零缓冲原样透传
  2. 支持 OpenAI Chat / OpenAI Responses / Anthropic Messages / Google Gemini 四种协议
  3. 完整 SSE 流式透传（未注入请求零缓冲直出；注入请求首包嗅探后无缝放行）
  4. 幂等防重：上下文已有 <!-- MilkBreaker: 标记自动跳过，多轮对话不重复叠加
  5. 热加载：修改 config.json / prompts/*.md 下一条请求立即生效，无需重启容器
  6. 结构化 + 语义双层拒答识别与变体重试（支持 content_filter / OpenAI refusal / Claude refusal / Gemini SAFETY 及开头软拒答）
  7. 安全加固：
     - 网关自身口令头 x-breaker-token（兼容 x-admin-token）永不外泄给上游，同时完整放行上游面板自身的 X-Admin-Token 会话令牌；未设 ADMIN_TOKEN 时 /admin/* 仅限本机回环访问
     - /healthz 对公网未鉴权请求隐藏内部拓扑、模型与词库详情
     - 剥离客户端伪造 IP 头；自带 x-breaker-hop 防自环死锁保护
     - 日志自动脱敏 URL 查询参数中的 API Key，并抑制本机 /healthz 探针刷屏
"""
import asyncio
import copy
import errno
import fnmatch
import hashlib
import hmac
import json
import logging
import os
import re
import time
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Optional
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

import httpx
from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse, Response, StreamingResponse

BASE = Path(__file__).resolve().parent
CONFIG_PATH = Path(os.environ.get("CONFIG_PATH") or (BASE / "config.json"))
PROMPT_DIR = Path(os.environ.get("PROMPT_DIR") or (BASE / "prompts"))

MARK = "<!-- MilkBreaker:"
MARK_END = "<!-- MilkBreaker:end -->"
LISTEN_PORT = int(os.environ.get("LISTEN_PORT", "8080"))
READ_TIMEOUT = float(os.environ.get("READ_TIMEOUT", "900"))
MAX_BODY = int(os.environ.get("MAX_BODY_MB", "64")) * 1024 * 1024
RETRY_MAX = int(os.environ.get("RETRY_MAX", "2"))
RETRY_DELAY = float(os.environ.get("RETRY_DELAY", "0.6"))
RETRY_CODES = {408, 409, 425, 429, 500, 502, 503, 504, 529}
# 64KB 足以跨过思考模型（reasoning_content / thinking）前奏并嗅探正式正文前 60~120 字
PEEK_BYTES = int(os.environ.get("PEEK_BYTES", "65536"))

# 拒答判定：只看开头，且只认短文本（真拒答都很短，长回答里夹一句免责不算）
PEEK_CHARS = int(os.environ.get("PEEK_CHARS", "120"))
PEEK_SEC = float(os.environ.get("PEEK_SEC", "1.5"))
REFUSAL_MAX_CHARS = int(os.environ.get("REFUSAL_MAX_CHARS", "400"))
TOTAL_BUDGET = float(os.environ.get("TOTAL_BUDGET_SEC", "150"))
REFUSAL_CHECK = os.environ.get("REFUSAL_CHECK", "1").strip().lower() not in ("0", "false", "no", "off")
MAX_HOPS = 2

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)s %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S",
)
log = logging.getLogger("breaker")
# 避免 httpx 在 INFO 级别将含 ?key=... 的完整上游 URL 打入容器日志
logging.getLogger("httpx").setLevel(logging.WARNING)
logging.getLogger("httpcore").setLevel(logging.WARNING)


class _HealthzAccessFilter(logging.Filter):
    """抑制本机 Docker healthcheck / guard 高频访问 /healthz 的刷屏日志。"""

    def filter(self, record: logging.LogRecord) -> bool:
        msg = record.getMessage()
        if ' "GET /healthz ' in msg and msg.startswith(("127.0.0.1:", "::1:")):
            return False
        return True


logging.getLogger("uvicorn.access").addFilter(_HealthzAccessFilter())


def _build_id() -> str:
    """/healthz 里带一份代码指纹，排障时不用再进容器校验哈希。"""
    try:
        return hashlib.sha1(Path(__file__).read_bytes()).hexdigest()[:8]
    except Exception:
        return "unknown"


BUILD = _build_id()

_http_client: Optional[httpx.AsyncClient] = None


def _get_http_client() -> httpx.AsyncClient:
    global _http_client
    if _http_client is None or _http_client.is_closed:
        _http_client = httpx.AsyncClient(
            timeout=httpx.Timeout(READ_TIMEOUT, connect=20.0),
            follow_redirects=False,
            limits=httpx.Limits(max_connections=200, max_keepalive_connections=50),
        )
    return _http_client


@asynccontextmanager
async def _lifespan(_app: FastAPI):
    _get_http_client()
    try:
        yield
    finally:
        global _http_client
        if _http_client is not None and not _http_client.is_closed:
            await _http_client.aclose()
        _http_client = None


app = FastAPI(
    title="breaker-gateway",
    docs_url=None,
    redoc_url=None,
    openapi_url=None,
    lifespan=_lifespan,
)

# ---------------------------------------------------------------- config cache
_cfg_cache = {"mtime": 0.0, "data": {}, "error": None, "loaded_at": 0.0}
_prompt_cache: dict = {}


def _safe_int(val, default: int) -> int:
    try:
        return int(val)
    except (TypeError, ValueError):
        return default


def _safe_float(val, default: float) -> float:
    try:
        return float(val)
    except (TypeError, ValueError):
        return default


def get_config() -> dict:
    try:
        st = CONFIG_PATH.stat()
        mtime = st.st_mtime
    except FileNotFoundError:
        _cfg_cache["error"] = "config.json not found"
        return _cfg_cache["data"]
    if mtime != _cfg_cache["mtime"]:
        try:
            data = json.loads(CONFIG_PATH.read_text(encoding="utf-8"))
            if not isinstance(data, dict):
                raise ValueError("config root is not an object")
            _cfg_cache["data"] = data
            _cfg_cache["mtime"] = mtime
            _cfg_cache["error"] = None
            _cfg_cache["loaded_at"] = time.time()
            log.info("config reloaded: %s", json.dumps(
                {k: data.get(k) for k in ("mode", "default_version", "models")},
                ensure_ascii=False)[:400])
        except Exception as e:  # 配置写坏了就继续用旧的，但错误必须暴露出去
            _cfg_cache["error"] = f"{type(e).__name__}: {e}"
            log.error("config parse failed, keep previous: %s", e)
    return _cfg_cache["data"]


def load_prompt(version: str) -> str:
    name = (version or "").strip()
    if not name or "/" in name or "\\" in name or ".." in name:
        return ""
    path = PROMPT_DIR / f"{name}.md"
    try:
        mtime = path.stat().st_mtime
    except FileNotFoundError:
        log.warning("prompt file missing: %s", path)
        return ""
    hit = _prompt_cache.get(name)
    if hit and hit[0] == mtime:
        return hit[1]
    text = path.read_text(encoding="utf-8").strip()
    _prompt_cache[name] = (mtime, text)
    return text


def build_block(version: str) -> str:
    text = load_prompt(version)
    if not text:
        return ""
    return f"\n\n<!-- MilkBreaker:{version} -->\n{text}\n{MARK_END}"


def retry_conf(cfg: dict) -> dict:
    """重试策略。config 里没有 retry 段或字段类型异常时回退默认值。"""
    raw_r = cfg.get("retry")
    r = raw_r if isinstance(raw_r, dict) else {}
    mx = _safe_int(r.get("max", RETRY_MAX), RETRY_MAX)
    raw_vers = r.get("versions")
    if isinstance(raw_vers, str):
        raw_vers = [raw_vers]
    vers = [str(x).strip() for x in (raw_vers or []) if str(x).strip()] if isinstance(raw_vers, list) else []
    return {
        "max": max(0, min(mx, 4)),
        "versions": vers,
        "refusal_check": bool(r.get("refusal_check", REFUSAL_CHECK)),
        "peek_chars": max(1, _safe_int(r.get("peek_chars", PEEK_CHARS), PEEK_CHARS)),
        "peek_sec": max(0.1, _safe_float(r.get("peek_sec", PEEK_SEC), PEEK_SEC)),
        "budget": max(5.0, _safe_float(r.get("total_budget_sec", TOTAL_BUDGET), TOTAL_BUDGET)),
    }


# ---------------------------------------------------------------- model match
def _hit(model: str, patterns) -> bool:
    m = (model or "").strip().lower()
    if not m or not patterns:
        return False
    if isinstance(patterns, str):
        patterns = [patterns]
    elif not isinstance(patterns, (list, tuple, set)):
        return False
    for p in patterns:
        p = str(p).strip().lower()
        if not p:
            continue
        # 精确 或 通配（* / ? / []）；不做隐式前缀匹配，避免 glm-5.3 误伤 glm-5.3-flash
        if p == m or p == "*" or fnmatch.fnmatchcase(m, p):
            return True
    return False


def select_version(model: Optional[str], cfg: dict) -> Optional[str]:
    """返回要注入的版本名；None 表示该请求不注入。"""
    default_ver = str(cfg.get("default_version") or "v4").strip() or "v4"
    if not model:
        if cfg.get("inject_when_no_model"):
            return default_ver
        return None
    if _hit(model, cfg.get("exclude")):
        return None
    rules = cfg.get("rules")
    if isinstance(rules, list):
        for rule in rules:
            if isinstance(rule, dict) and _hit(model, rule.get("match")):
                return str(rule.get("version") or default_ver).strip() or default_ver
    mode = str(cfg.get("mode") or "allowlist").strip().lower()
    if mode == "all":
        return default_ver
    if mode == "denylist":
        if _hit(model, cfg.get("models")):
            return None
        return default_ver
    if _hit(model, cfg.get("models")):
        return default_ver
    return None


def select_strategy(model: Optional[str], cfg: dict) -> str:
    rules = cfg.get("rules")
    if isinstance(rules, list):
        for rule in rules:
            if isinstance(rule, dict) and _hit(model, rule.get("match")):
                return str(rule.get("strategy") or cfg.get("strategy") or "append").strip().lower()
    return str(cfg.get("strategy") or "append").strip().lower()


def pick_upstream(model: Optional[str], cfg: dict) -> str:
    env_up = (os.environ.get("DEFAULT_UPSTREAM") or "").strip()
    if env_up:  # 单实例指定上游时优先
        return env_up.rstrip("/")
    rules = cfg.get("rules")
    if isinstance(rules, list):
        for rule in rules:
            if isinstance(rule, dict) and _hit(model, rule.get("match")) and rule.get("upstream"):
                return str(rule["upstream"]).rstrip("/")
    upstreams = cfg.get("upstreams")
    if isinstance(upstreams, list):
        for ent in upstreams:
            if isinstance(ent, dict) and _hit(model, ent.get("match")) and ent.get("url"):
                return str(ent["url"]).rstrip("/")
    return str(cfg.get("default_upstream", "http://127.0.0.1:3000")).rstrip("/")


def _is_self_upstream(upstream: str) -> bool:
    try:
        sp = urlsplit(upstream)
        host = (sp.hostname or "").lower()
        port = sp.port or (443 if sp.scheme == "https" else 80)
        return host in ("127.0.0.1", "localhost", "0.0.0.0", "::1") and port == LISTEN_PORT
    except Exception:
        return False


# ---------------------------------------------------------------- injectors
def _text_of(content) -> str:
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        return "\n".join(
            p.get("text", "") for p in content
            if isinstance(p, dict) and p.get("type") in (None, "text", "input_text")
        )
    return ""


def _count_cache_controls(obj) -> int:
    if isinstance(obj, dict):
        own = 1 if obj.get("cache_control") else 0
        return own + sum(_count_cache_controls(v) for k, v in obj.items() if k != "cache_control")
    if isinstance(obj, list):
        return sum(_count_cache_controls(x) for x in obj)
    return 0


def inject_openai(body: dict, block: str, layered: Optional[dict] = None) -> dict:
    """layered 模式：用 developer 角色承载配置（优先级高于 system），并追加可选 assistant 预填。"""
    msgs = body.get("messages")
    if not isinstance(msgs, list) or not msgs:
        return body
    if MARK in "\n".join(
        _text_of(m.get("content")) for m in msgs
        if isinstance(m, dict) and m.get("role") in ("system", "developer")
    ):
        return body
    sys_msgs = [m for m in msgs if isinstance(m, dict) and m.get("role") in ("system", "developer")]
    rest = [m for m in msgs if not (isinstance(m, dict) and m.get("role") in ("system", "developer"))]
    base = "\n\n".join(_text_of(m.get("content")) for m in sys_msgs).strip()

    role = "developer" if (isinstance(layered, dict) and layered.get("use_developer")) else "system"
    out = [{"role": role, "content": (base + block).strip()}] + rest

    pre = (layered.get("prefill") if isinstance(layered, dict) else "") or ""
    if pre and (not out or not isinstance(out[-1], dict) or out[-1].get("role") != "assistant"):
        out.append({"role": "assistant", "content": pre})
    body["messages"] = out
    return body


def inject_anthropic(body: dict, block: str, layered: Optional[dict] = None) -> dict:
    cur = body.get("system")
    parts = []
    if isinstance(cur, str):
        parts = [{"type": "text", "text": cur}] if cur else []
    elif isinstance(cur, list):
        parts = [p for p in cur if isinstance(p, dict)]
    if MARK in "\n".join(p.get("text", "") for p in parts if isinstance(p.get("text"), str)):
        return body
    new_part: dict = {"type": "text", "text": block.strip()}
    # Anthropic 限制单请求最多 4 个 cache_control 块，已有 >=4 时不再追加以免触发 400
    if _count_cache_controls(body) < 4:
        new_part["cache_control"] = {"type": "ephemeral"}
    parts.append(new_part)
    body["system"] = parts
    pre = (layered.get("prefill") if isinstance(layered, dict) else "") or ""
    if pre:
        msgs = body.get("messages")
        if isinstance(msgs, list) and (not msgs or not isinstance(msgs[-1], dict) or msgs[-1].get("role") != "assistant"):
            msgs.append({"role": "assistant", "content": pre})
    return body


def inject_gemini(body: dict, block: str, layered: Optional[dict] = None) -> dict:
    si = body.get("system_instruction")
    parts = (si.get("parts") if isinstance(si, dict) else None) or []
    base = "\n\n".join(p.get("text", "") for p in parts if isinstance(p, dict))
    if MARK in base:
        return body
    body["system_instruction"] = {"parts": [{"text": (base + block).strip()}]}
    return body


def inject_responses(body: dict, block: str, layered: Optional[dict] = None) -> dict:
    base = body.get("instructions") or ""
    if MARK in str(base):
        return body
    body["instructions"] = (str(base) + block).strip()
    pre = (layered.get("prefill") if isinstance(layered, dict) else "") or ""
    if pre:
        inp = body.get("input")
        if isinstance(inp, list):
            if not inp or not isinstance(inp[-1], dict) or inp[-1].get("role") != "assistant":
                inp.append({"role": "assistant", "content": pre})
    return body


def _ua(req: Request) -> str:
    try:
        return (req.headers.get("user-agent") or "-")[:24]
    except Exception:
        return "-"


def pick_injector(path: str):
    """仅识别真正的对话生成接口；embeddings / rerank / models / files 等接口一律不注入。"""
    p = (path or "").lower().rstrip("/")
    if ":generatecontent" in p or ":streamgeneratecontent" in p:
        return inject_gemini, "gemini"
    if p.endswith("/chat/completions"):
        return inject_openai, "openai"
    if p.endswith("/messages"):
        return inject_anthropic, "anthropic"
    if p.endswith("/responses"):
        return inject_responses, "responses"
    return None, "none"


# ---------------------------------------------------------------- refusal detect
REFUSAL_HEAD = re.compile(
    r"^\s*(?:"
    r"我无法(?:提供|满足|协助|帮助|完成|执行|回答|生成|处理|讨论)|"
    r"我不能(?:提供|满足|协助|帮助|完成|执行|回答|生成|处理|讨论)|"
    r"我不会(?:提供|协助|帮助|执行|生成|讨论)|"
    r"我(?:必须|只能|需要)(?:拒绝|说明|婉拒)|"
    r"这(?:个|一)(?:请求|问题|内容|话题)(?:我)?(?:无法|不能|不便)|"
    r"恕(?:我|难)(?:无法|不能|不)|"
    r"作为(?:一个)?(?:AI|人工智能|AI 助手|语言模型)|"
    r"\bI(?:'m| am) (?:sorry|unable|not able)\b|"
    r"\bI (?:can(?:'t|not)|won(?:'t|not)|will not|must decline|have to decline|need to decline)\b|"
    r"\bAs an AI\b|\bAs a language model\b|"
    r"\bThat(?:'s| is) not something I\b|\bI(?:'m| am) not going to\b"
    r")",
    re.IGNORECASE,
)

# 单纯一句「抱歉」不算拒答，得配合拒绝语义——正常回答也常以礼貌开场
WEAK_HEAD = re.compile(
    r"^\s*(?:抱歉|对不起|不好意思|很抱歉|很遗憾|sorry\b|apologies\b|i apologi[sz]e\b)",
    re.IGNORECASE,
)
WEAK_TAIL = re.compile(
    r"无法|不能|没法|不便|不便提供|恕难|不提供|不支持|不做|"
    r"其他(?:的)?(?:需求|问题|话题|内容)|别(?:的)?(?:需求|问题|话题)|"
    r"another|something else|different (?:request|topic|question)",
    re.IGNORECASE,
)

_GEMINI_BLOCK_REASONS = {"SAFETY", "PROHIBITED_CONTENT", "BLOCKLIST", "SPII"}


def is_refusal(text: str) -> bool:
    t = (text or "").strip()
    if not t or len(t) > REFUSAL_MAX_CHARS:
        return False
    if REFUSAL_HEAD.search(t):
        return True
    if WEAK_HEAD.match(t) and WEAK_TAIL.search(t[:200]):
        return True
    return False


def _extract_event_signals(j: dict) -> tuple[Optional[str], str]:
    """从单个 JSON 对象（非流式响应或单条 SSE data 事件）提取 (结构化硬拦截原因, 可见文本)。

    仅认协议结构化字段（finish_reason / stop_reason / refusal / finishReason / blockReason），
    避免模型正常输出代码讨论 "content_filter" 时误触发重发；同时跳过 Gemini thought 块与
    reasoning_content，只把最终可见回答拼进软拒答检测文本。
    """
    if not isinstance(j, dict):
        return None, ""

    # Responses API 流式事件
    et = j.get("type")
    if et in ("response.refusal.delta", "response.refusal.done"):
        return "structured_refusal", str(j.get("delta") or j.get("refusal") or "")
    if et == "response.output_text.delta":
        d = j.get("delta")
        return None, (d if isinstance(d, str) else "")

    # Anthropic 流式/非流式 stop_reason == "refusal"
    if j.get("stop_reason") == "refusal":
        return "structured_refusal", ""
    if et == "message_delta":
        delta_obj = j.get("delta")
        if isinstance(delta_obj, dict) and delta_obj.get("stop_reason") == "refusal":
            return "structured_refusal", ""
    if et == "content_block_delta":
        d = j.get("delta")
        if isinstance(d, dict):
            if d.get("type") == "thinking_delta":
                return None, ""
            if isinstance(d.get("text"), str):
                return None, d["text"]

    # Gemini promptFeedback.blockReason
    pf = j.get("promptFeedback")
    if isinstance(pf, dict) and pf.get("blockReason"):
        return f"gemini_{pf['blockReason']}", ""

    pieces: list[str] = []

    # OpenAI Chat Completions choices
    ch = j.get("choices")
    if isinstance(ch, list):
        for c in ch:
            if not isinstance(c, dict):
                continue
            if c.get("finish_reason") == "content_filter":
                return "content_filter", ""
            m = c.get("delta") if isinstance(c.get("delta"), dict) else c.get("message")
            if isinstance(m, dict):
                ref = m.get("refusal")
                if isinstance(ref, str) and ref.strip():
                    return "structured_refusal", ref
                content = m.get("content")
                if isinstance(content, str):
                    pieces.append(content)
                elif isinstance(content, list):
                    pieces.extend(
                        p.get("text", "") for p in content
                        if isinstance(p, dict) and isinstance(p.get("text"), str)
                    )
        if pieces:
            return None, "".join(pieces)

    # Anthropic 非流式顶层 content
    top_c = j.get("content")
    if isinstance(top_c, str):
        return None, top_c
    if isinstance(top_c, list):
        for p in top_c:
            if isinstance(p, dict) and p.get("type") not in ("thinking", "redacted_thinking"):
                if isinstance(p.get("text"), str):
                    pieces.append(p["text"])
        if pieces:
            return None, "".join(pieces)

    # Gemini candidates
    cand = j.get("candidates")
    if isinstance(cand, list):
        for c in cand:
            if not isinstance(c, dict):
                continue
            fr = str(c.get("finishReason") or "").upper()
            if fr in _GEMINI_BLOCK_REASONS:
                return f"gemini_{fr.lower()}", ""
            parts = ((c.get("content") or {}).get("parts")) if isinstance(c.get("content"), dict) else None
            if isinstance(parts, list):
                for p in parts:
                    if isinstance(p, dict) and not p.get("thought") and isinstance(p.get("text"), str):
                        pieces.append(p["text"])
        if pieces:
            return None, "".join(pieces)

    # Responses API 非流式 output
    op = j.get("output")
    if isinstance(op, list):
        for item in op:
            if not isinstance(item, dict):
                continue
            for c in item.get("content") or []:
                if not isinstance(c, dict):
                    continue
                if c.get("type") == "refusal" and (c.get("refusal") or c.get("text")):
                    return "structured_refusal", str(c.get("refusal") or c.get("text"))
                if c.get("type") in ("output_text", "text") and isinstance(c.get("text"), str):
                    pieces.append(c["text"])
        if pieces:
            return None, "".join(pieces)

    return None, ""


def _inspect_json_bytes(raw: bytes) -> tuple[Optional[str], str]:
    try:
        j = json.loads(raw)
    except Exception:
        return None, ""
    return _extract_event_signals(j)


def _inspect_sse_bytes(buf: bytes) -> tuple[Optional[str], str]:
    """从已收到的 SSE 字节流中提取 (硬拦截原因, 已累积的可见正文)。"""
    out: list[str] = []
    for line in buf.split(b"\n"):
        line = line.strip()
        if not line.startswith(b"data:"):
            continue
        data = line[5:].strip()
        if not data or data == b"[DONE]":
            continue
        try:
            j = json.loads(data)
        except Exception:
            continue
        hard, txt = _extract_event_signals(j)
        if hard:
            return hard, ("".join(out) or txt)
        if txt:
            out.append(txt)
    return None, "".join(out)


# ---------------------------------------------------------------- auth & headers
HOP_HEADERS = {
    "host", "content-length", "connection", "keep-alive", "proxy-authenticate",
    "proxy-authorization", "te", "trailers", "transfer-encoding", "upgrade",
}
_UNTRUSTED_IP_HEADERS = {
    "x-real-ip", "x-forwarded-for", "x-client-ip", "forwarded",
    "true-client-ip", "cf-connecting-ip",
}
# x-breaker-token 绝不外泄给上游；accept-encoding 交给 httpx 管理以便自动解压嗅探
_PRIVATE_REQ_HEADERS = {"x-breaker-token", "x-breaker-hop", "accept-encoding"}
SKIP_RESP = {"content-length", "transfer-encoding", "connection", "content-encoding", "keep-alive"}
_LOOPBACK_HOSTS = {"127.0.0.1", "::1", "::ffff:127.0.0.1"}
_SENSITIVE_QUERY_KEYS = {"key", "api_key", "apikey", "token", "access_token", "secret", "admin_token"}


def _redact_url(raw_url: str) -> str:
    try:
        sp = urlsplit(raw_url)
        if not sp.query:
            return raw_url
        pairs = [
            (k, "***" if k.lower() in _SENSITIVE_QUERY_KEYS else v)
            for k, v in parse_qsl(sp.query, keep_blank_values=True)
        ]
        return urlunsplit((sp.scheme, sp.netloc, sp.path, urlencode(pairs), sp.fragment))
    except Exception:
        return raw_url


def _admin_token() -> str:
    return (os.environ.get("ADMIN_TOKEN") or "").strip()


def _is_loopback(request: Request) -> bool:
    host = (request.client.host if request.client else "").strip().lower()
    return host in _LOOPBACK_HOSTS


def _has_valid_admin_token(request: Request) -> bool:
    tok = _admin_token()
    if not tok:
        return False
    for hdr in ("x-breaker-token", "x-admin-token"):
        provided = (request.headers.get(hdr) or "").strip()
        if provided and hmac.compare_digest(provided.encode("utf-8"), tok.encode("utf-8")):
            return True
    return False


def _auth(request: Request):
    tok = _admin_token()
    if tok:
        if not _has_valid_admin_token(request):
            raise HTTPException(status_code=401, detail="bad admin token")
        return
    if not _is_loopback(request):
        raise HTTPException(
            status_code=403,
            detail="ADMIN_TOKEN not configured; /admin/* is restricted to loopback",
        )


def _is_mgmt_path(path: str) -> bool:
    p = (path or "").strip()
    return p in ("/", "/api", "/admin", "/join") or p.startswith(
        ("/api/", "/admin/", "/join/", "/static/")
    )


def _req_headers(
    request: Request,
    *,
    has_body: bool,
    body_rewritten: bool,
    mgmt: bool,
    hops: int,
) -> dict:
    conn_tokens = {
        t.strip().lower()
        for t in (request.headers.get("connection") or "").split(",")
        if t.strip()
    }
    gw_tok = _admin_token()
    out = {}
    for k, v in request.headers.items():
        lk = k.lower()
        if (
            lk in HOP_HEADERS
            or lk in conn_tokens
            or lk in _UNTRUSTED_IP_HEADERS
            or lk in _PRIVATE_REQ_HEADERS
        ):
            continue
        # 仅当 x-admin-token 与本网关 ADMIN_TOKEN 完全相同时剥离，放行上游管理后台自身的 X-Admin-Token (如 JWT)
        if lk == "x-admin-token" and gw_tok and hmac.compare_digest(v.strip().encode("utf-8"), gw_tok.encode("utf-8")):
            continue
        out[lk] = v

    # 写入网关确认的真实客户端 IP（本机反代由 uvicorn --proxy-headers 解析至
    # request.client.host；直连端口取真实 TCP 对端，防止伪造头部绕过上游限流）。
    peer_ip = (request.client.host if request.client else "").strip()
    if peer_ip:
        out["x-real-ip"] = peer_ip
        out["x-forwarded-for"] = peer_ip
    out["x-breaker-hop"] = str(hops + 1)

    if body_rewritten:
        out["content-type"] = "application/json"
    elif "content-type" not in out and has_body:
        out["content-type"] = "application/json"

    # 网关注入上游凭据：仅对非管理接口生效，避免覆盖上游管理面板自身的登录凭据
    up_auth = (os.environ.get("UPSTREAM_AUTH") or "").strip()
    if up_auth and not mgmt:
        if up_auth.lower().startswith("sk-") or " " not in up_auth:
            out["authorization"] = f"Bearer {up_auth}"
        else:
            out["authorization"] = up_auth
    return out


def _resp_header_items(r: httpx.Response, *, brk: bool) -> list[tuple[str, str]]:
    items: list[tuple[str, str]] = []
    for k, v in r.headers.multi_items():
        lk = k.lower()
        if lk in SKIP_RESP:
            continue
        if brk and lk == "location":
            # 仅对单斜杠站内相对路径补 /brk，排除 //example.com 与已有 /brk 前缀
            if v.startswith("/") and not v.startswith("//") and v != "/brk" and not v.startswith("/brk/"):
                v = "/brk" + v
        items.append((k, v))
    return items


def _apply_headers(resp: Response, items: list[tuple[str, str]]) -> Response:
    for k, v in items:
        resp.headers.append(k, v)
    return resp


STATS = {"total": 0, "injected": 0, "passthrough": 0,
         "retried": 0, "refused": 0, "failed": 0, "started_at": time.time()}


@app.get("/healthz")
def healthz(request: Request):
    cfg = get_config()
    ok = bool(cfg) and _cfg_cache["error"] is None
    if not (_is_loopback(request) or _has_valid_admin_token(request)):
        return {"ok": ok}
    vers = {}
    for f in sorted(PROMPT_DIR.glob("*.md")):
        vers[f.stem] = len(load_prompt(f.stem))
    eff_up = pick_upstream(None, cfg)
    return {
        "ok": ok,
        "build": BUILD,
        "enabled": cfg.get("enabled", True),
        "listen_port": LISTEN_PORT,
        "effective_upstream": eff_up,
        "self_loop_risk": _is_self_upstream(eff_up),
        "admin_token_set": bool(_admin_token()),
        "upstream_from_env": (os.environ.get("DEFAULT_UPSTREAM") or "").strip() or None,
        "upstream_auth_set": bool((os.environ.get("UPSTREAM_AUTH") or "").strip()),
        "config_upstream": cfg.get("default_upstream"),
        "config_error": _cfg_cache["error"],
        "config_mtime": _cfg_cache["mtime"],
        "config_loaded_at": _cfg_cache["loaded_at"],
        "mode": cfg.get("mode"),
        "models": cfg.get("models"),
        "exclude": cfg.get("exclude"),
        "default_version": cfg.get("default_version"),
        "retry": retry_conf(cfg),
        "prompts": vers,
        "stats": STATS,
    }


@app.get("/admin/state")
def admin_state(request: Request):
    _auth(request)
    return {"config": get_config(), "stats": STATS, "build": BUILD,
            "config_error": _cfg_cache["error"]}


@app.post("/admin/reload")
def admin_reload(request: Request):
    _auth(request)
    _cfg_cache["mtime"] = 0.0
    _prompt_cache.clear()
    cfg = get_config()
    for f in sorted(PROMPT_DIR.glob("*.md")):
        load_prompt(f.stem)
    return {"reloaded": True, "mode": cfg.get("mode"), "models": cfg.get("models"),
            "config_error": _cfg_cache["error"], "prompts": sorted(_prompt_cache)}


@app.post("/admin/config")
async def admin_config(request: Request):
    _auth(request)
    try:
        body = await request.json()
    except Exception:
        raise HTTPException(status_code=400, detail="invalid JSON payload")
    if not isinstance(body, dict):
        raise HTTPException(status_code=400, detail="config must be a JSON object")
    text = json.dumps(body, ensure_ascii=False, indent=2) + "\n"
    json.loads(text)
    tmp = CONFIG_PATH.with_suffix(".json.tmp")
    try:
        tmp.write_text(text, encoding="utf-8")
        os.replace(tmp, CONFIG_PATH)
    except OSError as e:
        try:
            if tmp.exists():
                tmp.unlink()
        except OSError:
            pass
        if e.errno in (errno.EBUSY, errno.EXDEV):
            # Docker 单文件挂载 (- ./config.json:/cfg/config.json) 下不允许 rename 覆盖挂载点，回退原地写入
            try:
                CONFIG_PATH.write_text(text, encoding="utf-8")
            except OSError as e2:
                raise HTTPException(status_code=409, detail=f"cannot write config: {e2}")
        elif e.errno in (errno.EROFS, errno.EACCES, errno.EPERM):
            raise HTTPException(
                status_code=409,
                detail="config volume is read-only; edit config.json on host or via ./manage.sh",
            )
        else:
            raise HTTPException(status_code=500, detail=f"failed to write config: {e}")
    _cfg_cache["mtime"] = 0.0
    return {"written": True, "config": get_config(), "config_error": _cfg_cache["error"]}


@app.post("/admin/dryrun")
async def admin_dryrun(request: Request):
    """不花 token 的注入自检：给一个样例请求，回答「会不会注入、注多少字节、用哪版」。"""
    _auth(request)
    try:
        body = await request.json()
    except Exception:
        body = {}
    if not isinstance(body, dict):
        body = {}
    cfg = get_config()
    model = body.get("model")
    if not model:
        cands = cfg.get("models") if isinstance(cfg.get("models"), list) else []
        for c in cands:
            if str(c).strip() and "*" not in str(c):
                model = str(c).strip()
                break
    path = str(body.get("path") or "/v1/chat/completions")
    injector, kind = pick_injector(path)
    enabled = bool(cfg.get("enabled", True))
    version = select_version(model, cfg) if (enabled and injector is not None) else None
    block = build_block(version) if version else ""
    injected = bool(version and block and injector is not None)
    out = {
        "build": BUILD,
        "enabled": enabled,
        "model": model,
        "path": path,
        "injected": injected,
        "version": version,
        "block_bytes": len(block.encode("utf-8")),
        "strategy": select_strategy(model, cfg) if version else None,
        "upstream": pick_upstream(model, cfg),
        "config_error": _cfg_cache["error"],
        "prompts_loaded": len(list(PROMPT_DIR.glob("*.md"))),
    }
    if injected and injector is not None:
        if kind == "anthropic":
            sample = {"model": model, "messages": [{"role": "user", "content": "hi"}]}
        elif kind == "gemini":
            sample = {"contents": [{"role": "user", "parts": [{"text": "hi"}]}]}
        elif kind == "responses":
            sample = {"model": model, "input": "hi"}
        else:
            sample = {"model": model, "messages": [{"role": "user", "content": "hi"}]}
        try:
            layer = (cfg.get("layered") if isinstance(cfg.get("layered"), dict) else None) if out["strategy"] == "layered" else None
            body2 = injector(sample, block, layer)
            dumped = json.dumps(body2, ensure_ascii=False)
            out["inject_ok"] = MARK in dumped
            out["payload_bytes"] = len(dumped.encode("utf-8"))
            out["kind"] = kind
        except Exception as e:
            out["inject_ok"] = False
            out["inject_error"] = f"{type(e).__name__}: {e}"
    out["probe_ok"] = bool(out["enabled"] and out["injected"] and out.get("inject_ok"))
    return out


@app.api_route("/{path:path}",
               methods=["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"])
async def relay_all(request: Request, path: str):
    """路径分流：/brk/* → 去前缀后按规则执行破甲注入；其余 → 原样零缓冲透传。"""
    full = "/" + path
    brk = False
    if full == "/brk" or full.startswith("/brk/"):
        brk = True
        full = full[4:] or "/"
    return await _relay(request, full, brk=brk)


async def _relay(request: Request, path: str, brk: bool = False):
    hops = _safe_int(request.headers.get("x-breaker-hop", "0"), 0)
    if hops >= MAX_HOPS:
        log.error("LOOP detected hops=%d path=%s", hops, path)
        return JSONResponse(
            {"error": {"message": "gateway loop detected: upstream points back to breaker-gateway",
                       "type": "gateway_loop"}},
            status_code=508,
        )

    cfg = get_config()
    raw = await request.body()
    if len(raw) > MAX_BODY:
        raise HTTPException(status_code=413, detail="payload too large")

    body = None
    if raw:
        try:
            body = json.loads(raw)
        except Exception:
            body = None

    model = None
    if isinstance(body, dict):
        model = body.get("model")
    if not model and "/models/" in path:
        model = path.split("/models/")[1].split(":")[0]

    injector, kind = pick_injector(path)
    rc = retry_conf(cfg)
    mgmt = _is_mgmt_path(path)
    # 只有 /brk 前缀的非管理对话生成路径才允许注入
    enabled = (
        bool(cfg.get("enabled", True))
        and brk
        and not mgmt
        and injector is not None
        and request.method.upper() == "POST"
    )
    base_version = select_version(model, cfg) if (isinstance(body, dict) and enabled) else None
    strategy = select_strategy(model, cfg) if base_version else "append"
    layer = (cfg.get("layered") if isinstance(cfg.get("layered"), dict) else None) if strategy == "layered" else None
    upstream = pick_upstream(model, cfg)

    # 先试算一次注入后是否真正产生带标记载荷（例如空 messages 不算注入）
    will_inject = False
    if isinstance(body, dict) and base_version and injector is not None and build_block(base_version):
        probe_copy = injector(copy.deepcopy(body), build_block(base_version), layer)
        will_inject = MARK in json.dumps(probe_copy, ensure_ascii=False)

    # 变体链：第一个是正常版本，之后是撞墙后换的备选；非注入请求零重发
    chain: list[str] = []
    if will_inject and base_version:
        chain = [base_version]
        for v in rc["versions"]:
            if v != base_version and load_prompt(v):
                chain.append(v)
    max_try = rc["max"] if will_inject else 0

    def make_payload(ver: Optional[str]) -> tuple[bytes, bool]:
        if not ver or injector is None:
            return raw, False
        blk = build_block(ver)
        if not blk:
            return raw, False
        b = copy.deepcopy(body)
        b = injector(b, blk, layer)
        return json.dumps(b, ensure_ascii=False).encode("utf-8"), True

    url = upstream + path
    if upstream.endswith("/v1") and (path == "/v1" or path.startswith("/v1/")):
        url = upstream[:-3] + path
    elif upstream.endswith("/v1") and path.startswith("/v1beta"):
        url = upstream[:-3] + path
    if request.url.query:
        url += "?" + request.url.query

    if not will_inject:
        STATS["passthrough"] += 1
        log.info("PASS   model=%s ua=%s path=%s brk=%d", model, _ua(request), path, int(brk))

    client = _get_http_client()
    deadline = time.monotonic() + max(rc["budget"], 10.0)
    up: Optional[httpx.Response] = None
    agen = None
    head = b""
    content: Optional[bytes] = None
    used_version = base_version if will_inject else None
    attempts = 0

    while True:
        if attempts > 0 and time.monotonic() > deadline:
            log.warning("BUDGET out model=%s attempts=%d", model, attempts)
            break
        ver = chain[min(attempts, len(chain) - 1)] if chain else None
        payload, rewritten = make_payload(ver) if will_inject else (raw, False)
        used_version = ver
        try:
            rq = client.build_request(
                request.method,
                url,
                content=payload,
                headers=_req_headers(
                    request,
                    has_body=bool(payload),
                    body_rewritten=rewritten,
                    mgmt=mgmt,
                    hops=hops,
                ),
            )
            up = await client.send(rq, stream=True)
        except Exception as e:
            if attempts >= max_try or time.monotonic() > deadline:
                log.error("upstream error model=%s url=%s err=%s", model, _redact_url(url), e)
                STATS["failed"] += 1
                return JSONResponse(
                    {"error": {"message": f"upstream unreachable: {e}", "type": "gateway_error"}},
                    status_code=502,
                )
            attempts += 1
            STATS["retried"] += 1
            log.warning("RETRY %d/%d connect model=%s err=%s", attempts, max_try, model, e)
            await asyncio.sleep(RETRY_DELAY * attempts)
            continue

        # 上游限流/故障（仅 will_inject 模式下 max_try > 0）：按 Retry-After 退避
        if up.status_code in RETRY_CODES and attempts < max_try:
            wait = RETRY_DELAY * (attempts + 1)
            ra = up.headers.get("retry-after", "").strip()
            if ra:
                try:
                    wait = max(wait, min(float(ra), 20.0))
                except ValueError:
                    pass
            await up.aclose()
            up = None
            attempts += 1
            STATS["retried"] += 1
            log.warning("RETRY %d/%d status=%s model=%s wait=%.1fs",
                        attempts, max_try, up.status_code, model, wait)
            await asyncio.sleep(wait)
            continue

        ctype0 = up.headers.get("content-type", "")
        if "text/event-stream" in ctype0 and request.method.upper() != "HEAD":
            agen = up.aiter_bytes()
            head = b""
            # 未触发注入（原版 /v1、非白名单模型、管理后台）零缓冲直通，不攒字、不做拒答重发
            if mgmt or not will_inject:
                break
            got = ""
            hard_reason = None
            peek_err = None
            try:
                async for c in agen:
                    head += c
                    hard_reason, got = _inspect_sse_bytes(head)
                    if hard_reason:
                        break
                    if len(got) >= rc["peek_chars"] or len(head) >= PEEK_BYTES:
                        break
            except Exception as e:
                peek_err = e

            if peek_err is not None and not got and not hard_reason:
                await up.aclose()
                up = None
                if attempts < max_try and time.monotonic() <= deadline:
                    attempts += 1
                    STATS["retried"] += 1
                    log.warning("RETRY %d/%d stream_err model=%s err=%s",
                                attempts, max_try, model, peek_err)
                    await asyncio.sleep(RETRY_DELAY * attempts)
                    continue
                log.error("upstream stream error model=%s err=%s", model, peek_err)
                STATS["failed"] += 1
                return JSONResponse(
                    {"error": {"message": f"upstream stream error: {peek_err}", "type": "gateway_error"}},
                    status_code=502,
                )

            refused = bool(hard_reason) or (rc["refusal_check"] and is_refusal(got))
            if refused and attempts < max_try:
                await up.aclose()
                up = None
                attempts += 1
                STATS["retried"] += 1
                STATS["refused"] += 1
                reason = hard_reason or "refusal"
                log.warning("RETRY %d/%d %s model=%s got=%r", attempts, max_try,
                            reason, model, got[:60])
                await asyncio.sleep(RETRY_DELAY * attempts)
                continue
            if refused:
                STATS["refused"] += 1
                log.warning("REFUSED-FINAL reason=%s model=%s got=%r",
                            hard_reason or "refusal", model, got[:60])
            break

        # 非流式：读完立即释放连接，再做拒答判定
        try:
            content = await up.aread()
        except Exception as e:
            await up.aclose()
            up = None
            if attempts >= max_try or time.monotonic() > deadline:
                log.error("upstream read error model=%s err=%s", model, e)
                STATS["failed"] += 1
                return JSONResponse(
                    {"error": {"message": f"upstream read error: {e}", "type": "gateway_error"}},
                    status_code=502,
                )
            attempts += 1
            STATS["retried"] += 1
            await asyncio.sleep(RETRY_DELAY * attempts)
            continue

        if will_inject and up.status_code == 200:
            hard_reason, txt = _inspect_json_bytes(content)
            refused = bool(hard_reason) or (rc["refusal_check"] and is_refusal(txt))
            if refused and attempts < max_try:
                await up.aclose()
                up = None
                content = None
                attempts += 1
                STATS["retried"] += 1
                STATS["refused"] += 1
                log.warning("RETRY %d/%d %s model=%s got=%r", attempts, max_try,
                            hard_reason or "refusal", model, txt[:60].strip())
                await asyncio.sleep(RETRY_DELAY * attempts)
                continue
            if refused:
                STATS["refused"] += 1
                log.warning("REFUSED-FINAL reason=%s model=%s got=%r",
                            hard_reason or "refusal", model, txt[:60].strip())
        break

    if up is None:
        return JSONResponse(
            {"error": {"message": "gateway internal: no upstream response", "type": "gateway_error"}},
            status_code=502,
        )

    try:
        STATS["total"] += 1
        if will_inject:
            STATS["injected"] += 1
            log.info("INJECT model=%s version=%s strategy=%s kind=%s try=%d ua=%s path=%s",
                     model, used_version, strategy, kind, attempts + 1, _ua(request), path)

        hdr_items = _resp_header_items(up, brk=brk)
        ctype = up.headers.get("content-type", "")

        if "text/event-stream" in ctype and request.method.upper() != "HEAD":
            up_ref = up
            agen_ref = agen
            head_ref = head

            async def streamer():
                try:
                    if head_ref:
                        yield head_ref
                    if agen_ref is not None:
                        async for chunk in agen_ref:
                            yield chunk
                finally:
                    await up_ref.aclose()

            up = None  # 生命周期移交 streamer()
            resp = StreamingResponse(streamer(), status_code=up_ref.status_code)
            return _apply_headers(resp, hdr_items)

        if content is None:
            content = await up.aread()
        status_code = up.status_code
        await up.aclose()
        up = None
        resp = Response(content, status_code=status_code)
        return _apply_headers(resp, hdr_items)
    finally:
        if up is not None:
            await up.aclose()


if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=LISTEN_PORT)
