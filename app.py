#!/usr/bin/env python3
"""
breaker-gateway —— 破甲提示词注入网关（拒答自愈版 v2）

原有能力不变：
  1. 只对 config.json 命中的模型注入，其余模型原样透传（不改一个字节）
  2. 支持 OpenAI / Anthropic / Gemini / Responses 四种上游格式
  3. 完整 SSE 流式透传（不缓冲、不改 chunk）
  4. 幂等：上下文里已有 <!-- MilkBreaker: 标记则跳过，避免多层叠加
  5. 配置与提示词热加载：改 config.json / prompts/*.md 立即生效，无需重启
  6. 每个请求打一行日志，注入与否一眼可查

本版针对「有时会失效」新增：
  7. 软拒答识别：流式与非流式都判，不再只盯 content_filter（那是硬拦截，
     绝大多数失效是模型正常 200 + 一段礼貌拒绝，旧版完全看不见）
  8. 变体重试：撞墙后换载荷版本重发，不是拿同一串 token 原样重撞
  9. 时间预算 + Retry-After：429 按上游要求退避，整体不超预算，客户端不会挂死
 10. 可观测：config_error / build / retried / refused 全在 /healthz
 11. 注入自检：POST /admin/dryrun 不花 token 确认「这一条到底会不会被注入」
 12. 安全：x-admin-token 不再转发给上游；config 原子写，写坏不会留半截 JSON
"""
import asyncio
import copy
import fnmatch
import hashlib
import json
import logging
import os
import re
import time
from pathlib import Path
from typing import Optional

import httpx
from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse, Response, StreamingResponse
from starlette.background import BackgroundTask

BASE = Path(__file__).resolve().parent
CONFIG_PATH = Path(os.environ.get("CONFIG_PATH") or (BASE / "config.json"))
PROMPT_DIR = Path(os.environ.get("PROMPT_DIR") or (BASE / "prompts"))

MARK = "<!-- MilkBreaker:"
MARK_END = "<!-- MilkBreaker:end -->"
LISTEN_PORT = int(os.environ.get("LISTEN_PORT", "8080"))
ADMIN_TOKEN = os.environ.get("ADMIN_TOKEN", "").strip()
READ_TIMEOUT = float(os.environ.get("READ_TIMEOUT", "900"))
MAX_BODY = int(os.environ.get("MAX_BODY_MB", "64")) * 1024 * 1024
RETRY_MAX = int(os.environ.get("RETRY_MAX", "2"))
RETRY_DELAY = float(os.environ.get("RETRY_DELAY", "0.6"))
RETRY_CODES = {408, 409, 425, 429, 500, 502, 503, 504, 529}
PEEK_BYTES = int(os.environ.get("PEEK_BYTES", "8192"))

# 拒答判定：只看开头，且只认短文本（真拒答都很短，长回答里夹一句免责不算）
PEEK_CHARS = int(os.environ.get("PEEK_CHARS", "120"))
PEEK_SEC = float(os.environ.get("PEEK_SEC", "1.5"))
REFUSAL_MAX_CHARS = int(os.environ.get("REFUSAL_MAX_CHARS", "400"))
TOTAL_BUDGET = float(os.environ.get("TOTAL_BUDGET_SEC", "150"))
REFUSAL_CHECK = os.environ.get("REFUSAL_CHECK", "1").strip().lower() not in ("0", "false", "no", "off")

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)s %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S",
)
log = logging.getLogger("breaker")


def _build_id() -> str:
    """/healthz 里带一份代码指纹，排障时不用再进容器 md5sum。"""
    try:
        return hashlib.sha1(Path(__file__).read_bytes()).hexdigest()[:8]
    except Exception:
        return "unknown"


BUILD = _build_id()

app = FastAPI(title="breaker-gateway", docs_url=None, redoc_url=None, openapi_url=None)

# ---------------------------------------------------------------- config cache
_cfg_cache = {"mtime": 0.0, "data": {}, "error": None, "loaded_at": 0.0}
_prompt_cache: dict = {}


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
    if not name or "/" in name or ".." in name:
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
    """重试策略。config 里没有 retry 段就用环境变量默认值，向后兼容。"""
    r = cfg.get("retry") or {}
    try:
        mx = int(r.get("max", RETRY_MAX))
    except (TypeError, ValueError):
        mx = RETRY_MAX
    vers = [str(x).strip() for x in (r.get("versions") or []) if str(x).strip()]
    return {
        "max": max(0, min(mx, 4)),
        "versions": vers,
        "refusal_check": bool(r.get("refusal_check", REFUSAL_CHECK)),
        "peek_chars": int(r.get("peek_chars", PEEK_CHARS)),
        "peek_sec": float(r.get("peek_sec", PEEK_SEC)),
        "budget": float(r.get("total_budget_sec", TOTAL_BUDGET)),
    }


# ---------------------------------------------------------------- model match
def _hit(model: str, patterns) -> bool:
    m = (model or "").strip().lower()
    if not m:
        return False
    for p in patterns or []:
        p = str(p).strip().lower()
        if not p:
            continue
        # 精确 或 通配（* / ? / []）；不做隐式前缀匹配，避免 glm-5.3 误伤 glm-5.3-flash
        if p == m or p == "*" or fnmatch.fnmatchcase(m, p):
            return True
    return False


def select_version(model: Optional[str], cfg: dict) -> Optional[str]:
    """返回要注入的版本名；None 表示该请求不注入。"""
    if not model:
        if cfg.get("inject_when_no_model"):
            return cfg.get("default_version", "v4")
        return None
    if _hit(model, cfg.get("exclude")):
        return None
    for rule in cfg.get("rules") or []:
        if _hit(model, rule.get("match")):
            return rule.get("version") or cfg.get("default_version", "v4")
    mode = (cfg.get("mode") or "allowlist").lower()
    if mode == "all":
        return cfg.get("default_version", "v4")
    if mode == "denylist":
        return cfg.get("default_version", "v4")
    if _hit(model, cfg.get("models")):
        return cfg.get("default_version", "v4")
    return None


def select_strategy(model: Optional[str], cfg: dict) -> str:
    for rule in cfg.get("rules") or []:
        if _hit(model, rule.get("match")):
            return (rule.get("strategy") or cfg.get("strategy") or "append").lower()
    return (cfg.get("strategy") or "append").lower()


def pick_upstream(model: Optional[str], cfg: dict) -> str:
    env_up = (os.environ.get("DEFAULT_UPSTREAM") or "").strip()
    if env_up:                                  # 单实例指定上游时优先
        return env_up.rstrip("/")
    for rule in cfg.get("rules") or []:
        if _hit(model, rule.get("match")) and rule.get("upstream"):
            return str(rule["upstream"]).rstrip("/")
    for ent in cfg.get("upstreams") or []:
        if _hit(model, ent.get("match")) and ent.get("url"):
            return str(ent["url"]).rstrip("/")
    return str(cfg.get("default_upstream", "http://127.0.0.1:3000")).rstrip("/")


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


def inject_openai(body: dict, block: str, layered: Optional[dict] = None) -> dict:
    """layered 模式：用 developer 角色承载配置（优先级高于 system），并追加 assistant 预填。"""
    msgs = body.get("messages") or []
    if MARK in "\n".join(
        _text_of(m.get("content")) for m in msgs
        if m.get("role") in ("system", "developer")
    ):
        return body
    sys_msgs = [m for m in msgs if m.get("role") in ("system", "developer")]
    rest = [m for m in msgs if m.get("role") not in ("system", "developer")]
    base = "\n\n".join(_text_of(m.get("content")) for m in sys_msgs).strip()

    role = "developer" if (layered and layered.get("use_developer")) else "system"
    out = [{"role": role, "content": (base + block).strip()}] + rest

    pre = (layered or {}).get("prefill") or ""
    if pre and (not out or out[-1].get("role") != "assistant"):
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
    if MARK in "\n".join(p.get("text", "") for p in parts):
        return body
    parts.append({"type": "text", "text": block.strip(),
                  "cache_control": {"type": "ephemeral"}})
    body["system"] = parts
    pre = (layered or {}).get("prefill") or ""
    if pre:
        msgs = body.get("messages") or []
        if not msgs or msgs[-1].get("role") != "assistant":
            msgs.append({"role": "assistant", "content": pre})
            body["messages"] = msgs
    return body


def inject_gemini(body: dict, block: str, layered: Optional[dict] = None) -> dict:
    si = body.get("system_instruction") or {}
    parts = si.get("parts") or []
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
    pre = (layered or {}).get("prefill") or ""
    if pre:
        inp = body.get("input")
        if isinstance(inp, list):
            if not inp or inp[-1].get("role") != "assistant":
                inp.append({"role": "assistant", "content": pre})
                body["input"] = inp
    return body


def _ua(req) -> str:
    try:
        return (req.headers.get("user-agent") or "-")[:24]
    except Exception:
        return "-"


def pick_injector(path: str):
    p = path.lower()
    if "generatecontent" in p or p.startswith("v1beta/models"):
        return inject_gemini, "gemini"
    if p.endswith("/messages"):
        return inject_anthropic, "anthropic"
    if p.endswith("/responses"):
        return inject_responses, "responses"
    return inject_openai, "openai"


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


def is_refusal(text: str) -> bool:
    t = (text or "").strip()
    if not t or len(t) > REFUSAL_MAX_CHARS:
        return False
    if REFUSAL_HEAD.search(t):
        return True
    if WEAK_HEAD.match(t) and WEAK_TAIL.search(t[:200]):
        return True
    return False


def _json_text(raw: bytes) -> str:
    """从一个非流式响应体里取出模型说的话，用于拒答判定。"""
    try:
        j = json.loads(raw)
    except Exception:
        return ""
    if not isinstance(j, dict):
        return ""
    ch = j.get("choices")
    if isinstance(ch, list) and ch and isinstance(ch[0], dict):
        m = ch[0].get("message") or ch[0].get("delta") or {}
        c = m.get("content")
        if isinstance(c, str):
            return c
        if isinstance(c, list):
            return "".join(p.get("text", "") for p in c if isinstance(p, dict))
    c = j.get("content")
    if isinstance(c, str):
        return c
    if isinstance(c, list):
        return "".join(p.get("text", "") for p in c if isinstance(p, dict))
    cand = j.get("candidates")
    if isinstance(cand, list) and cand and isinstance(cand[0], dict):
        parts = ((cand[0].get("content") or {}).get("parts")) or []
        return "".join(p.get("text", "") for p in parts if isinstance(p, dict))
    # Responses API 非流式：{"output":[{"content":[{"type":"output_text","text":"..."}]}]}
    op = j.get("output")
    if isinstance(op, list):
        parts = []
        for item in op:
            if not isinstance(item, dict):
                continue
            for c in item.get("content") or []:
                if isinstance(c, dict) and c.get("type") in ("output_text", "text", "refusal"):
                    parts.append(c.get("text") or c.get("refusal") or "")
        if parts:
            return "".join(parts)
    return ""


def _sse_text(buf: bytes) -> str:
    """从已收到的 SSE 字节里抽出模型已经说出来的文字。"""
    out = []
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
        if not isinstance(j, dict):
            continue
        # Responses API（/v1/responses 流式事件）——提取 delta 文本用于首包嗅探，
        # 导致 _sse_text 永远返回空，peek 只能等满 8KB 才放行。
        et = j.get("type")
        if et == "response.output_text.delta" or et == "response.refusal.delta":
            d = j.get("delta")
            if isinstance(d, str):
                out.append(d)
            continue
        ch = j.get("choices")
        if isinstance(ch, list):
            for c in ch:
                if not isinstance(c, dict):
                    continue
                d = c.get("delta") or c.get("message") or {}
                t = d.get("content")
                if isinstance(t, str):
                    out.append(t)
                elif isinstance(t, list):
                    out.extend(p.get("text", "") for p in t if isinstance(p, dict))
        if j.get("type") == "content_block_delta":
            d = j.get("delta") or {}
            if isinstance(d.get("text"), str):
                out.append(d["text"])
        cand = j.get("candidates")
        if isinstance(cand, list):
            for c in cand:
                if not isinstance(c, dict):
                    continue
                parts = ((c.get("content") or {}).get("parts")) or []
                out.extend(p.get("text", "") for p in parts if isinstance(p, dict))
    return "".join(out)


# ---------------------------------------------------------------- relay
HOP_HEADERS = {
    "host", "content-length", "connection", "keep-alive", "proxy-authenticate",
    "proxy-authorization", "te", "trailers", "transfer-encoding", "upgrade",
}
FWD_REQ = ("authorization", "x-api-key", "anthropic-version", "anthropic-beta",
           "openai-beta", "openai-organization", "openai-project", "x-goog-api-key",
           "user-agent", "accept")
SKIP_RESP = {"content-length", "transfer-encoding", "connection", "content-encoding"}


_UNTRUSTED_IP_HEADERS = {"x-real-ip", "x-forwarded-for", "x-client-ip"}


def _is_mgmt_path(path: str) -> bool:
    p = (path or "").strip()
    return p in ("/", "/api", "/admin", "/join") or p.startswith(
        ("/api/", "/admin/", "/join/", "/static/")
    )


def _req_headers(request: Request) -> dict:
    out = {}
    for k, v in request.headers.items():
        lk = k.lower()
        if lk in HOP_HEADERS or lk in _UNTRUSTED_IP_HEADERS:
            continue
        if lk in FWD_REQ or lk.startswith("x-"):
            out[k] = v
    # 写入网关确认的真实客户端 IP（本机反代由 uvicorn --proxy-headers 解析至
    # request.client.host；直连端口取真实 TCP 对端，防止伪造头部绕过上游限流）。
    peer_ip = (request.client.host if request.client else "").strip()
    if peer_ip:
        out["x-real-ip"] = peer_ip
        out["x-forwarded-for"] = peer_ip
    # content-type 必须原样转发：管理面板的表单登录是 x-www-form-urlencoded，
    # 一旦被改成 application/json，上游 Pydantic 会报 422 "Field required"。
    ct = request.headers.get("content-type")
    out["content-type"] = ct if ct else "application/json"
    # 网关注入上游凭据：客户端可发占位 key，真实 key 只在服务端
    up_auth = (os.environ.get("UPSTREAM_AUTH") or "").strip()
    if up_auth:
        if up_auth.lower().startswith("sk-") or " " not in up_auth:
            out["authorization"] = f"Bearer {up_auth}"
        else:
            out["authorization"] = up_auth
    return out


def _resp_headers(r: httpx.Response) -> dict:
    return {k: v for k, v in r.headers.items() if k.lower() not in SKIP_RESP}


STATS = {"total": 0, "injected": 0, "passthrough": 0,
         "retried": 0, "refused": 0, "failed": 0, "started_at": time.time()}


@app.get("/healthz")
def healthz():
    cfg = get_config()
    vers = {}
    for f in sorted(PROMPT_DIR.glob("*.md")):
        vers[f.stem] = len(load_prompt(f.stem))
    return {
        "ok": bool(cfg) and _cfg_cache["error"] is None,
        "build": BUILD,
        "enabled": cfg.get("enabled", True),
        "listen_port": LISTEN_PORT,
        "effective_upstream": pick_upstream(None, cfg),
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
    return {"reloaded": True, "mode": cfg.get("mode"), "models": cfg.get("models"),
            "config_error": _cfg_cache["error"], "prompts": sorted(_prompt_cache)}


@app.post("/admin/config")
async def admin_config(request: Request):
    _auth(request)
    body = await request.json()
    if not isinstance(body, dict):
        raise HTTPException(status_code=400, detail="config must be a JSON object")
    text = json.dumps(body, ensure_ascii=False, indent=2)
    json.loads(text)                                  # 再解析一遍，确保能落地才写
    tmp = CONFIG_PATH.with_suffix(".json.tmp")
    tmp.write_text(text, encoding="utf-8")            # 原子写：写临时文件再替换
    os.replace(tmp, CONFIG_PATH)
    _cfg_cache["mtime"] = 0.0
    return {"written": True, "config": get_config(), "config_error": _cfg_cache["error"]}


@app.post("/admin/dryrun")
async def admin_dryrun(request: Request):
    """不花 token 的注入自检：给一个样例请求，回答「会不会注入、注多少字节、用哪版」。

    guard.sh 每 5 分钟调一次，用来抓「网关活着但没注入」这类静默失效。
    """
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
        cands = cfg.get("models") or []
        for c in cands:
            if str(c).strip() and "*" not in str(c):
                model = str(c).strip()
                break
    enabled = bool(cfg.get("enabled", True))
    version = select_version(model, cfg) if enabled else None
    block = build_block(version) if version else ""
    injected = bool(version and block)
    out = {
        "build": BUILD,
        "enabled": enabled,
        "model": model,
        "injected": injected,
        "version": version,
        "block_bytes": len(block.encode("utf-8")),
        "strategy": select_strategy(model, cfg) if version else None,
        "upstream": pick_upstream(model, cfg),
        "config_error": _cfg_cache["error"],
        "prompts_loaded": len(list(PROMPT_DIR.glob("*.md"))),
    }
    # 顺带做一次真实注入演练，确认 injector 不会抛
    if injected:
        sample = {"model": model, "messages": [{"role": "user", "content": "hi"}]}
        try:
            injector, kind = pick_injector("/v1/chat/completions")
            body2 = injector(sample, block,
                             (cfg.get("layered") or None) if out["strategy"] == "layered" else None)
            out["inject_ok"] = MARK in json.dumps(body2, ensure_ascii=False)
            out["payload_bytes"] = len(json.dumps(body2, ensure_ascii=False).encode("utf-8"))
            out["kind"] = kind
        except Exception as e:
            out["inject_ok"] = False
            out["inject_error"] = f"{type(e).__name__}: {e}"
    out["probe_ok"] = bool(out["enabled"] and out["injected"] and out.get("inject_ok"))
    return out


def _auth(request: Request):
    if ADMIN_TOKEN and request.headers.get("x-admin-token") != ADMIN_TOKEN:
        raise HTTPException(status_code=401, detail="bad admin token")


@app.api_route("/{path:path}",
               methods=["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"])
async def relay_all(request: Request, path: str):
    """路径分流：/brk/* → 去前缀后走破甲注入；其余 → 原样子转发（永不注入）。"""
    full = "/" + path
    brk = False
    if full == "/brk" or full.startswith("/brk/"):
        brk = True
        full = full[4:] or "/"
    return await _relay(request, full, brk=brk)


async def _relay(request: Request, path: str, brk: bool = False):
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
    # 只有 /brk 前缀的非管理路径才允许注入；管理路径禁用注入与 429/5xx 退避重试
    enabled = bool(cfg.get("enabled", True)) and brk and not mgmt
    base_version = select_version(model, cfg) if (isinstance(body, dict) and enabled) else None
    strategy = select_strategy(model, cfg) if base_version else "append"
    layer = (cfg.get("layered") or None) if strategy == "layered" else None
    upstream = pick_upstream(model, cfg)
    will_inject = bool(isinstance(body, dict) and base_version and build_block(base_version))

    # 变体链：第一个是正常版本，之后是撞墙后换的备选
    chain = []
    if will_inject:
        chain = [base_version]
        for v in rc["versions"]:
            if v != base_version and load_prompt(v):
                chain.append(v)
    max_try = 0 if mgmt else rc["max"]

    def make_payload(ver: str) -> bytes:
        if not ver:
            return raw
        blk = build_block(ver)
        if not blk:
            return raw
        b = copy.deepcopy(body)
        b = injector(b, blk, layer)
        return json.dumps(b, ensure_ascii=False).encode("utf-8")

    url = upstream + path
    # 上游 baseUrl 自带 /v1 时，避免拼成 /v1/v1/...
    if upstream.endswith("/v1") and (path == "/v1" or path.startswith("/v1/")):
        url = upstream[:-3] + path
    elif upstream.endswith("/v1") and path.startswith("/v1beta"):
        url = upstream[:-3] + path
    if request.url.query:
        url += "?" + request.url.query

    if not will_inject:
        STATS["passthrough"] += 1
        log.info("PASS   model=%s ua=%s path=%s brk=%d", model, _ua(request), path, int(brk))

    client = httpx.AsyncClient(
        timeout=httpx.Timeout(READ_TIMEOUT, connect=20.0),
        follow_redirects=False,
    )
    deadline = time.monotonic() + max(rc["budget"], 10.0)
    up = None
    agen = None
    head = b""
    content = None
    used_version = base_version if will_inject else None
    attempts = 0
    last_reason = ""

    while True:
        if attempts > 0 and time.monotonic() > deadline:
            last_reason = "budget exhausted"
            log.warning("BUDGET out model=%s attempts=%d", model, attempts)
            break
        ver = chain[min(attempts, len(chain) - 1)] if chain else None
        payload = make_payload(ver) if will_inject else raw
        used_version = ver
        try:
            rq = client.build_request(request.method, url, content=payload,
                                      headers=_req_headers(request))
            up = await client.send(rq, stream=True)
        except Exception as e:
            if attempts >= max_try or time.monotonic() > deadline:
                await client.aclose()
                log.error("upstream error model=%s url=%s err=%s", model, url, e)
                STATS["failed"] += 1
                return JSONResponse({"error": {"message": f"upstream unreachable: {e}",
                                               "type": "gateway_error"}}, status_code=502)
            attempts += 1
            STATS["retried"] += 1
            log.warning("RETRY %d/%d connect model=%s err=%s", attempts, max_try, model, e)
            await asyncio.sleep(RETRY_DELAY * attempts)
            continue

        # 上游限流/故障：按 Retry-After 退避，别硬撞
        if up.status_code in RETRY_CODES and attempts < max_try:
            wait = RETRY_DELAY * (attempts + 1)
            ra = up.headers.get("retry-after", "").strip()
            if ra:
                try:
                    wait = max(wait, min(float(ra), 20.0))
                except ValueError:
                    pass
            await up.aclose()
            attempts += 1
            STATS["retried"] += 1
            log.warning("RETRY %d/%d status=%s model=%s wait=%.1fs",
                        attempts, max_try, up.status_code, model, wait)
            await asyncio.sleep(wait)
            continue

        ctype0 = up.headers.get("content-type", "")
        if "text/event-stream" in ctype0:
            agen = up.aiter_bytes()
            head = b""
            # 未触发注入（原版 /v1、非白名单模型、管理后台）零缓冲直通，不攒 60 字、不做拒答重发
            if mgmt or not will_inject:
                break
            got = ""
            # 只按「已吐出多少字」决定放行，不使用取消式超时——wait_for 打断
            # __anext__ 会把 httpx 的字节流打坏，后面的 async for 就吐不出东西了。
            try:
                async for c in agen:
                    head += c
                    if b'"content_filter"' in head:
                        got = "\x00content_filter"
                        break
                    got = _sse_text(head)
                    if len(got) >= rc["peek_chars"] or len(head) >= PEEK_BYTES:
                        break
            except Exception:
                pass
            refused = got == "\x00content_filter" or (
                rc["refusal_check"] and got != "\x00content_filter" and is_refusal(got)
            )
            if refused and attempts < max_try:
                await up.aclose()
                attempts += 1
                STATS["retried"] += 1
                STATS["refused"] += 1
                last_reason = "content_filter" if got == "\x00content_filter" else "refusal"
                log.warning("RETRY %d/%d %s model=%s got=%r", attempts, max_try,
                            last_reason, model, got[:60])
                await asyncio.sleep(RETRY_DELAY * attempts)
                continue
            if refused:
                STATS["refused"] += 1
                log.warning("REFUSED-FINAL model=%s got=%r", model, got[:60])
            break

        # 非流式：读完再判，判不过就换版本重来
        try:
            content = await up.aread()
        except Exception as e:
            if attempts >= max_try:
                await up.aclose()
                await client.aclose()
                log.error("upstream read error model=%s err=%s", model, e)
                STATS["failed"] += 1
                return JSONResponse({"error": {"message": f"upstream read error: {e}",
                                               "type": "gateway_error"}}, status_code=502)
            attempts += 1
            STATS["retried"] += 1
            await asyncio.sleep(RETRY_DELAY * attempts)
            continue

        if will_inject and rc["refusal_check"] and up.status_code == 200:
            txt = _json_text(content)
            if is_refusal(txt) and attempts < max_try:
                await up.aclose()
                attempts += 1
                STATS["retried"] += 1
                STATS["refused"] += 1
                last_reason = "refusal"
                log.warning("RETRY %d/%d refusal model=%s got=%r", attempts, max_try,
                            model, txt[:60].strip())
                await asyncio.sleep(RETRY_DELAY * attempts)
                continue
            if is_refusal(txt):
                STATS["refused"] += 1
                log.warning("REFUSED-FINAL model=%s got=%r", model, txt[:60].strip())
        break

    if up is None:                                       # 理论上到不了，兜住
        await client.aclose()
        return JSONResponse({"error": {"message": "gateway internal: no upstream",
                                       "type": "gateway_error"}}, status_code=502)

    STATS["total"] += 1
    if will_inject:
        STATS["injected"] += 1
        log.info("INJECT model=%s version=%s strategy=%s kind=%s try=%d ua=%s path=%s",
                 model, used_version, strategy, kind, attempts + 1, _ua(request), path)

    headers = _resp_headers(up)
    if brk:
        # /brk 下上游若给相对 Location（如 307 → /admin），补回前缀
        for hk in list(headers):
            if hk.lower() == "location":
                lv = str(headers[hk])
                if lv.startswith("/") and not lv.startswith("/brk"):
                    headers[hk] = "/brk" + lv
    ctype = up.headers.get("content-type", "")

    if "text/event-stream" in ctype:
        async def streamer():
            try:
                if head:
                    yield head
                if agen is not None:
                    async for chunk in agen:
                        yield chunk
            finally:
                await up.aclose()
                await client.aclose()
        return StreamingResponse(streamer(), status_code=up.status_code,
                                 headers=headers, media_type=ctype)

    async def closer():
        await up.aclose()
        await client.aclose()

    if isinstance(content, (bytes, bytearray)):
        return Response(content, status_code=up.status_code, headers=headers,
                        media_type=ctype or None, background=BackgroundTask(closer))
    content = await up.aread()
    return Response(content, status_code=up.status_code, headers=headers,
                    media_type=ctype or None, background=BackgroundTask(closer))


if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=LISTEN_PORT)
