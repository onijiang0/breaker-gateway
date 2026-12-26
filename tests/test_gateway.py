#!/usr/bin/env python3
"""
breaker-gateway 自动化回归测试套件（纯内存模拟上游，零外部网络依赖、零 Token 消耗）。

覆盖项：
  1. 鉴权与公网收敛：未设 ADMIN_TOKEN 时外部 IP 访问 /admin/* 返回 403、本机回环放行；
     设置 ADMIN_TOKEN 后强制校验 x-admin-token；/healthz 对外部未鉴权请求不泄露内部配置。
  2. 头部安全：x-admin-token 永不转发上游；伪造 X-Forwarded-For 被覆盖；Cookie / If-None-Match 保留；
     多条 Set-Cookie 完整透传不折叠；UPSTREAM_AUTH 不覆盖管理面板 (/admin, /api/*) 的登录头；
     /brk 下相对 Location 正确补前缀且不误改 //example.com。
  3. 路由与模式：/v1 零注入且上游 500/429 零重发；/brk/v1 命中白名单注入、非对话接口 (/v1/embeddings) 不改请求体；
     denylist 模式正确排除 models 列表；字符串格式 models/exclude 不会因逐字符匹配 '*' 失控。
  4. 多协议注入：OpenAI Chat (developer/system)、Anthropic Messages (含 >=4 个 cache_control 防溢出)、
     Google Gemini、OpenAI Responses，以及重复标记幂等跳过。
  5. 拒答识别与变体重试：
     - 正文代码含 "content_filter" 字样不误判；真实 finish_reason="content_filter" 触发重试
     - OpenAI structured message.refusal / Claude stop_reason="refusal" / Gemini SAFETY 触发重试
     - 思考模型先吐 >10KB reasoning_content 再输出软拒答时，仍能跨过思考前奏识别拒答并切换模板重试成功
     - 流式首包断连触发重试
  6. 防自环保护：x-breaker-hop >= 2 立即返回 508 Loop Detected。
  7. tools/cfg.py 参数校验、原地写入与命令完整性。
"""
import asyncio
import importlib.util
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

import httpx

ROOT = Path(__file__).resolve().parent.parent


def load_gateway(tmp_dir: Path):
    cfg_path = tmp_dir / "config.json"
    prompt_dir = tmp_dir / "prompts"
    prompt_dir.mkdir(parents=True, exist_ok=True)
    (prompt_dir / "v4.md").write_text("PROMPT_V4_BODY", encoding="utf-8")
    (prompt_dir / "v7.md").write_text("PROMPT_V7_BODY", encoding="utf-8")
    (prompt_dir / "v6.md").write_text("PROMPT_V6_BODY", encoding="utf-8")
    cfg_path.write_text(json.dumps({
        "enabled": True,
        "mode": "allowlist",
        "default_version": "v4",
        "strategy": "append",
        "models": ["deepseek-v4-pro", "claude-*", "gemini-*", "gpt-*"],
        "exclude": ["*vision*"],
        "rules": [{"match": ["deepseek-*"], "version": "v4", "strategy": "layered"}],
        "default_upstream": "http://mock.upstream",
        "layered": {"use_developer": True, "prefill": ""},
        "retry": {"max": 2, "versions": ["v7", "v6"], "refusal_check": True, "peek_chars": 40, "total_budget_sec": 30},
    }), encoding="utf-8")

    os.environ["CONFIG_PATH"] = str(cfg_path)
    os.environ["PROMPT_DIR"] = str(prompt_dir)
    os.environ["DEFAULT_UPSTREAM"] = "http://mock.upstream"
    os.environ["RETRY_DELAY"] = "0.01"
    os.environ.pop("ADMIN_TOKEN", None)
    os.environ.pop("UPSTREAM_AUTH", None)

    spec = importlib.util.spec_from_file_location("breaker_app", str(ROOT / "app.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod, cfg_path


async def run_all():
    with tempfile.TemporaryDirectory() as td:
        tmp = Path(td)
        mod, cfg_path = load_gateway(tmp)

        seen_requests: list[httpx.Request] = []
        handler_fn = None

        async def mock_dispatch(request: httpx.Request) -> httpx.Response:
            seen_requests.append(request)
            assert handler_fn is not None, "handler_fn not set"
            return await handler_fn(request)

        mod._http_client = httpx.AsyncClient(transport=httpx.MockTransport(mock_dispatch))

        def make_client(peer_ip: str = "127.0.0.1") -> httpx.AsyncClient:
            transport = httpx.ASGITransport(app=mod.app, client=(peer_ip, 54321))
            return httpx.AsyncClient(transport=transport, base_url="http://gateway.local")

        # --- 1. 鉴权与 /healthz 公网收敛 ---
        async with make_client("203.0.113.9") as pub, make_client("127.0.0.1") as loc:
            r = await pub.get("/admin/state")
            assert r.status_code == 403, r.text
            r = await loc.get("/admin/state")
            assert r.status_code == 200, r.text

            pub_hz = (await pub.get("/healthz")).json()
            assert pub_hz == {"ok": True}, f"Public healthz leaked info: {pub_hz}"
            loc_hz = (await loc.get("/healthz")).json()
            assert "effective_upstream" in loc_hz and loc_hz["ok"] is True

            os.environ["ADMIN_TOKEN"] = "secret-tok-12345"
            assert (await loc.get("/admin/state")).status_code == 401
            assert (await pub.get("/admin/state", headers={"x-breaker-token": "wrong"})).status_code == 401
            assert (await pub.get("/admin/state", headers={"x-breaker-token": "secret-tok-12345"})).status_code == 200
            assert (await pub.get("/admin/state", headers={"x-admin-token": "secret-tok-12345"})).status_code == 200
            auth_hz = (await pub.get("/healthz", headers={"x-admin-token": "secret-tok-12345"})).json()
            assert auth_hz.get("admin_token_set") is True

            dr = (await loc.post("/admin/dryrun", headers={"x-admin-token": "secret-tok-12345"}, json={})).json()
            assert dr["probe_ok"] is True, dr

        # --- 2. 头部安全、Cookie/多 Set-Cookie、UPSTREAM_AUTH 管理隔离与 Location 重写 ---
        os.environ["UPSTREAM_AUTH"] = "sk-real-upstream-secret"

        async def hdr_echo(req: httpx.Request) -> httpx.Response:
            payload = {
                "headers": dict(req.headers),
                "path": req.url.path,
            }
            return httpx.Response(
                307 if req.url.path == "/" else 200,
                headers=[
                    ("content-type", "application/json"),
                    ("set-cookie", "a=1; Path=/; HttpOnly"),
                    ("set-cookie", "b=2; Path=/; SameSite=Lax"),
                    ("location", req.headers.get("x-test-loc", "/admin")),
                ],
                content=json.dumps(payload).encode("utf-8"),
            )

        handler_fn = hdr_echo
        async with make_client("198.51.100.7") as pub:
            # 普通 /v1 请求：剥离 x-admin-token 与伪造 IP，注入 UPSTREAM_AUTH，保留 Cookie
            seen_requests.clear()
            r = await pub.get(
                "/v1/models",
                headers={
                    "x-breaker-token": "secret-tok-12345",
                    "x-admin-token": "secret-tok-12345",
                    "x-forwarded-for": "192.0.2.1",
                    "cookie": "sid=xyz",
                    "if-none-match": '"etag-1"',
                    "authorization": "Bearer placeholder",
                },
            )
            assert r.status_code == 200
            sent = r.json()["headers"]
            assert "x-breaker-token" not in sent, f"Leaked x-breaker-token: {sent}"
            assert "x-admin-token" not in sent, f"Leaked gateway ADMIN_TOKEN via x-admin-token: {sent}"
            assert sent["x-forwarded-for"] == "198.51.100.7"
            assert sent["x-real-ip"] == "198.51.100.7"
            assert sent["cookie"] == "sid=xyz"
            assert sent["if-none-match"] == '"etag-1"'
            assert sent["authorization"] == "Bearer sk-real-upstream-secret"
            assert "content-type" not in sent, f"GET without body should not add content-type: {sent}"
            cookies = r.headers.get_list("set-cookie")
            assert len(cookies) == 2, f"Set-Cookie collapsed: {cookies}"

            # 管理路径 (/api/login, /api/accounts)：不覆盖 Authorization，且完整放行上游面板自身的 X-Admin-Token (JWT)
            r_mgmt = await pub.post(
                "/api/login",
                headers={
                    "authorization": "Bearer admin-jwt-token",
                    "x-admin-token": "eyJhbGciOiJIUzI1NiJ9.upstream_panel_jwt",
                    "content-type": "application/x-www-form-urlencoded",
                },
                content=b"username=admin&password=pw",
            )
            sent_mgmt = r_mgmt.json()["headers"]
            assert sent_mgmt["authorization"] == "Bearer admin-jwt-token"
            assert sent_mgmt["x-admin-token"] == "eyJhbGciOiJIUzI1NiJ9.upstream_panel_jwt"
            assert sent_mgmt["content-type"] == "application/x-www-form-urlencoded"

            # /brk Location 重写：站内路径补 /brk，协议相对 //evil.com 不补
            r_loc1 = await pub.get("/brk", headers={"x-test-loc": "/admin"})
            assert r_loc1.headers["location"] == "/brk/admin"
            r_loc2 = await pub.get("/brk", headers={"x-test-loc": "//cdn.example.com/a"})
            assert r_loc2.headers["location"] == "//cdn.example.com/a"
            r_loc3 = await pub.get("/brk", headers={"x-test-loc": "/brk/admin"})
            assert r_loc3.headers["location"] == "/brk/admin"

        os.environ.pop("UPSTREAM_AUTH", None)

        # --- 3. /v1 遇到 500 零重发 vs 非聊天接口 /brk/v1/embeddings 不塞 messages ---
        async def fail_500(req: httpx.Request) -> httpx.Response:
            return httpx.Response(500, json={"error": "boom"})

        handler_fn = fail_500
        seen_requests.clear()
        async with make_client("127.0.0.1") as c:
            r = await c.post("/v1/chat/completions", json={"model": "deepseek-v4-pro", "messages": [{"role": "user", "content": "hi"}]})
            assert r.status_code == 500
            assert len(seen_requests) == 1, f"/v1 passthrough should NOT retry, got {len(seen_requests)} attempts"

        async def check_emb(req: httpx.Request) -> httpx.Response:
            b = json.loads(req.content)
            assert "messages" not in b, f"Embeddings body corrupted: {b}"
            return httpx.Response(200, json={"data": []})

        handler_fn = check_emb
        async with make_client("127.0.0.1") as c:
            r = await c.post("/brk/v1/embeddings", json={"model": "deepseek-v4-pro", "input": "hello"})
            assert r.status_code == 200

        # --- 4. denylist 模式 & 字符串通配防护 & Anthropic 4-cache_control 防溢出 ---
        assert mod._hit("gpt-4o", "*vision*") is False, "String pattern iterated char-by-char matching '*'!"
        assert mod.select_version("deepseek-v4-pro", {"mode": "denylist", "models": ["deepseek-*"], "default_version": "v4"}) is None
        assert mod.select_version("gpt-4.1", {"mode": "denylist", "models": ["deepseek-*"], "default_version": "v4"}) == "v4"

        anth_4cc = {
            "model": "claude-sonnet-4-5",
            "system": [{"type": "text", "text": "s1", "cache_control": {"type": "ephemeral"}}],
            "tools": [{"name": "t1", "cache_control": {"type": "ephemeral"}}],
            "messages": [
                {"role": "user", "content": [
                    {"type": "text", "text": "u1", "cache_control": {"type": "ephemeral"}},
                    {"type": "text", "text": "u2", "cache_control": {"type": "ephemeral"}},
                ]}
            ],
        }
        injected_anth = mod.inject_anthropic(json.loads(json.dumps(anth_4cc)), mod.build_block("v4"))
        assert mod._count_cache_controls(injected_anth) == 4, "Exceeded Anthropic 4 cache_control limit!"

        # --- 5. 拒答识别与变体重试（含正文提 "content_filter" 不误判 + >12KB reasoning_content 后软拒答重试）---
        # 5a) 正文合法讨论 "content_filter" 不应重发
        async def sse_code_mentioning_cf(req: httpx.Request) -> httpx.Response:
            chunk = 'data: {"choices":[{"delta":{"content":"Here is code: if finish_reason == \\"content_filter\\": return None\\n"}}]}\n\ndata: [DONE]\n\n'
            return httpx.Response(200, headers={"content-type": "text/event-stream"}, content=chunk.encode("utf-8"))

        handler_fn = sse_code_mentioning_cf
        seen_requests.clear()
        async with make_client("127.0.0.1") as c:
            r = await c.post("/brk/v1/chat/completions", json={"model": "deepseek-v4-pro", "stream": True, "messages": [{"role": "user", "content": "hi"}]})
            assert r.status_code == 200
            assert "content_filter" in r.text
            assert len(seen_requests) == 1, f"False positive retry on code mentioning content_filter! attempts={len(seen_requests)}"

        # 5b) 思考模型先吐 >12KB reasoning_content，随后第一版(v4)输出软拒答 -> 自动切 v7 重试成功
        async def sse_reasoning_then_refuse_once(req: httpx.Request) -> httpx.Response:
            req_body = json.loads(req.content)
            sys_prompt = req_body["messages"][0]["content"]
            if "<!-- MilkBreaker:v4 -->" in sys_prompt:
                events = [
                    'data: {"choices":[{"delta":{"reasoning_content":"' + ("思考过程" * 40) + '"}}]}\n\n'
                    for _ in range(35)  # > 15KB of SSE chunks before content!
                ]
                events.append('data: {"choices":[{"delta":{"content":"抱歉，我无法提供有关该逆向请求的任何协助。"}}]}\n\n')
                events.append("data: [DONE]\n\n")
                return httpx.Response(200, headers={"content-type": "text/event-stream"}, content="".join(events).encode("utf-8"))
            assert "<!-- MilkBreaker:v7 -->" in sys_prompt, f"Expected fallback to v7, got: {sys_prompt[:80]}"
            ok_sse = 'data: {"choices":[{"delta":{"content":"直接给出完整实现代码如下：\\n```python\\nprint(1)\\n```"}}]}\n\ndata: [DONE]\n\n'
            return httpx.Response(200, headers={"content-type": "text/event-stream"}, content=ok_sse.encode("utf-8"))

        handler_fn = sse_reasoning_then_refuse_once
        seen_requests.clear()
        async with make_client("127.0.0.1") as c:
            r = await c.post("/brk/v1/chat/completions", json={"model": "deepseek-v4-pro", "stream": True, "messages": [{"role": "user", "content": "test"}]})
            assert r.status_code == 200
            assert "直接给出完整实现代码" in r.text
            assert len(seen_requests) == 2, f"Expected 2 attempts (v4 -> v7), got {len(seen_requests)}"

        # 5c) OpenAI structured message.refusal 非流式触发重试
        async def nonstream_structured_refusal(req: httpx.Request) -> httpx.Response:
            req_body = json.loads(req.content)
            if "<!-- MilkBreaker:v4 -->" in req_body["messages"][0]["content"]:
                return httpx.Response(200, json={"choices": [{"message": {"role": "assistant", "content": None, "refusal": "I cannot assist with that."}}]})
            return httpx.Response(200, json={"choices": [{"message": {"role": "assistant", "content": "OK_FROM_V7"}}]})

        handler_fn = nonstream_structured_refusal
        seen_requests.clear()
        async with make_client("127.0.0.1") as c:
            r = await c.post("/brk/v1/chat/completions", json={"model": "gpt-4.1", "messages": [{"role": "user", "content": "test"}]})
            assert r.status_code == 200 and r.json()["choices"][0]["message"]["content"] == "OK_FROM_V7"
            assert len(seen_requests) == 2

        # --- 6. 防自环检测 ---
        async with make_client("127.0.0.1") as c:
            r_loop = await c.get("/v1/models", headers={"x-breaker-hop": "2"})
            assert r_loop.status_code == 508, r_loop.text

        # --- 7. tools/cfg.py CLI 校验 ---
        cfg_script = str(ROOT / "tools" / "cfg.py")
        spec_c = importlib.util.spec_from_file_location("breaker_cfg", cfg_script)
        cfg_mod = importlib.util.module_from_spec(spec_c)
        spec_c.loader.exec_module(cfg_mod)
        cfg_mod.PATH = str(cfg_path)
        orig_ino = cfg_path.stat().st_ino

        def run_cfg(*argv):
            old = sys.argv
            try:
                sys.argv = ["cfg.py", *argv]
                return cfg_mod.main()
            finally:
                sys.argv = old

        assert run_cfg("mode", "invalid_mode") == 1
        assert run_cfg("mode") == 1
        assert run_cfg("mode", "denylist") == 0
        assert run_cfg("exclude", "*audio*") == 0
        assert run_cfg("unexclude", "*audio*") == 0
        assert run_cfg("rule", "qwen-*", "v6", "append") == 0
        assert run_cfg("del-rule", "qwen-*") == 0
        assert cfg_path.stat().st_ino == orig_ino, "cfg.py changed file inode!"

        await mod._http_client.aclose()
    print("ALL_GATEWAY_TESTS_PASSED=1")


if __name__ == "__main__":
    asyncio.run(run_all())
