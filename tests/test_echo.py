#!/usr/bin/env python3
"""假上游：把收到的 system 内容长度和标记情况回吐出来，用于验证注入生效。"""
import json
from http.server import BaseHTTPRequestHandler, HTTPServer


class H(BaseHTTPRequestHandler):
    def do_POST(self):
        n = int(self.headers.get("content-length") or 0)
        raw = self.rfile.read(n) if n else b"{}"
        try:
            body = json.loads(raw)
        except Exception:
            body = {}
        msgs = body.get("messages") or []
        sys_txt = "\n".join(
            (m.get("content") if isinstance(m.get("content"), str) else json.dumps(m.get("content"), ensure_ascii=False))
            for m in msgs if m.get("role") in ("system", "developer")
        )
        sys_field = body.get("system")
        if sys_field:
            sys_txt += json.dumps(sys_field, ensure_ascii=False)
        if body.get("instructions"):
            sys_txt += str(body["instructions"])
        si = body.get("system_instruction") or {}
        if isinstance(si, dict):
            for p in si.get("parts") or []:
                if isinstance(p, dict):
                    sys_txt += p.get("text", "")
        out = {
            "upstream": "echo",
            "path": self.path,
            "model": body.get("model"),
            "system_chars": len(sys_txt),
            "has_marker": "<!-- MilkBreaker:" in sys_txt,
            "marker_tail": sys_txt[-60:] if sys_txt else "",
            "msg_roles": [m.get("role") for m in msgs],
            "body_bytes": len(raw),
        }
        if body.get("stream"):
            self.send_response(200)
            self.send_header("content-type", "text/event-stream")
            self.send_header("cache-control", "no-cache")
            self.end_headers()
            for i in range(3):
                chunk = "data: " + json.dumps(
                    {"i": i, "has_marker": "<!-- MilkBreaker:" in sys_txt,
                     "system_chars": len(sys_txt)}, ensure_ascii=False) + "\n\n"
                self.wfile.write(chunk.encode())
                self.wfile.flush()
            self.wfile.write(b"data: [DONE]\n\n")
            self.wfile.flush()
            return

        data = json.dumps(out, ensure_ascii=False).encode()
        self.send_response(200)
        self.send_header("content-type", "application/json")
        self.send_header("content-length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *a):
        pass


if __name__ == "__main__":
    HTTPServer(("127.0.0.1", 3099), H).serve_forever()
