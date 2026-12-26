#!/usr/bin/env python3
"""breaker-gateway 配置管理器（支持宿主机或容器内执行，原地写入保持挂载文件 inode 不变）"""
import json
import os
import sys

PATH = "/cfg/config.json"
VALID_MODES = ("allowlist", "denylist", "all")
VALID_STRATEGIES = ("append", "layered")


def load() -> dict:
    with open(PATH, encoding="utf-8") as f:
        data = json.load(f)
    if not isinstance(data, dict):
        raise ValueError("config.json 根节点必须是 JSON 对象")
    return data


def save(d: dict) -> None:
    payload = json.dumps(d, ensure_ascii=False, indent=2) + "\n"
    json.loads(payload)
    # 原地写入并 fsync：既保证先在内存完成完整序列化，又保持单文件 Docker bind mount 的 inode 不断链
    with open(PATH, "w", encoding="utf-8") as f:
        f.write(payload)
        f.flush()
        os.fsync(f.fileno())


def show(d: dict) -> None:
    print("enabled   :", d.get("enabled", True))
    print("mode      :", d.get("mode"))
    print("version   :", d.get("default_version"))
    print("strategy  :", d.get("strategy", "append"))
    print("upstream  :", d.get("default_upstream"))
    print("models    :", ", ".join(d.get("models") or []) or "(空)")
    print("exclude   :", ", ".join(d.get("exclude") or []) or "(空)")
    rules = d.get("rules") or []
    if rules:
        print("rules     :")
        for r in rules:
            if isinstance(r, dict):
                st = f" ({r['strategy']})" if r.get("strategy") else ""
                print("            ", ",".join(r.get("match") or []), "->", r.get("version"), st)


def _require_args(args: list[str], min_count: int, usage: str) -> bool:
    if len(args) < min_count:
        print(f"参数不足，用法: {usage}", file=sys.stderr)
        return False
    return True


def main() -> int:
    if len(sys.argv) < 2 or sys.argv[1] in ("-h", "--help", "help"):
        print(__doc__)
        print("用法: cfg.py list|on|off|toggle|add|del|exclude|unexclude|mode|version|upstream|rule|del-rule|reset")
        return 0 if len(sys.argv) >= 2 else 1

    cmd, args = sys.argv[1], sys.argv[2:]
    d = load()

    if cmd == "list":
        show(d)
        return 0

    if cmd == "on":
        d["enabled"] = True
    elif cmd == "off":
        d["enabled"] = False
    elif cmd == "toggle":
        d["enabled"] = not bool(d.get("enabled", True))
    elif cmd == "add":
        if not _require_args(args, 1, "cfg.py add <model...>"):
            return 1
        m = d.setdefault("models", [])
        for a in args:
            a = a.strip()
            if a and a not in m:
                m.append(a)
    elif cmd == "del":
        if not _require_args(args, 1, "cfg.py del <model...>"):
            return 1
        d["models"] = [x for x in (d.get("models") or []) if x not in args]
    elif cmd == "exclude":
        if not _require_args(args, 1, "cfg.py exclude <pattern...>"):
            return 1
        e = d.setdefault("exclude", [])
        for a in args:
            a = a.strip()
            if a and a not in e:
                e.append(a)
    elif cmd in ("unexclude", "del-exclude"):
        if not _require_args(args, 1, "cfg.py unexclude <pattern...>"):
            return 1
        d["exclude"] = [x for x in (d.get("exclude") or []) if x not in args]
    elif cmd == "mode":
        if not _require_args(args, 1, "cfg.py mode allowlist|denylist|all"):
            return 1
        mode = args[0].strip().lower()
        if mode not in VALID_MODES:
            print(f"无效 mode: {args[0]!r}，可选: {', '.join(VALID_MODES)}", file=sys.stderr)
            return 1
        d["mode"] = mode
    elif cmd == "version":
        if not _require_args(args, 1, "cfg.py version <prompt_name>"):
            return 1
        ver = args[0].strip()
        if not ver or "/" in ver or "\\" in ver or ".." in ver:
            print(f"无效 version 名: {args[0]!r}", file=sys.stderr)
            return 1
        d["default_version"] = ver
    elif cmd == "upstream":
        if not _require_args(args, 1, "cfg.py upstream <http://host:port>"):
            return 1
        up = args[0].strip()
        if not (up.startswith("http://") or up.startswith("https://")):
            print(f"无效 upstream URL（需以 http:// 或 https:// 开头）: {up!r}", file=sys.stderr)
            return 1
        d["default_upstream"] = up.rstrip("/")
    elif cmd == "rule":
        if not _require_args(args, 2, "cfg.py rule <pattern> <version> [append|layered]"):
            return 1
        entry: dict = {"match": [args[0].strip()], "version": args[1].strip()}
        if len(args) >= 3:
            st = args[2].strip().lower()
            if st not in VALID_STRATEGIES:
                print(f"无效 strategy: {args[2]!r}，可选: {', '.join(VALID_STRATEGIES)}", file=sys.stderr)
                return 1
            entry["strategy"] = st
        d.setdefault("rules", []).append(entry)
    elif cmd == "del-rule":
        if not _require_args(args, 1, "cfg.py del-rule <pattern>"):
            return 1
        targets = set(args)
        d["rules"] = [
            r for r in (d.get("rules") or [])
            if not (isinstance(r, dict) and targets.intersection(r.get("match") or []))
        ]
    elif cmd == "reset":
        d = {
            "enabled": True,
            "mode": "allowlist",
            "default_version": "v4",
            "strategy": d.get("strategy", "append"),
            "models": [],
            "exclude": ["*image*", "*video*", "*vision*"],
            "rules": [],
            "default_upstream": d.get("default_upstream", "http://127.0.0.1:3000"),
            "upstreams": [],
            "inject_when_no_model": False,
            "layered": d.get("layered") or {"use_developer": True, "prefill": ""},
            "retry": d.get("retry") or {
                "max": 2,
                "versions": ["v7", "v6"],
                "refusal_check": True,
                "peek_chars": 60,
                "peek_sec": 1.5,
                "total_budget_sec": 150,
            },
        }
    else:
        print("未知命令:", cmd, file=sys.stderr)
        return 1

    save(d)
    print("已写入，当前配置：")
    show(d)
    return 0


if __name__ == "__main__":
    sys.exit(main())
