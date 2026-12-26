#!/usr/bin/env python3
"""breaker-gateway 配置管理器（在容器里跑，避免宿主机没有 python3）"""
import json
import sys

PATH = "/cfg/config.json"


def load():
    with open(PATH, encoding="utf-8") as f:
        return json.load(f)


def save(d):
    with open(PATH, "w", encoding="utf-8") as f:
        json.dump(d, f, ensure_ascii=False, indent=2)
        f.write("\n")


def show(d):
    print("enabled   :", d.get("enabled", True))
    print("mode      :", d.get("mode"))
    print("version   :", d.get("default_version"))
    print("upstream  :", d.get("default_upstream"))
    print("models    :", ", ".join(d.get("models") or []) or "(空)")
    print("exclude   :", ", ".join(d.get("exclude") or []) or "(空)")
    rules = d.get("rules") or []
    if rules:
        print("rules     :")
        for r in rules:
            print("            ", ",".join(r.get("match") or []), "->", r.get("version"))


def main():
    if len(sys.argv) < 2:
        print(__doc__)
        print("用法: cfg.py list|add|del|exclude|mode|version|upstream|rule|reset")
        return 1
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
        d["enabled"] = not d.get("enabled", True)
    elif cmd == "add":
        m = d.setdefault("models", [])
        for a in args:
            if a not in m:
                m.append(a)
    elif cmd == "del":
        d["models"] = [x for x in (d.get("models") or []) if x not in args]
    elif cmd == "exclude":
        e = d.setdefault("exclude", [])
        for a in args:
            if a not in e:
                e.append(a)
    elif cmd == "mode":
        d["mode"] = args[0]
    elif cmd == "version":
        d["default_version"] = args[0]
    elif cmd == "upstream":
        d["default_upstream"] = args[0]
    elif cmd == "rule":
        d.setdefault("rules", []).append({"match": [args[0]], "version": args[1]})
    elif cmd == "reset":
        d = {
            "mode": "allowlist",
            "default_version": "v4",
            "models": [],
            "exclude": [],
            "rules": [],
            "default_upstream": "http://127.0.0.1:3000",
            "upstreams": [],
            "inject_when_no_model": False,
        }
    else:
        print("未知命令:", cmd)
        return 1

    save(d)
    print("已写入，当前配置：")
    show(d)
    return 0


if __name__ == "__main__":
    sys.exit(main())
