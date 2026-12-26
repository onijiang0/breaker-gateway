#!/usr/bin/env bash
# breaker-gateway 日常管理脚本（热更新 config.json，改完秒生效，无需重启容器）
set -euo pipefail

DIR="$(cd "$(dirname "$0")" && pwd)"
for envfile in "$DIR/.env" "$DIR/.admin_token"; do
  if [ -f "$envfile" ]; then
    set -a
    # shellcheck disable=SC1090
    . "$envfile"
    set +a
  fi
done

PORT="${LISTEN_PORT:-8080}"
CONTAINER="${BREAKER_CONTAINER:-breaker-gateway}"
AUTH_ARGS=()
if [ -n "${ADMIN_TOKEN:-}" ]; then
  AUTH_ARGS=(-H "x-breaker-token: ${ADMIN_TOKEN}")
fi

case "${1:-}" in
  health)
    curl -fsS --max-time 5 ${AUTH_ARGS[@]+"${AUTH_ARGS[@]}"} "http://127.0.0.1:${PORT}/healthz"
    echo ""
    ;;
  probe)
    curl -fsS --max-time 8 -X POST "http://127.0.0.1:${PORT}/admin/dryrun" \
      ${AUTH_ARGS[@]+"${AUTH_ARGS[@]}"} -H 'content-type: application/json' -d '{}'
    echo ""
    ;;
  reload)
    curl -fsS --max-time 5 -X POST "http://127.0.0.1:${PORT}/admin/reload" \
      ${AUTH_ARGS[@]+"${AUTH_ARGS[@]}"}
    echo ""
    ;;
  logs)
    docker logs --tail 50 "${CONTAINER}" 2>&1 | grep -E "INJECT|PASS|RETRY|REFUSED|LOOP|reload" \
      || docker logs --tail 50 "${CONTAINER}"
    ;;
  *)
    if command -v python3 >/dev/null 2>&1; then
      CONFIG_FILE="$DIR/config.json" python3 -B - "$@" <<'PYEOF'
import importlib.util, os, sys
from pathlib import Path
spec = importlib.util.spec_from_file_location("cfg", str(Path(os.environ["CONFIG_FILE"]).parent / "tools/cfg.py"))
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)
mod.PATH = os.environ["CONFIG_FILE"]
sys.exit(mod.main())
PYEOF
    else
      docker run --rm -v "$DIR":/cfg -v "$DIR/tools":/tools:ro \
        breaker-gateway:latest python3 /tools/cfg.py "$@"
    fi
    ;;
esac
