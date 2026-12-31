#!/bin/bash
# unlock.sh — разблокировка колонки в один клик: прошивка + стенд + ARP-MITM + ожидание root.
#
#   ./unlock.sh --dry-run            # план без изменений в сети (root не нужен)
#   ./unlock.sh                      # полный цикл (спросит sudo)
#   ./unlock.sh -p yandexmini        # прошивка для конкретной платформы
#   ./unlock.sh --no-mitm            # без ARP-MITM: «DNS на роутере руками» (как в README)
#   ./unlock.sh --ip 192.168.1.50    # колонка не находится по MAC b8:87:6e
#
# На macOS держит машину от сна (caffeinate) до конца разблокировки.
set -uo pipefail
BASE="$(cd "$(dirname "$0")" && pwd)"

# --dry-run ничего не меняет в сети и работает без root
DRY=0
for a in "$@"; do [ "$a" = "--dry-run" ] && DRY=1; done

if [ "$DRY" = 0 ] && [ "$(id -u)" != 0 ]; then
    echo "[*] нужны права root (MITM шлёт сырые кадры) — перезапускаюсь через sudo…"
    ENV_KEEP="LOCAL_IP,BIND_IP,COLUMN_IPS,SYNC_LOCAL,SYNC_PROXY,UNBOUND_PRIVACY"
    ENV_KEEP="$ENV_KEEP,SYNC_RETRIES,SYNC_RETRY_DELAY,MIRROR_URL,CATALOG_URL,PYTHON"
    exec sudo --preserve-env="$ENV_KEEP" bash "$0" "$@"
fi

# --- питон с OpenSSL >= 1.1.1 (TLS 1.3) — как в start.sh ---
PYBIN="${PYTHON:-}"
[ -z "$PYBIN" ] && {
    for c in /opt/homebrew/bin/python3 /usr/local/bin/python3 /usr/bin/python3 "$(command -v python3 2>/dev/null)"; do
        [ -n "$c" ] && [ -x "$c" ] || continue
        if "$c" -c 'import ssl,sys; sys.exit(0 if ssl.OPENSSL_VERSION_INFO >= (1,1,1) else 1)' 2>/dev/null; then
            PYBIN="$c"; break
        fi
    done
}
[ -z "$PYBIN" ] && PYBIN="$(command -v python3 || echo /usr/bin/python3)"

# --- не даём машине уснуть посреди прошивки ---
# caffeinate следит за PID оболочки; после exec этот PID получает python, а Ctrl+C идёт только ему —
# терминал не вернёт приглашение, пока unlock не снимет подмену
if [ "$(uname -s)" = "Darwin" ] && command -v caffeinate >/dev/null 2>&1; then
    caffeinate -i -w $$ &
fi
exec "$PYBIN" "$BASE/scripts/unlock.py" "$@"
