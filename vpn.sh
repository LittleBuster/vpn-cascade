#!/usr/bin/env bash
# Thin entry point: assemble local modules, then dispatch the requested action.
set -euo pipefail
umask 077

VPN_PROJECT_ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
if [[ ! -f "$VPN_PROJECT_ROOT/scripts/lib/runtime.sh" ]]; then
    printf '%s\n' 'Не найдены модули VPN Cascade. Скопируйте всю папку проекта, а не только vpn.sh.' >&2
    exit 1
fi
source "$VPN_PROJECT_ROOT/scripts/lib/runtime.sh"

case "${1:-}" in
    --help|-h) vpn_show_help ;;
    --build) shift; vpn_require_python; exec "$VPN_PYTHON" -B "$VPN_PROJECT_ROOT/scripts/build.py" "$@" ;;
    --test) shift; vpn_require_python; exec "$VPN_PYTHON" -B "$VPN_PROJECT_ROOT/scripts/test.py" "$@" ;;
    *)
        vpn_ensure_local_runtime
        export PYTHONPATH="$VPN_PROJECT_ROOT/src${PYTHONPATH:+:$PYTHONPATH}"
        exec "$VPN_PYTHON" -B -u -m vpn_cascade --launcher "$VPN_PROJECT_ROOT/vpn.sh" "$@"
        ;;
esac
