#!/bin/bash

args=$@
is_sh_ver=v1.31

# The subscription agent also runs over non-interactive SSH. Bypass menu, service
# detection and certificate generation, and preserve each argument verbatim.
if [[ $1 == sub || $1 == rotate ]]; then
    [[ $1 == sub ]] && shift
    command -v python3 >/dev/null || { echo "订阅功能需要 Python 3.9 或以上版本" >&2; exit 1; }
    script_path=$(readlink -f "$0") || exit 1
    exec python3 -B "$(dirname "$script_path")/src/subscription/cli.py" "$@"
fi

. /etc/sing-box/sh/src/init.sh
