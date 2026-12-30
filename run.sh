#!/usr/bin/env bash
set -euo pipefail

cd -- "$(dirname -- "${BASH_SOURCE[0]}")"

find_lan_ip() {
    if command -v ip >/dev/null 2>&1; then
        ip -o -4 addr show up scope global | awk '
            $2 ~ /^(en|eth|wl)/ && $3 == "inet" && !found {
                split($4, address, "/")
                print address[1]
                found = 1
            }
        '
    elif command -v ipconfig >/dev/null 2>&1; then
        local interface
        interface=$(route -n get default 2>/dev/null | awk '/interface:/ {print $2}') || return
        if [[ -n "$interface" ]]; then
            ipconfig getifaddr "$interface"
        fi
    fi
}

lan_ip=${ASSETWATCH_LAN_IP:-$(find_lan_ip || true)}
port=${ASSETWATCH_PORT:-8000}

if [[ -z "$lan_ip" ]]; then
    echo "No LAN address detected. Set ASSETWATCH_LAN_IP to this server's network IPv4 address." >&2
    exit 1
fi
if [[ ! "$port" =~ ^[0-9]{1,5}$ ]] || (( 10#$port < 1 || 10#$port > 65535 )); then
    echo "ASSETWATCH_PORT must be a TCP port from 1 to 65535." >&2
    exit 1
fi
port=$((10#$port))

# Check the address and both sockets before changing the installation.
python3 - "$lan_ip" "$port" <<'PY'
import ipaddress
import socket
import sys
from contextlib import ExitStack

host, port = sys.argv[1:]
try:
    address = ipaddress.IPv4Address(host)
    if address.is_loopback or address.is_unspecified or address.is_multicast:
        raise ValueError("use this server's LAN IPv4 address")
    with ExitStack() as stack:
        for interface in (host, "127.0.0.1"):
            listener = stack.enter_context(socket.socket())
            listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            listener.bind((interface, int(port)))
except (OSError, ValueError) as exc:
    sys.exit(f"Cannot bind AssetWatch to {host}:{port}: {exc}")
PY
if [[ ${ASSETWATCH_HTTPS:-0} == 1 ]]; then
    echo "For HTTPS, use the reverse proxy setup in README.md." >&2
    exit 1
fi

export ASSETWATCH_DEBUG=0
export ASSETWATCH_ALLOWED_HOSTS="localhost,127.0.0.1,$lan_ip${ASSETWATCH_ALLOWED_HOSTS:+,$ASSETWATCH_ALLOWED_HOSTS}"

if [[ ! -x .venv/bin/python ]]; then
    python3 -m venv .venv
fi
if [[ ! -x .venv/bin/gunicorn ]] || ! cmp -s req.txt .venv/assetwatch-installed-req.txt; then
    .venv/bin/python -m pip install -r req.txt
    cp req.txt .venv/assetwatch-installed-req.txt
fi

.venv/bin/python manage.py migrate --noinput
.venv/bin/python manage.py collectstatic --noinput

has_admin=$(.venv/bin/python manage.py shell --verbosity 0 -c \
    'from assetwatch.models import User; print(User.objects.filter(is_active=True, is_superuser=True).exists())')
if [[ "$has_admin" == False ]]; then
    if [[ ! -t 0 ]]; then
        echo "Create the first administrator interactively with .venv/bin/python manage.py createsuperuser." >&2
        exit 1
    fi
    .venv/bin/python manage.py createsuperuser
fi

sync_pid=
web_pid=
cleanup() {
    local pid
    for pid in "$web_pid" "$sync_pid"; do
        if [[ -n "$pid" ]]; then
            kill -TERM "$pid" 2>/dev/null || true
        fi
    done
    wait || true
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

.venv/bin/python -u manage.py sync_logs &
sync_pid=$!
.venv/bin/gunicorn --bind "127.0.0.1:$port" --bind "$lan_ip:$port" assetwatch.wsgi:application &
web_pid=$!

echo "AssetWatch LAN: http://$lan_ip:$port/login/"
echo "This server: http://127.0.0.1:$port/login/"
echo "Press Ctrl+C to stop the web server and sync worker."
while kill -0 "$web_pid" 2>/dev/null; do
    if ! kill -0 "$sync_pid" 2>/dev/null; then
        wait "$sync_pid" || true
        echo "Sync worker stopped; restarting in 10 seconds." >&2
        sleep 10
        .venv/bin/python -u manage.py sync_logs &
        sync_pid=$!
    fi
    sleep 1
done

if kill -0 "$sync_pid" 2>/dev/null; then
    echo "AssetWatch web server stopped." >&2
    wait "$web_pid"
else
    echo "AssetWatch sync worker stopped." >&2
    wait "$sync_pid"
fi
exit 1
