#!/bin/sh
# Launcher for the server-manager MCP server.
# Picks the first Python interpreter that has the required modules and execs
# the server. Override with SM_PYTHON=/path/to/python if needed.

HERE=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
SERVER="$HERE/../mcp_server/server.py"

if [ -n "${SM_PYTHON:-}" ] && "$SM_PYTHON" -c 'import mcp, asyncssh, cryptography' 2>/dev/null; then
    exec "$SM_PYTHON" "$SERVER" "$@"
fi

for PY in python3 python3.13 python3.12 python3.11 python3.10 python3.14; do
    if command -v "$PY" >/dev/null 2>&1 && \
       "$PY" -c 'import mcp, asyncssh, cryptography' 2>/dev/null; then
        exec "$PY" "$SERVER" "$@"
    fi
done

echo "server-manager: no Python interpreter with mcp + asyncssh + cryptography found." >&2
echo "Install them:  python3 -m pip install -r $HERE/../requirements.txt" >&2
echo "or point SM_PYTHON at an interpreter that has them." >&2
exit 1
