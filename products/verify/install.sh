#!/bin/sh
set -eu
here=$(cd "$(dirname "$0")" && pwd)
prefix="${ACXELIN_PREFIX:-$HOME/.acxelin}"
environment="$prefix/verify"
bin="${ACXELIN_BIN:-$HOME/.local/bin}"
if [ "${1:-}" = "--uninstall" ]; then
    rm -f "$bin/acxelin-qverify"
    rm -rf "$environment"
    echo "Removed QVerify. Its inventory and reports are preserved."
    exit 0
fi
python3 -c 'import sys; sys.exit(sys.version_info < (3, 11))'
mkdir -p "$bin" "$prefix"
python3 -m venv "$environment"
if [ -f "$here/pyproject.toml" ]; then
    "$environment/bin/python" -m pip install "$here/../../core" "$here[mcp]"
else
    "$environment/bin/python" -m pip install --no-index --find-links "$here" 'acxelin-qverify[mcp]'
fi
{
    echo '#!/bin/sh'
    printf 'exec "%s" "$@"\n' "$environment/bin/acxelin-qverify"
} > "$bin/acxelin-qverify"
chmod +x "$bin/acxelin-qverify"
echo "Installed $bin/acxelin-qverify. Add its directory to PATH if needed."
"$bin/acxelin-qverify" doctor || true
