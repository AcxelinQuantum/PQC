#!/bin/sh
# Install Acxelin for this user, on Linux or macOS:  sh install.sh        (remove it again:  sh install.sh --uninstall)
# Works offline from a release wheelhouse (the .whl files next to this script) or from a checkout of the repository.
set -eu
PRODUCT=vpn
cmd="acxelin-qipvpn"
title="Acxelin QIPVPN"
menu_items="QIPVPN Console|console"  # Linux application list entries, one per line: name|arguments
app="desktop --launcher"  # the arguments that make the product add its desktop app to the application list
old="acxelin-$PRODUCT acxelin-qvpn"  # earlier command names, still installed
here=$(cd "$(dirname "$0")" && pwd)
home="${ACXELIN_PREFIX:-$HOME/.acxelin}/$PRODUCT"
bin="${ACXELIN_BIN:-$HOME/.local/bin}"
apps="${ACXELIN_APPLICATIONS:-${XDG_DATA_HOME:-$HOME/.local/share}/applications}"

if [ "${1:-}" = "--uninstall" ]; then
  if [ -n "$app" ] && [ -x "$home/bin/$cmd" ]; then  # the desktop app's launcher and its login entry go with it
    "$home/bin/$cmd" desktop --remove-launcher >/dev/null 2>&1 || true
    "$home/bin/$cmd" desktop --start-at-login off >/dev/null 2>&1 || true
  fi
  if [ -d "$home" ] && command -v pkill >/dev/null 2>&1 && pkill -f -- "$home/bin/" 2>/dev/null; then
    echo "Closing $title (running) to remove it"
    sleep 1
  fi
  rm -rf "$home" "$home.old" "$bin/$cmd"
  for c in $old; do rm -f "$bin/$c"; done
  rm -f "$apps/$cmd"-*.desktop
  echo "Removed $cmd. Your certificates, consoles and settings stay where you put them."
  exit 0
fi

# The newest usable Python the release folder has compiled wheels for (3.11 to 3.14).
py=""
without_venv=""
for c in python3.14 python3.13 python3.12 python3.11 python3 python; do
  if command -v "$c" >/dev/null 2>&1 && "$c" -c 'import sys; sys.exit(not (3, 11) <= sys.version_info[:2] <= (3, 14))' 2>/dev/null; then
    if "$c" -c 'import ensurepip, venv' 2>/dev/null; then py=$c; break; fi
    [ -n "$without_venv" ] || without_venv=$c
  fi
done
if [ -z "$py" ]; then
  if [ -n "$without_venv" ]; then
    v=$("$without_venv" -c 'import sys; print("%d.%d" % sys.version_info[:2])')
    echo "Python $v cannot make environments here. Install its venv part with this command, then run this installer again:  sudo apt install python$v-venv" >&2; exit 1
  fi
  if [ "$(uname)" = Darwin ]; then how="brew install python@3.13"; else how="sudo apt install python3 python3-venv (or your system's package manager)"; fi
  echo "$title needs Python 3.11 to 3.14. Install it with this command, then run this installer again:  $how" >&2; exit 1
fi

if ls "$here"/*.whl >/dev/null 2>&1; then from=wheels
elif [ -f "$here/pyproject.toml" ] && [ -d "$here/../../core" ]; then from=checkout
else echo "Run this script from a release wheelhouse folder or from products/$PRODUCT in a checkout." >&2; exit 1
fi

echo "Installing $cmd into $home"
# a console or app still running from the old copy would keep serving the old code: close it first (only this product's own)
if [ -d "$home" ] && command -v pkill >/dev/null 2>&1 && pkill -f -- "$home/bin/" 2>/dev/null; then
  echo "Closing $title (running) to replace it"
  sleep 1
fi
# the installed copy is kept aside until the new one works: a failed or interrupted install puts it back
rm -rf "$home.old"
[ ! -d "$home" ] || mv "$home" "$home.old"
restore() {
  rm -rf "$home"
  if [ -d "$home.old" ]; then mv "$home.old" "$home"; echo "The $title installed before is unchanged." >&2; fi
}
trap restore EXIT
trap 'exit 130' INT TERM HUP
mkdir -p "$(dirname "$home")" "$bin"
"$py" -m venv "$home" || { echo "Python could not create $home; run this installer again, and if it repeats, reinstall Python." >&2; exit 1; }
extra=$(cat "$here/extras" 2>/dev/null || true)  # the optional parts the product ships with
pipi() { "$home/bin/python" -m pip install -q --disable-pip-version-check "$@"; }
if [ "$from" = wheels ]; then
  echo "  from the wheels next to it (offline); this takes one to three minutes"
  if ! pipi --no-index --find-links "$here" "$cmd$extra" 2>/dev/null; then
    [ -z "$extra" ] || echo "  optional extras ($extra) were not installed; continuing with $cmd" >&2
    pipi --no-index --find-links "$here" "$cmd"  # without them where they have no wheel
  fi
else
  echo "  from this checkout; this takes one to three minutes"
  if ! pipi "$here/../../core" "$here$extra" 2>/dev/null; then
    [ -z "$extra" ] || echo "  optional extras ($extra) were not installed; continuing with $cmd" >&2
    pipi "$here/../../core" "$here"
  fi
fi
trap - EXIT INT TERM HUP
rm -rf "$home.old"

# OpenSSL 3.5+ for post-quantum TLS: the system's when it is new enough, otherwise Homebrew's or the one you point at.
ssl="${ACXELIN_OPENSSL:-}"
if [ -z "$ssl" ] && ! openssl version 2>/dev/null | grep -qE "OpenSSL (3\.([5-9]|[1-9][0-9])|[4-9])"; then
  if command -v brew >/dev/null 2>&1 && [ -d "$(brew --prefix openssl@3 2>/dev/null)/lib" ]; then ssl="$(brew --prefix openssl@3)/lib"; fi
  [ -n "$ssl" ] || old_ssl=1
fi
for c in "$cmd" $old; do
  [ -x "$home/bin/$c" ] || continue
  {
    echo "#!/bin/sh"
    if [ -n "$ssl" ]; then
      echo "export ACXELIN_OPENSSL=\"\${ACXELIN_OPENSSL:-$ssl}\""
      echo "export LD_LIBRARY_PATH=\"$ssl\${LD_LIBRARY_PATH:+:\$LD_LIBRARY_PATH}\""
    fi
    echo "exec \"$home/bin/$c\" \"\$@\""
  } > "$bin/$c"
  chmod +x "$bin/$c"
done

# The application list (Linux desktops)
if [ "$(uname)" = Linux ] && [ -n "$menu_items" ]; then
  mkdir -p "$apps"
  for c in $old; do rm -f "$apps/$c"-*.desktop; done  # entries named after an earlier command
  printf '%s\n' "$menu_items" | while IFS='|' read -r name args; do
    printf '[Desktop Entry]\nType=Application\nName=%s\nExec="%s" %s\nTerminal=true\nCategories=Network;Security;\n' "$name" "$bin/$cmd" "$args" > "$apps/$cmd-$args.desktop"
  done
fi
if [ -n "$app" ]; then
  # shellcheck disable=SC2086
  "$bin/$cmd" $app >/dev/null 2>&1 || true
fi

echo
"$bin/$cmd" doctor || true
echo
"$bin/$cmd" 2>/dev/null | sed -n '/^Start here/,$p' || true
if [ -n "${old_ssl:-}" ]; then
  echo
  echo "Post-quantum TLS needs OpenSSL 3.5 or newer, which this machine does not have. Install OpenSSL 3.5+ (or use Debian 13 or"
  echo "Ubuntu 25.04+, or the container image), then run this installer again with its lib folder, so $cmd always finds it:"
  echo "  ACXELIN_OPENSSL=/path/to/openssl-3.5/lib sh $0"
fi
case ":$PATH:" in *":$bin:"*) ;; *) echo; echo "Add $bin to your PATH to run $cmd from anywhere:  export PATH=\"$bin:\$PATH\"";; esac
