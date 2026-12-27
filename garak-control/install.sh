#!/bin/sh
# Copyright 2026 The Garak Control Authors
# SPDX-License-Identifier: Apache-2.0
#
# Installs Garak Control for the current user only. No root password needed.
#   sh install.sh              install or update
# To remove it, use uninstall.sh or the red Uninstall button in the app.
set -eu

DATA="${XDG_DATA_HOME:-$HOME/.local/share}"
APP="$DATA/garak-control/app"
BIN="$HOME/.local/bin"
ENTRY="$DATA/applications/garak-control.desktop"
ICON="$DATA/icons/hicolor/scalable/apps/garak-control.svg"
OLDICON="$DATA/icons/hicolor/128x128/apps/garak-control.png"  # from a trial copy of 1.9.0

refresh_menus() {
  if command -v update-desktop-database >/dev/null 2>&1; then
    update-desktop-database "$DATA/applications" >/dev/null 2>&1 || true
  fi
  if command -v gtk-update-icon-cache >/dev/null 2>&1; then
    gtk-update-icon-cache -q -f -t "$DATA/icons/hicolor" >/dev/null 2>&1 || true
  fi
  # KDE Plasma, used by Ubuntu Studio, Kubuntu and others
  for tool in kbuildsycoca6 kbuildsycoca5; do
    if command -v "$tool" >/dev/null 2>&1; then
      "$tool" >/dev/null 2>&1 || true
      break
    fi
  done
}

case "${1:-}" in
  ""|--uninstall) ;;
  *) echo "Unknown option: $1   (to remove the app, use uninstall.sh)" >&2; exit 1 ;;
esac

if [ "$(id -u)" = 0 ]; then
  echo "Please run this without sudo, so it works on your own account and not on root's." >&2
  exit 1
fi

# Some older systems have a new Python under a longer name, such as python3.11
PYTHONS="python3 python3.14 python3.13 python3.12 python3.11 python3.10 python3.9"
found=""
for name in $PYTHONS; do
  if command -v "$name" >/dev/null 2>&1 &&
     "$name" -c 'import sys; sys.exit(sys.version_info < (3, 9))' 2>/dev/null; then
    found=$name
    break
  fi
done
if [ -z "$found" ]; then
  echo "Python 3.9 or newer is needed. Install it, then run this again:" >&2
  echo "  Ubuntu Studio, Ubuntu, Mint, Debian:  sudo apt install python3" >&2
  echo "  Fedora:                               sudo dnf install python3" >&2
  echo "  Red Hat, Rocky or Alma 8:             sudo dnf install python3.11" >&2
  echo "  openSUSE:                             sudo zypper install python311" >&2
  echo "  Arch, Omarchy, Manjaro:               sudo pacman -S python" >&2
  exit 1
fi

HERE=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)

if [ "${1:-}" = "--uninstall" ]; then
  shift
  exec sh "$HERE/uninstall.sh" "$@"
fi

FILES="garak_control.py check_files.py uninstall.sh LICENSE NOTICE ui/index.html ui/app.js ui/style.css ui/icon.svg
  ui/guide.html ui/scanner-guide.html ui/credits.html ui/garak-license.txt scanner/model_scanner.py
  scanner/model_scanner_checks.py scanner/model_scanner_templates.py scanner/model_scanner_live.py"
for file in $FILES; do
  if [ ! -f "$HERE/$file" ]; then
    echo "Missing file: $file. Unzip the whole folder and try again." >&2
    exit 1
  fi
done

# Read the version numbers before anything is replaced
version_in() { sed -n 's/^VERSION = "\([0-9.]*\)".*/\1/p' "$1" 2>/dev/null | head -n 1; }
NEW=$(version_in "$HERE/garak_control.py")
OLD=""
if [ -f "$APP/garak_control.py" ]; then
  OLD=$(version_in "$APP/garak_control.py")
  OLD=${OLD:-an unknown version}
fi

mkdir -p "$APP/ui" "$APP/scanner" "$BIN" "$(dirname "$ENTRY")" "$(dirname "$ICON")"
for file in $FILES; do cp "$HERE/$file" "$APP/$file"; done
cp "$HERE/ui/icon.svg" "$ICON"
rm -f "$OLDICON" "$APP/ui/icon.png"

cat > "$BIN/garak-control" <<END
#!/bin/sh
for name in $PYTHONS; do
  if command -v "\$name" >/dev/null 2>&1 &&
     "\$name" -c 'import sys; sys.exit(sys.version_info < (3, 9))' 2>/dev/null; then
    exec "\$name" "$APP/garak_control.py" "\$@"
  fi
done
echo "Garak Control needs Python 3.9 or newer." >&2
exit 1
END
chmod +x "$BIN/garak-control"

cat > "$ENTRY" <<END
[Desktop Entry]
Type=Application
Name=Garak Control
Comment=Check AI models for hidden code and weak spots
Exec="$BIN/garak-control"
Icon=garak-control
Terminal=false
Categories=Utility;Security;
Keywords=AI;LLM;garak;scanner;security;
StartupWMClass=garak-control
Actions=Uninstall;

[Desktop Action Uninstall]
Name=Uninstall Garak Control
Exec="$BIN/garak-control" --show-uninstall
END
refresh_menus

if [ -z "$OLD" ]; then
  echo "Installed Garak Control $NEW."
elif [ "$OLD" = "$NEW" ]; then
  echo "Reinstalled Garak Control $NEW. You already had this version."
elif "$found" -c 'import sys
old, new = ([int(n) for n in v.split(".")] for v in sys.argv[1:])
sys.exit(new > old)' "$OLD" "$NEW" 2>/dev/null; then
  echo "Went back from Garak Control $OLD to $NEW, which is older."
else
  echo "Updated Garak Control from $OLD to $NEW."
fi

# Say only what is true: check what is really there
garak=""
results=""
[ -x "$DATA/garak-control/venv/bin/python" ] && garak=yes
for report in "$DATA"/garak/garak_runs/*.report.jsonl; do
  [ -f "$report" ] && results=yes && break
done
case "$garak,$results" in
  yes,yes) echo "Your garak setup and scan results were kept." ;;
  yes,) echo "Your garak setup was kept." ;;
  ,yes) echo "Your scan results were kept. garak isn't set up yet: the app will offer to do that." ;;
  *) echo "Next, the app will offer to set up garak, a download of about 3.5 GB." ;;
esac
if [ -n "$OLD" ]; then
  echo "If the app is open, close it and open it again to use this version."
fi

# Model Scanner used to be an app of its own. Never remove it without being asked.
if [ -f "$DATA/model-scanner/uninstall.sh" ]; then
  echo "Model Scanner is now built in. To remove the old separate app: sh \"$DATA/model-scanner/uninstall.sh\""
fi

echo "Open \"Garak Control\" from your app launcher."
case ":$PATH:" in
  *":$BIN:"*) echo "Or type: garak-control" ;;
  *) echo "Or type: $BIN/garak-control" ;;
esac
