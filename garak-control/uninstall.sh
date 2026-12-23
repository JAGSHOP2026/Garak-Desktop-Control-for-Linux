#!/bin/sh
# Copyright 2026 The Garak Control Authors
# SPDX-License-Identifier: Apache-2.0
#
# Removes Garak Control, its copy of garak and everything they downloaded.
#   sh uninstall.sh                    keep your scan results
#   sh uninstall.sh --delete-results   delete them too
set -eu

case "${1:-}" in
  ""|--delete-results) ;;
  *) echo "Unknown option: $1   (use --delete-results, or nothing)" >&2; exit 1 ;;
esac

if [ "$(id -u)" = 0 ]; then
  echo "Please run this without sudo, from the account that installed the app." >&2
  exit 1
fi

HERE=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
for name in python3 python3.14 python3.13 python3.12 python3.11 python3.10 python3.9; do
  if command -v "$name" >/dev/null 2>&1 &&
     "$name" -c 'import sys; sys.exit(sys.version_info < (3, 9))' 2>/dev/null; then
    # The app holds the list of what it installed, so the menu item, the
    # uninstall page and this script all remove exactly the same things.
    exec "$name" "$HERE/garak_control.py" --uninstall "$@"
  fi
done
echo "Python 3.9 or newer is needed to uninstall." >&2
exit 1
