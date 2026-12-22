#!/usr/bin/env bash
# Crée dist/CShield-STABLE-<version>-LINUX.tar.gz. Depuis STABLE :  bash packaging/linux/dist.sh
set -euo pipefail
cd "$(dirname "$0")/../.."

VERSION="$(sed -n 's/^#define VERSION_CSHIELD \([0-9.]*\).*/\1/p' include/common/bt_types.h)"
NAME="CShield-STABLE-$VERSION-linux"               # dossier dans l'archive
ARCHIVE="dist/CShield-STABLE-$VERSION-LINUX.tar.gz"

make
make -f gui.mk

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
mkdir -p "$TMP/$NAME" dist
install -m 755 cshield cshield-gui packaging/linux/install.sh "$TMP/$NAME/"
install -m 644 src/GUI/resources/icons/scalable/apps/me.tetras.CShield.svg ../LICENSE "$TMP/$NAME/"
install -m 644 include/yyJSON/LICENSE "$TMP/$NAME/LICENSE-yyjson"      # yyjson est compilé dans les deux programmes
tar -czf "$ARCHIVE" -C "$TMP" "$NAME"
echo "Archive créée : $ARCHIVE"
