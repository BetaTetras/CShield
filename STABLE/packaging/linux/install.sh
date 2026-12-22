#!/usr/bin/env bash
# Installe CShield STABLE pour l'utilisateur courant, sans droits root :  ./install.sh
# Le désinstaller en gardant les vaults :                         ./install.sh --remove
set -euo pipefail
cd "$(dirname "$0")"

# Propre à cette version : STABLE et UNSTABLE peuvent être installées en même temps
NAME="CShield STABLE"
APP_ID="me.tetras.CShield.Stable"
DEST="$HOME/.local/opt/CShield-STABLE"   # programme, vaults, log et .config
COMMAND="cshield"

SHARE="${XDG_DATA_HOME:-$HOME/.local/share}"
DESKTOP="$SHARE/applications/$APP_ID.desktop"
ICON="$SHARE/icons/hicolor/scalable/apps/$APP_ID.svg"
LINK="$HOME/.local/bin/$COMMAND"

if [[ "${1:-}" == "--remove" ]]; then
    rm -f "$DEST/cshield" "$DEST/cshield-gui" "$DEST"/LICENSE* "$DESKTOP" "$ICON" "$LINK"
    echo "$NAME removed. Your vaults were kept in: $DEST/vaults"
    exit 0
fi

# 1. Les bibliothèques du système (GTK, libadwaita...)
MISSING="$(ldd ./cshield ./cshield-gui 2>&1 | grep "not found" || true)"
if [[ -n "$MISSING" ]]; then
    echo "$MISSING"
    echo "CShield needs GTK 4, libadwaita 1.5+ and OpenSSL 3. On Debian / Ubuntu:"
    echo "  sudo apt install libgtk-4-1 libadwaita-1-0 libssl3"
    exit 1
fi

# 2. Le programme. install remplace le fichier même si CShield est ouvert, et ne touche pas aux vaults
mkdir -p "$DEST" "$(dirname "$DESKTOP")" "$(dirname "$ICON")" "$(dirname "$LINK")"
chmod 700 "$DEST"
install -m 755 cshield cshield-gui "$DEST/"
install -m 644 LICENSE* "$DEST/"

# 3. Le menu des applications
install -m 644 me.tetras.CShield.svg "$ICON"
cat > "$DESKTOP" <<EOF
[Desktop Entry]
Type=Application
Name=$NAME
GenericName=Password Manager
Comment=Keep your passwords in encrypted vaults on this computer
Exec="$DEST/cshield-gui"
Path=$DEST
Icon=$APP_ID
Terminal=false
Categories=Utility;Security;GTK;
StartupWMClass=$APP_ID
EOF

# 4. La commande dans le terminal
ln -sfn "$DEST/cshield" "$LINK"

echo "$NAME is installed: open it from the applications menu, or run '$COMMAND'."
case ":$PATH:" in
    *":$HOME/.local/bin:"*) ;;
    *) echo "To use the '$COMMAND' command, add ~/.local/bin to your PATH." ;;
esac
