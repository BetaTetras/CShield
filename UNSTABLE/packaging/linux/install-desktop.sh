#!/usr/bin/env bash
# Pour ceux qui compilent eux-mêmes (sinon : install.sh, dans l'archive créée par dist.sh).
# Ajoute CShield au menu des applications (GNOME, KDE...) pour l'utilisateur courant, sans droits root.
# Le GUI reste où il a été compilé : CShield garde ses données (vaults, log, .config) à côté de l'exécutable,
# ce dossier doit donc rester modifiable. Pas de paquet .deb / .rpm pour cette raison (/usr n'est pas modifiable).
#
# Depuis UNSTABLE :  make -f gui.mk && bash packaging/linux/install-desktop.sh
# Pour retirer :     bash packaging/linux/install-desktop.sh --remove

set -euo pipefail
cd "$(dirname "$0")/../.."

APP_ID="me.tetras.CShield.Unstable"
DATA="${XDG_DATA_HOME:-$HOME/.local/share}"
DESKTOP="$DATA/applications/$APP_ID.desktop"
ICON="$DATA/icons/hicolor/scalable/apps/$APP_ID.svg"

if [[ "${1:-}" == "--remove" ]]; then
    rm -f "$DESKTOP" "$ICON"
    echo "CShield retiré du menu (les vaults n'ont pas été touchés)."
    exit 0
fi

if [[ ! -x cshield-gui ]]; then
    echo "cshield-gui manque : lance d'abord make -f gui.mk" >&2
    exit 1
fi

mkdir -p "$(dirname "$DESKTOP")" "$(dirname "$ICON")"
cp src/GUI/resources/icons/scalable/apps/me.tetras.CShield.svg "$ICON"

# Exec entre guillemets : le chemin peut contenir des espaces
cat > "$DESKTOP" <<EOF
[Desktop Entry]
Type=Application
Name=CShield UNSTABLE
GenericName=Password Manager
Comment=Keep your passwords in encrypted vaults on this computer
Exec="$PWD/cshield-gui"
Path=$PWD
Icon=$APP_ID
Terminal=false
Categories=Utility;Security;GTK;
Keywords=password;vault;security;
StartupWMClass=$APP_ID
StartupNotify=true
EOF

command -v update-desktop-database >/dev/null && update-desktop-database "$DATA/applications" >/dev/null 2>&1 || true
command -v gtk4-update-icon-cache >/dev/null && gtk4-update-icon-cache -q -t "$DATA/icons/hicolor" >/dev/null 2>&1 || true

echo "CShield ajouté au menu des applications :"
echo "  $DESKTOP"
