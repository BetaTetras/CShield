#!/usr/bin/env bash
# Prépare dist/CShield : le GUI, la CLI et tout ce dont GTK a besoin pour tourner sur un PC sans MSYS2.
# Puis, si Inno Setup est installé, construit l'installateur dist/CShield-<version>-setup.exe.
#
# À lancer depuis UNSTABLE, dans un terminal MSYS2 UCRT64 :  make -f gui.mk dist
#
# Dossier produit (tout à plat, à côté des exe, comme le veut CShield pour ses données) :
#   cshield-gui.exe, cshield.exe, *.dll
#   lib/gdk-pixbuf-2.0/2.10.0/   lecteurs d'images (les icônes SVG en ont besoin) + loaders.cache
#   share/glib-2.0/schemas/      réglages GTK compilés
#   share/icons/                 icônes Adwaita (symboliques) et hicolor
# GTK cherche lib/ et share/ à côté de ses DLL : pas de variable d'environnement à régler.

set -euo pipefail
cd "$(dirname "$0")/../.."

if [[ "${MSYSTEM:-}" != "UCRT64" ]]; then
    echo "Ce script se lance dans un terminal MSYS2 UCRT64 (MSYSTEM=UCRT64)." >&2
    exit 1
fi

PREFIX="${MINGW_PREFIX:-/ucrt64}"
OUT="dist/CShield"
PIXBUF="lib/gdk-pixbuf-2.0/2.10.0"
VERSION="$(sed -n 's/^#define VERSION_CSHIELD[[:space:]]\{1,\}\([0-9.]\{1,\}\).*/\1/p' include/common/bt_types.h)"
VERSION="${VERSION:-0.0}"

for exe in cshield-gui.exe cshield.exe; do
    [[ -f "$exe" ]] || { echo "$exe manque : lance d'abord make -f gui.mk dist (il compile les deux)." >&2; exit 1; }
done

echo "==> dist/CShield (CShield $VERSION)"
rm -rf "$OUT"
mkdir -p "$OUT"
cp cshield-gui.exe cshield.exe "$OUT/"
# Les noms des fonctions restent (seules les infos de débogage partent) : une trace de plantage de log/error.log
# ("cshield-gui.exe+0x1a2b3") se relit avec : addr2line -f -e cshield-gui.exe 0x14001a2b3 (0x140000000 + décalage)
strip --strip-debug "$OUT"/*.exe

# 1. Lecteurs d'images de gdk-pixbuf (SVG, PNG...)
mkdir -p "$OUT/$PIXBUF/loaders"
cp "$PREFIX/$PIXBUF"/loaders/*.dll "$OUT/$PIXBUF/loaders/"

# 2. DLL : celles des deux exe et des lecteurs d'images. ldd donne déjà toutes les dépendances, en cascade.
#    On ne garde que celles de MSYS2 (pas celles de Windows).
ldd "$OUT"/*.exe "$OUT/$PIXBUF"/loaders/*.dll \
    | awk '{print $3}' | grep -i "^$PREFIX/bin/" | sort -u \
    | while read -r dll; do cp "$dll" "$OUT/"; done

# 3. loaders.cache avec des chemins relatifs : sous Windows, gdk-pixbuf les complète avec son propre dossier
ABS="$(cygpath -m "$PWD/$OUT")"
CACHE="$(cd "$OUT" && gdk-pixbuf-query-loaders "$ABS/$PIXBUF"/loaders/*.dll)"
printf '%s\n' "${CACHE//"$ABS/"/}" > "$OUT/$PIXBUF/loaders.cache"
if grep -q "$ABS" "$OUT/$PIXBUF/loaders.cache"; then
    echo "loaders.cache contient encore des chemins absolus." >&2
    exit 1
fi

# 4. Réglages GTK (schémas GSettings compilés)
mkdir -p "$OUT/share/glib-2.0/schemas"
cp "$PREFIX/share/glib-2.0/schemas/gschemas.compiled" "$OUT/share/glib-2.0/schemas/"

# 5. Icônes : thème Adwaita sans les curseurs (Windows a les siens) et index de hicolor
mkdir -p "$OUT/share/icons"
cp -r "$PREFIX/share/icons/Adwaita" "$OUT/share/icons/"
rm -rf "$OUT/share/icons/Adwaita/cursors"
mkdir -p "$OUT/share/icons/hicolor"
cp "$PREFIX/share/icons/hicolor/index.theme" "$OUT/share/icons/hicolor/"

# 6. Licence
[[ -f ../LICENSE ]] && cp ../LICENSE "$OUT/LICENSE.txt"

echo "    $(find "$OUT" -maxdepth 1 -name '*.dll' | wc -l) DLL, $(du -sh "$OUT" | cut -f1) au total"

# 7. Installateur (Inno Setup 6.6 ou plus récent), s'il est installé. Plusieurs versions : on prend la plus récente.
ISCC="$(command -v iscc 2>/dev/null || true)"
if [[ -z "$ISCC" ]]; then
    LOCAL="$(cygpath -u "${LOCALAPPDATA:-C:/}")"
    best=0
    for candidate in "/c/Program Files/Inno Setup "*/ISCC.exe \
                     "/c/Program Files (x86)/Inno Setup "*/ISCC.exe \
                     "$LOCAL/Programs/Inno Setup "*/ISCC.exe; do
        [[ -f "$candidate" ]] || continue
        major="$(sed -n 's/.*Inno Setup \([0-9]\{1,\}\).*/\1/p' <<< "$candidate")"
        if (( ${major:-0} > best )); then
            best="${major:-0}"
            ISCC="$candidate"
        fi
    done
fi

if [[ -z "$ISCC" ]]; then
    echo "==> Inno Setup introuvable : installe-le (6.6 ou plus récent, https://jrsoftware.org/isdl.php) puis relance, ou ouvre"
    echo "    packaging/windows/cshield.iss dans Inno Setup et fais Build > Compile."
    exit 0
fi

echo "==> Installateur"
"$ISCC" //Q "//DAppVersion=$VERSION" packaging/windows/cshield.iss
echo "    dist/CShield-$VERSION-setup.exe"
