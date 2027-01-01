#!/usr/bin/env bash
# Prépare dist/CShield : le GUI, la CLI et tout ce dont GTK a besoin pour tourner sur un PC sans MSYS2.
# Puis, si Inno Setup est installé, construit l'installateur dist/CShield-STABLE-<version>-WINDOWS.exe.
#
# À lancer depuis STABLE, dans un terminal MSYS2 UCRT64 :  make -f gui.mk dist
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

PREFIX="$(cygpath -u "${MINGW_PREFIX:-/ucrt64}")"      # mingw32-make le donne en C:/msys64/ucrt64, ldd en /ucrt64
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

# 1. Lecteurs d'images de gdk-pixbuf : seulement SVG et PNG, les seuls formats de CShield.
#    Les autres (AVIF, JPEG XL...) ajoutaient de grosses DLL pour rien.
mkdir -p "$OUT/$PIXBUF/loaders"
cp "$PREFIX/$PIXBUF"/loaders/{pixbufloader_svg,libpixbufloader-png}.dll "$OUT/$PIXBUF/loaders/"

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

# 6. Licences : celle de CShield, et dans licenses/ celles de tout ce que l'installateur contient d'autre
cp ../LICENSE "$OUT/LICENSE.txt"
mkdir -p "$OUT/licenses"
cp include/yyJSON/LICENSE "$OUT/licenses/yyjson.txt"       # compilé dans les exe : pas de DLL
# Les paquets MSYS2 d'où viennent les fichiers copiés. Un seul appel de pacman pour tous : chaque appel prend plus d'une seconde
FILES=("$PREFIX/share/icons/Adwaita/index.theme" "$PREFIX/share/icons/hicolor/index.theme")
for dll in "$OUT"/*.dll; do FILES+=("$PREFIX/bin/${dll##*/}"); done
for dll in "$OUT/$PIXBUF"/loaders/*.dll; do FILES+=("$PREFIX/$PIXBUF/loaders/${dll##*/}"); done
mapfile -t PACKAGES < <(pacman -Qqo "${FILES[@]}" | sort -u)
# Les textes de licence de chaque paquet : licenses/<paquet>/
while read -r package file; do
    name="${package#mingw-w64-ucrt-x86_64-}"
    mkdir -p "$OUT/licenses/$name"
    cp "$file" "$OUT/licenses/$name/"
done < <(pacman -Ql "${PACKAGES[@]}" | grep '/share/licenses/.*[^/]$')
# GStreamer n'installe pas le texte de la sienne : LGPL 2.1, le même que GLib
for package in "${PACKAGES[@]}"; do
    name="${package#mingw-w64-ucrt-x86_64-}"
    if [[ ! -d "$OUT/licenses/$name" ]]; then
        [[ "$name" == gst* ]] || { echo "Licence introuvable pour $name : à ajouter à la main dans dist.sh." >&2; exit 1; }
        mkdir -p "$OUT/licenses/$name"
        cp "$PREFIX/share/licenses/glib2/COPYING" "$OUT/licenses/$name/"
    fi
done
# La liste : nom, version, licence et site (où trouver le code source)
{
    echo "CShield is under the MIT license (LICENSE.txt). It is installed with the free software below."
    echo "The license texts are in this folder. The source code is on each website, and the packages and their"
    echo "build recipes are on https://packages.msys2.org and https://github.com/msys2/MINGW-packages."
    echo
    echo "yyjson $(sed -n 's/^#define YYJSON_VERSION_STRING "\(.*\)".*/\1/p' include/yyJSON/yyjson.h)"
    echo "    License: MIT"
    echo "    Website: https://github.com/ibireme/yyjson"
    LC_ALL=C pacman -Qi "${PACKAGES[@]}" | sed -n \
        -e 's/^Name *: mingw-w64-ucrt-x86_64-/\n/p' \
        -e 's/^Version *: /    Version: /p' \
        -e 's/^URL *: /    Website: /p' \
        -e 's/^Licenses *: /    License: /p' | sed 's/spdx://g'
} > "$OUT/licenses/THIRD-PARTY.txt"
echo "    $(find "$OUT/licenses" -type f | wc -l) fichiers de licence"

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
echo "    dist/CShield-STABLE-$VERSION-WINDOWS.exe"
