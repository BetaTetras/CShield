#!/bin/bash
# Tests de la couche sans affichage du GUI (src/GUI/gui_session.c), puis vérifie que la CLI relit un vault écrit par elle.
# Depuis UNSTABLE :  bash tests/gui_session_test.sh
#   Windows : terminal MSYS2 UCRT64 (gcc de MSYS2). Linux : avec AddressSanitizer, sauf FAST=1.
# Tout se passe dans un dossier temporaire supprimé à la fin : rien n'est écrit dans UNSTABLE.

set -u

EXE=""
LIBS=""
MAKE=make
case "$(uname -s)" in
    MINGW*|MSYS*|CYGWIN*)
        EXE=".exe"
        LIBS="-lbcrypt"
        FAST=1                                  # pas d'AddressSanitizer avec MinGW
        if ! command -v make >/dev/null 2>&1; then
            MAKE=mingw32-make
        fi
        ;;
esac

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
T="$(mktemp -d "${TMPDIR:-/tmp}/cshield_gui_tests.XXXXXX")"
trap 'rm -rf "$T"' EXIT

FLAGS="-std=c11 -O1 -g -Wall -Wextra"
if [ "${FAST:-0}" != "1" ]; then
    FLAGS="$FLAGS -fsanitize=address,undefined -fno-omit-frame-pointer"
fi

echo "Compilation..."
cd "$ROOT"
gcc $FLAGS -Iinclude/yyJSON -Iinclude/OpenSSL -Iinclude/common -Isrc/GUI \
    include/yyJSON/bt_yyJSON_usage.c include/OpenSSL/bt_OpenSSL_usage.c include/common/bt_*.c \
    src/GUI/gui_session.c tests/gui_session_test.c \
    -o "$T/gui_session_test$EXE" $LIBS >"$T/gcc.txt" 2>&1
if [ $? -ne 0 ]; then
    cat "$T/gcc.txt"
    echo "La compilation a échoué"
    exit 2
fi
if [ -s "$T/gcc.txt" ]; then
    cat "$T/gcc.txt"                            # avertissements
fi

"$T/gui_session_test$EXE"
STATUS=$?

# La CLI, compilée dans le même dossier (elle partage conf.json et vaults/), relit le vault "interop"
echo "Interopérabilité avec la CLI"
$MAKE -s -C "$ROOT" BUILD="$T/build" CLI="$T/cshield$EXE" >"$T/make.txt" 2>&1
if [ $? -ne 0 ]; then
    cat "$T/make.txt"
    echo "La compilation de la CLI a échoué"
    exit 2
fi
OUT="$(printf 'Motdepasse123!\n' | "$T/cshield$EXE" shw --vault interop --app Interop --id moi --show 2>&1)"
if printf '%s' "$OUT" | grep -q "secret-interop" && printf '%s' "$OUT" | grep -q "écrit par le GUI"; then
    echo "  OK : la CLI relit l'entrée écrite par le GUI"
else
    echo "  ÉCHEC : la CLI ne relit pas l'entrée écrite par le GUI"
    printf '%s\n' "$OUT"
    STATUS=1
fi
OUT="$(printf 'Nouveau456?\n' | "$T/cshield$EXE" shw --vault perso --app Steam --id main --show 2>&1)"
if printf '%s' "$OUT" | grep -q "s3"; then
    echo "  OK : la CLI ouvre 'perso' avec le mot de passe changé par le GUI"
else
    echo "  ÉCHEC : la CLI n'ouvre pas 'perso' après le changement de mot de passe"
    printf '%s\n' "$OUT"
    STATUS=1
fi

OUT="$(printf 'Motdepasse123!\n' | "$T/cshield$EXE" shw --vault interop_import --app Interop --id moi --show 2>&1)"
if printf '%s' "$OUT" | grep -q "secret-interop"; then
    echo "  OK : la CLI ouvre un vault importé par le GUI"
else
    echo "  ÉCHEC : la CLI n'ouvre pas le vault importé par le GUI"
    printf '%s\n' "$OUT"
    STATUS=1
fi

if [ $STATUS -eq 0 ]; then
    echo "Tous les tests passent"
fi
exit $STATUS
