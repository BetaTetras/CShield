#!/bin/bash
# Tests automatiques de CShield : lance les vraies commandes dans un dossier temporaire.
# Linux ou WSL :     bash tests/run.sh            (depuis UNSTABLE)
# Sans AddressSanitizer (plus rapide) : FAST=1 bash tests/run.sh
#
# Chaque test vérifie le code de sortie et un texte attendu dans l'affichage.
# Les mots de passe sont tapés par tests/pty_run (pseudo-terminal), comme au clavier.
# Rien n'est écrit dans UNSTABLE : build, vaults, config et logs vont dans /tmp et sont supprimés à la fin.

set -u

case "$(uname -s)" in
    MINGW*|MSYS*|CYGWIN*)
        echo "Les tests tournent sous Linux : lance-les dans WSL (wsl bash tests/run.sh)"
        exit 2
        ;;
esac

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
T="$(mktemp -d /tmp/cshield_tests.XXXXXX)"
trap 'rm -rf "$T"' EXIT

# ── Compilation (dans /tmp : le build/ de UNSTABLE n'est pas touché) ───────────
echo "Compilation..."
if [ "${FAST:-0}" = "1" ]; then
    make -s -C "$ROOT" BUILD="$T/build" CLI="$T/cshield" >"$T/make.txt" 2>&1
else
    SAN="-fsanitize=address,undefined -fno-omit-frame-pointer"
    make -s -C "$ROOT" BUILD="$T/build" CLI="$T/cshield" \
        CFLAGS="-std=c11 -Wall -Wextra -O1 -g $SAN -Iinclude/CSON -Iinclude/AES-256-GCM -Iinclude/common" \
        LDLIBS="$SAN" >"$T/make.txt" 2>&1
fi
if [ $? -ne 0 ]; then
    cat "$T/make.txt"
    echo "La compilation a échoué"
    exit 2
fi
if grep -qi "warning" "$T/make.txt"; then
    cat "$T/make.txt"
fi
gcc -std=c11 -Wall -Wextra -O2 "$ROOT/tests/pty_run.c" -o "$T/pty_run" || exit 2

cd "$T"
P="$T/pty_run"
export COLUMNS=100

NB_OK=0
NB_KO=0

# Lance une commande, renvoie son affichage sans couleurs ni \r dans OUT et son code dans RET
runCmd(){
    OUT="$("$@" 2>&1)"
    RET=$?
    OUT="$(printf '%s' "$OUT" | sed 's/\x1b\[[0-9;]*m//g; s/\r//g')"
}

# Nom du test suivi de points jusqu'à la colonne 45, puis « : »
testLine(){
    local dots=$((45 - ${#1}))
    if [ "$dots" -lt 1 ]; then
        dots=1
    fi
    printf '%s%s: ' "$1" "$(printf '%*s' "$dots" '' | tr ' ' '.')"
}

ok(){
    NB_OK=$((NB_OK + 1))
    testLine "$1"
    printf '\033[32mOK\033[0m\n'
}

ko(){
    NB_KO=$((NB_KO + 1))
    testLine "$1"
    printf '\033[31mKO\033[0m (%s)\n' "$2"
    printf '%s\n' "$OUT" | sed 's/^/        | /'
}

# check <nom> <code attendu> <texte attendu ("" = pas de texte)> <commande...>
check(){
    local name="$1" code="$2" want="$3"
    shift 3
    runCmd "$@"
    if [[ "$OUT" == *"[pty_run]"* ]]; then
        ko "$name" "invite manquante ou en trop (pty_run)"
    elif [ "$RET" -ne "$code" ]; then
        ko "$name" "code $RET au lieu de $code"
    elif [ -n "$want" ] && [[ "$OUT" != *"$want"* ]]; then
        ko "$name" "texte « $want » absent"
    else
        ok "$name"
    fi
}

# checkNot <nom> <code attendu> <texte interdit> <commande...>
checkNot(){
    local name="$1" code="$2" banned="$3"
    shift 3
    runCmd "$@"
    if [[ "$OUT" == *"[pty_run]"* ]]; then
        ko "$name" "invite manquante ou en trop (pty_run)"
    elif [ "$RET" -ne "$code" ]; then
        ko "$name" "code $RET au lieu de $code"
    elif [[ "$OUT" == *"$banned"* ]]; then
        ko "$name" "texte « $banned » présent"
    else
        ok "$name"
    fi
}

# checkFile <nom> <chemin> <1 = doit exister, 0 = ne doit pas exister>
checkFile(){
    OUT=""
    if [ "$3" = "1" ] && [ -e "$2" ]; then
        ok "$1"
    elif [ "$3" = "0" ] && [ ! -e "$2" ]; then
        ok "$1"
    else
        ko "$1" "$2 : présence attendue = $3"
    fi
}

section(){
    printf '\n##### %s #####\n' "$1"
}

M='Maître123!'     # mot de passe du vault principal (avec accent)

# ── GENERAL ───────────────────────────────────────────────────────────────────
section "GENERAL"
check    "Version"                            0 "CShield"                          ./cshield --version
check    "General help"                       0 "Usage"                            ./cshield --help
check    "Unknown command refused"            1 "Unknown command 'nope'"           ./cshield nope
check    "First launch config"                0 "successfully saved"               ./cshield config --fancy false --pbkdf2_iterations 100000 --log_action true
checkFile "Config file created"                "$T/.config/conf.json" 1
checkFile "Vaults folder created"              "$T/vaults" 1
checkFile "Log folder created"                 "$T/log" 1
check    "Info display"                       0 "100000 iterations"                ./cshield --info

# ── CONFIG ────────────────────────────────────────────────────────────────────
section "CONFIG"
check    "Invalid fancy value refused"        1 "must be 'true' or 'false'"        ./cshield config --fancy maybe
check    "Too low PBKDF2 refused"             1 "must be at least 100000"          ./cshield config --pbkdf2_iterations 5
check    "Config unchanged after error"       0 "100000 iterations"                ./cshield --info

# ── GENERATOR ─────────────────────────────────────────────────────────────────
section "GENERATOR"
check    "Default generation"                 0 "Password generated"               ./cshield gen
check    "Generation with length 12"          0 "Length  12"                       ./cshield gen --length 12
check    "Length 0 refused"                   1 "length of 0"                      ./cshield gen --length 0

# ── VAULT INIT ────────────────────────────────────────────────────────────────
section "VAULT INIT"
check    "Creating new vault"                 0 "successfully created"             "$P" -i "$M" -i "$M" -- ./cshield init perso
checkFile "Vault file created"                 "$T/vaults/perso.cshield" 1
check    "Different passwords refused"        1 "not the same"                  "$P" -i aa -i bb -- ./cshield init autre
checkFile "No vault file after refusal"        "$T/vaults/autre.cshield" 0
check    "Invalid name refused"               1 "Invalid name"                     ./cshield init 'a/b'
check    "Existing vault refused"             1 "already exists"                   ./cshield init perso
check    "Creating vault with accent"         0 "successfully created"             "$P" -i "$M" -i "$M" -- ./cshield init 'café'
check    "Listing vaults"                     0 "café"                             ./cshield vaults
check    "Setting default vault"              0 "successfully saved"               ./cshield config --default_vault perso

# ── MASTER PASSWORD ───────────────────────────────────────────────────────────
section "MASTER PASSWORD"
check    "Wrong master password refused"      1 "Wrong password"                   "$P" -i faux -- ./cshield shw
check    "Empty master password refused"      1 "empty"                            "$P" -i '' -- ./cshield shw
check    "Opening empty vault"                0 ""                                 "$P" -i "$M" -- ./cshield shw

# ── ADD ───────────────────────────────────────────────────────────────────────
section "ADD"
check    "Adding new app"                     0 "successfully saved"               "$P" -i "$M" -i 'mdpGoogle' -i 'mdpGoogle' -- ./cshield crt --app Google --id main --password --tags mail perso --note "2FA phone"
check    "Different confirmation refused"     1 ""                                "$P" -i "$M" -i 'aaa' -i 'bbb' -- ./cshield crt --app Google --id autre --password
check    "Existing entry refused"             1 ""                                 "$P" -i "$M" -i 'x' -i 'x' -- ./cshield crt --app Google --id main --password
check    "Adding with generated password"     0 "successfully saved"               "$P" -i "$M" -i y -- ./cshield crt --app Github --id work --tags pro
check    "Adding with accents"                0 "successfully saved"               "$P" -i "$M" -i 'pàssé' -i 'pàssé' -- ./cshield crt --app 'Société' --id 'élodie' --password
check    "Missing --id refused"               1 "--id parameter missing"           ./cshield crt --app X

# ── SHOW ──────────────────────────────────────────────────────────────────────
section "SHOW"
check    "Listing apps"                       0 "Google"                           "$P" -i "$M" -- ./cshield shw
checkNot "Password hidden by default"         0 "mdpGoogle"                        "$P" -i "$M" -- ./cshield shw --app Google --id main
check    "Password shown with --show"         0 "mdpGoogle"                        "$P" -i "$M" -- ./cshield shw --app Google --id main --show
check    "Showing accented entry"             0 "pàssé"                            "$P" -i "$M" -- ./cshield shw --app 'Société' --id 'élodie' --show
check    "Unknown app refused"                1 "No application named 'Nope'"      "$P" -i "$M" -- ./cshield shw --app Nope
check    "Tags filter with --or"              0 "Github"                           "$P" -i "$M" -- ./cshield shw --tags pro mail --or
check    "Tags filter with --and"             0 "Google"                           "$P" -i "$M" -- ./cshield shw --tags mail perso
check    "Search in note"                     0 "Google"                           "$P" -i "$M" -- ./cshield shw --search phone

# ── MODIFY ────────────────────────────────────────────────────────────────────
section "MODIFY"
check    "Adding tags and note"               0 "successfully saved"               "$P" -i "$M" -- ./cshield mdf --app Github --id work --add-tags git --note "hello"
check    "Modification found by search"       0 "Github"                           "$P" -i "$M" -- ./cshield shw --search hello
check    "Adding new password"                0 "successfully saved"               "$P" -i "$M" -i 'nouveau1' -i 'nouveau1' -- ./cshield mdf --app Github --id work --password
check    "Password history"                   0 "2 passwords"                      "$P" -i "$M" -- ./cshield shw --app Github --id work --history --show
check    "Renaming app"                       0 "successfully saved"               "$P" -i "$M" -- ./cshield mdf --app Github --new-app GitLab
check    "Renaming ID"                        0 "successfully saved"               "$P" -i "$M" -- ./cshield mdf --app GitLab --id work --new-id job
check    "Old app name gone"                  1 "No application named 'Github'"    "$P" -i "$M" -- ./cshield shw --app Github
check    "New names present"                  0 "job"                              "$P" -i "$M" -- ./cshield shw --app GitLab

# ── DELETE ────────────────────────────────────────────────────────────────────
section "DELETE"
check    "Deleting last entry"                0 "app removed"                      "$P" -i "$M" -- ./cshield dlt --app GitLab --id job
check    "App removed"                        1 "No application named 'GitLab'"    "$P" -i "$M" -- ./cshield shw --app GitLab

# ── VAULTS ────────────────────────────────────────────────────────────────────
section "VAULTS"
check    "Changing master password"           0 "successfully changed"             "$P" -i "$M" -i 'Neuf456!' -i 'Neuf456!' -- ./cshield password --vault perso
check    "Old master password refused"        1 "Wrong password"                   "$P" -i "$M" -- ./cshield shw
check    "New master password accepted"       0 "mdpGoogle"                        "$P" -i 'Neuf456!' -- ./cshield shw --app Google --id main --show
M='Neuf456!'
check    "Copying vault"                      0 "successfully copied"              ./cshield copy perso copie
check    "Copy opens with same password"      0 "mdpGoogle"                        "$P" -i "$M" -- ./cshield shw --vault copie --app Google --id main --show
check    "Copying unknown vault refused"      1 "No vault named 'nope'"            ./cshield copy nope x
check    "Renaming vault"                     0 "successfully renamed"             ./cshield rename copie copie2
checkFile "Old vault name gone"                "$T/vaults/copie.cshield" 0
check    "Renaming to existing name refused"  1 "already exists"                   ./cshield rename copie2 perso
check    "Decrypt canceled"                   1 "canceled"                         "$P" -i n -- ./cshield decrypt perso
checkFile "No json after cancel"               "$T/vaults/perso.json" 0
check    "Decrypting vault"                   0 "successfully decrypted"           "$P" -i y -i "$M" -- ./cshield decrypt perso
checkFile "Json file written"                  "$T/vaults/perso.json" 1
check    "Existing json refused"              1 "already exists"                   ./cshield decrypt perso
check    "Encrypt to existing vault refused"  1 "already exists"                 ./cshield encrypt vaults/perso.json perso
check    "Encrypting json with erase"         0 ""                                 "$P" -i 'Json789' -i 'Json789' -- ./cshield encrypt vaults/perso.json dujson -e
checkFile "Json file erased"                   "$T/vaults/perso.json" 0
check    "Vault from json opens"              0 "mdpGoogle"                        "$P" -i 'Json789' -- ./cshield shw --vault dujson --app Google --id main --show
check    "Missing json refused"               1 "Cannot open"                      ./cshield encrypt vaults/absent.json x
check    "Removing vault"                     0 "successfully safe-erased"         "$P" -i "$M" -i y -- ./cshield remove copie2
checkFile "Vault file erased"                  "$T/vaults/copie2.cshield" 0
check    "Removing unknown vault refused"     1 "No vault named 'nope'"            ./cshield remove nope

# ── LOG ───────────────────────────────────────────────────────────────────────
section "LOG"
check    "Action log written"                 0 "Action log"                       ./cshield log -l 50
check    "Filter by action"                   0 "Wrong password"                   ./cshield log -a wrong
check    "Filter by vault with accent"        0 "café"                             ./cshield log -v 'café'
check    "Unknown action refused"             1 ""                                 ./cshield log -a nope
check    "Error log"                          0 ""                                 ./cshield log -t error

# ── FANCY ─────────────────────────────────────────────────────────────────────
section "FANCY"
check    "Enabling fancy mode"                0 "successfully saved"               ./cshield config --fancy true
check    "Show in fancy mode"                 0 "Google"                           "$P" -i "$M" -- ./cshield shw
check    "Log in fancy mode"                  0 "Action log"                       ./cshield log
check    "Generate in fancy mode"             0 "Password generated"               ./cshield gen

# ── Résultat ──────────────────────────────────────────────────────────────────
echo
if [ "$NB_KO" -eq 0 ]; then
    printf '\033[32m%d tests OK\033[0m\n' "$NB_OK"
    exit 0
fi
printf '\033[31m%d KO\033[0m, %d OK\n' "$NB_KO" "$NB_OK"
exit 1
