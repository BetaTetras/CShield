#!/usr/bin/env bash
# Rend les images de l'installateur en PNG, aux tailles qu'Inno Setup 6.6+ utilise selon l'échelle de Windows
# (100 % à 250 %). Setup choisit tout seul la plus proche. À relancer seulement si wizard.svg ou small.svg change.
# Besoin de rsvg-convert (Linux : librsvg2-bin ; MSYS2 : mingw-w64-ucrt-x86_64-librsvg) et de la police DM Sans.
set -euo pipefail
cd "$(dirname "$0")"

# Grande image : 100 %, 125 %, 150 %, 200 %, 250 %
for size in 202x386 269x515 336x643 430x824 534x1022; do
    rsvg-convert -w "${size%x*}" -h "${size#*x}" wizard.svg -o "wizard-${size%x*}.png"
done

# Petite image (carrée)
for size in 58 77 87 116 145; do
    rsvg-convert -w "$size" -h "$size" small.svg -o "small-$size.png"
done
ls -l ./*.png
