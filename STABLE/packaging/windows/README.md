# 📦 | Installateur Windows de CShield STABLE

Le GUI (`cshield-gui.exe`) utilise GTK 4 et libadwaita. La CLI (`cshield.exe`) et le cœur utilisent OpenSSL (`libcrypto`) et yyjson (compilé dans les exe).
L'installateur (~21 Mo, ~71 Mo une fois installé) contient les deux exe, les DLL de GTK et d'OpenSSL, et leurs licences.

## 🔧 | 1. Une seule fois : les outils

Dans un terminal **MSYS2 UCRT64** :

```sh
pacman -S --needed mingw-w64-ucrt-x86_64-gcc mingw-w64-ucrt-x86_64-pkgconf make \
                   mingw-w64-ucrt-x86_64-gtk4 mingw-w64-ucrt-x86_64-libadwaita \
                   mingw-w64-ucrt-x86_64-openssl
```

Pour l'installateur : [Inno Setup](https://jrsoftware.org/isdl.php) **6.6 ou plus récent** (Inno Setup 7 marche aussi), installation normale sous Windows. Les versions plus anciennes refusent le script : il utilise le thème sombre et des images PNG.

## ⚙️ | 2. Compiler et lancer

Depuis `STABLE` :

```sh
make -f gui.mk            # cshield-gui.exe
make -f gui.mk run-gui    # compile puis lance
make -f gui.mk test       # tous les tests (tests/test.c)
```

`gui.mk` reprend ton `Makefile` (même cœur, mêmes options) : `make` tout court compile toujours la CLI seule.

Lancé depuis `STABLE`, le GUI utilise les mêmes `vaults/`, `log/` et `.config/` que la CLI, comme prévu par le cœur.

## 📀 | 3. Installateur

```sh
make -f gui.mk dist
```

1. compile `cshield-gui.exe` et `cshield.exe` ;
2. remplit `dist/CShield/` avec tout ce qu'il faut pour tourner sans MSYS2 (DLL, lecteurs d'images, icônes, réglages GTK), et les licences ;
3. si Inno Setup est trouvé, crée `dist/CShield-STABLE-<version>-WINDOWS.exe`.

Pour tester sans installer : lancer `dist/CShield/cshield-gui.exe` en double-cliquant dessus dans l'Explorateur
(pas depuis le terminal MSYS2, qui trouverait les DLL de MSYS2 et cacherait un oubli).

## 📋 | Ce que fait l'installateur

| **Élément** | **Rôle** |
|---|---|
| Dossier | `%LOCALAPPDATA%\Programs\CShield STABLE`, sans droits administrateur. CShield range ses données à côté de l'exe : il faut un dossier modifiable, ce que `Program Files` n'est pas. |
| Raccourcis | Menu Démarrer « CShield STABLE », bureau en option |
| STABLE et UNSTABLE | Séparées : chacune a son `AppId`, son dossier, ses raccourcis et ses vaults. Les deux peuvent être installées |
| CLI | Option : ajoute le dossier au PATH de l'utilisateur, pour taper `cshield` dans n'importe quel terminal. Si STABLE et UNSTABLE y sont toutes les deux, c'est la première du PATH qui répond |
| Mise à jour | Relancer un installateur plus récent : les fichiers sont remplacés, `vaults/`, `log/` et `.config/` ne sont pas touchés |
| Désinstallation | Retire les fichiers installés et l'entrée du PATH. **Les vaults restent** dans `vaults/` (un message le rappelle) |

Ne jamais changer `AppId` dans `cshield.iss` : c'est lui qui relie une mise à jour à l'installation existante.

## ⚖️ | Les licences

`dist.sh` les ajoute tout seul dans `dist/CShield/licenses/` : un dossier par paquet MSYS2, `yyjson.txt` et `THIRD-PARTY.txt`, la liste avec les versions et les sites.
Si une nouvelle DLL arrive sans texte de licence, le script s'arrête et donne son nom.

## 🔢 | Nouvelle version

| **Fichier** | **À changer** |
|---|---|
| `include/common/bt_types.h` | `VERSION_CSHIELD` : la CLI, le GUI et le nom de l'installateur la reprennent |
| `src/GUI/resources/cshield.rc` | Les 4 numéros affichés dans les propriétés de l'exe |
| `src/GUI/resources/cshield.manifest` | `version` |

## 🎨 | Apparence de l'installateur

Thème sombre d'Inno Setup, page d'accueil avec une grande image à gauche, logo en haut à droite, textes d'accueil et de fin propres à CShield (section `[Messages]` de `cshield.iss`).

| **Fichier** | **Rôle** |
|---|---|
| `images/wizard.svg` | Grande image (pages d'accueil et de fin), proportions 164 × 314 |
| `images/small.svg` | Petite image : le logo |
| `images/*.png` | Les deux, rendues aux tailles de 100 % à 250 % : Setup prend la plus adaptée à l'écran |
| `images/render.sh` | Refait les PNG après une modification des SVG (rsvg-convert et la police gratuite DM Sans) |

## ⚠️ | Si quelque chose manque

- **Icônes en carré vide** : le lecteur SVG de gdk-pixbuf n'a pas été trouvé. Vérifier que
  `dist/CShield/lib/gdk-pixbuf-2.0/2.10.0/loaders.cache` existe et contient des chemins qui commencent par `lib/`.
- **« Le point d'entrée … est introuvable » / DLL manquante** : relancer `make -f gui.mk dist` après un `pacman -Syu`,
  les DLL doivent venir de la même version de MSYS2 que celle qui a compilé l'exe.
- **Erreur au démarrage du GUI** : les détails sont dans `log/error.log`, comme pour la CLI.
