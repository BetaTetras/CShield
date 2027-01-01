# 🛡️ | CShield
![Badge Langage](https://img.shields.io/badge/Langage%20:-C-blue?style=plastic)
![Badge Licence](https://img.shields.io/badge/Licence%20:-MIT-darkblue?style=plastic)
![Badge Version](https://img.shields.io/badge/Version%20:-v0.5-lime?style=plastic)
![Badge OS](https://img.shields.io/badge/OS%20:-LINUX%20%7C%20WINDOWS-blue?style=plastic)
[![Badge OpenSSL](https://img.shields.io/badge/Crypto%20:-OpenSSL-darkred?style=plastic)](https://github.com/openssl/openssl)
[![Badge yyjson](https://img.shields.io/badge/JSON%20:-yyjson-green?style=plastic)](https://github.com/ibireme/yyjson)

![CShield : tes mots de passe, vite et en sécurité](docs/images/banner.png)

[English](README.md) | *Français*

**CShield** est un gestionnaire de mots de passe écrit en C, avec une application de bureau et une ligne de commande : tes mots de passe sont rangés dans des coffres chiffrés sur ta propre machine, sans cloud et sans compte.

**[⬇️ Télécharger la dernière version](https://github.com/BetaTetras/CShield/releases/latest)** pour Windows ou Linux

https://github.com/user-attachments/assets/1edd53b6-e27e-4d15-948e-8a5eb8b8afec

*Musique : [Nassau of Lyrailie](https://www.youtube.com/watch?v=ECkSkq0dRmo)*

## 🔀 | STABLE ou UNSTABLE ?
CShield existe en deux versions. Elles font la même chose, passent les mêmes tests et ouvrent les mêmes coffres : seules les bibliothèques changent.

|                    | **STABLE** 🟢                                          | **UNSTABLE** 🔴                                                             |
|--------------------|--------------------------------------------------------|-----------------------------------------------------------------------------|
| **Chiffrement**    | [OpenSSL](https://github.com/openssl/openssl)          | [AES-256-GCM](https://github.com/BetaTetras/AES-256-GCM), écrit de zéro     |
| **JSON**           | [yyjson](https://github.com/ibireme/yyjson)            | [CSON](https://github.com/BetaTetras/CSON), écrit de zéro                   |
| **Pour qui ?**     | Tout le monde : c'est la version conseillée            | Les curieux : tout le cœur est fait maison, sans dépendance                 |

**UNSTABLE** ne veut pas dire que tu vas perdre tes données : son chiffrement et son JSON ont seulement été utilisés et vérifiés par beaucoup moins de monde qu'OpenSSL et yyjson.

## 📦 | Installation
Les fichiers à télécharger sont dans les [Releases](https://github.com/BetaTetras/CShield/releases). STABLE et UNSTABLE peuvent être installées en même temps, chacune avec ses coffres.

### Windows (10 / 11, 64 bits) :
Lance `CShield-STABLE-0.5-WINDOWS.exe` et suis les étapes. L'installateur n'est pas signé : si Windows affiche *« Windows a protégé votre ordinateur »*, clique sur **Informations complémentaires**, puis **Exécuter quand même**.

### Linux :
Il faut GTK 4 et libadwaita 1.5 ou plus : Debian 13, Ubuntu 24.04 ou plus récent.
```sh
tar xf CShield-STABLE-0.5-LINUX.tar.gz
cd CShield-STABLE-0.5-linux
./install.sh
```
CShield s'ajoute au menu des applications, et la commande `cshield` au terminal (`cshield-unstable` pour UNSTABLE).

### Mettre à jour ou désinstaller :
| **Système** | **Mettre à jour**                       | **Désinstaller**              | **Où sont les coffres**                              |
|-------------|-----------------------------------------|-------------------------------|------------------------------------------------------|
| *Windows*   | Lancer le nouvel installateur           | Paramètres > Applications     | `%LOCALAPPDATA%\Programs\CShield STABLE\vaults`     |
| *Linux*     | `./install.sh` de la nouvelle archive   | `./install.sh --remove`       | `~/.local/opt/CShield-STABLE/vaults`                 |

Dans les deux cas, **tes coffres ne sont jamais supprimés**.

## 📋 | Fonctionnalités de CShield
- 🔐 **Coffres chiffrés** : AES-256-GCM, avec une clé dérivée de ton mot de passe maître
- 🖥️ **Une application et une ligne de commande**, qui utilisent les mêmes coffres
- 📋 **Copie du mot de passe** : le presse-papier se vide tout seul après 20 s
- 🔒 **Verrouillage automatique** après 5 min d'inactivité
- 🔎 **Recherche** par tags ou par mots, partout
- 🕓 **Historique des mots de passe** : chaque ancien mot de passe est gardé avec sa date
- 🎲 **Générateur de mots de passe** : longueur et caractères au choix
- 💪 **Force du mot de passe** : une barre va de faible à extrême pendant la saisie
- 🗂️ **Sauvegardes automatiques** : une copie par jour de chaque coffre, restaurée en quelques clics
- 🐧 **Linux et Windows**, sans droits administrateur

Quand tu changes un mot de passe, l'ancien n'est pas perdu. `cshield shw --history` les affiche tous, avec leur date et leur durée d'utilisation :

<p align="center"><img src="docs/images/history.png" width="560" alt="cshield shw --history : les 6 mots de passe d'une entrée, du plus récent au plus ancien"></p>

<details>
<summary><b>Voir toutes les fonctionnalités, avec leur version d'arrivée</b></summary>

| **Fonctionnalités**                                                              | **Version** |
|----------------------------------------------------------------------------------|:-----------:|
| [🔐] *Coffres & chiffrement*                                                     |             |
| **Coffres chiffrés** : AES-256-GCM, clé dérivée du mot de passe maître avec PBKDF2 (600 000 itérations par défaut, 100 000 minimum) | `v0.1` |
| **Plusieurs coffres** (perso, travail...) avec un **coffre par défaut**          | `v0.1`      |
| **Gestion des coffres** : `init`, `vaults`, `password`, `rename`, `copy`         | `v0.1`      |
| **Effacement sûr** d'un coffre avec `remove` : le fichier est réécrit, puis supprimé | `v0.1`  |
| **Export / import** : `decrypt` écrit un coffre en JSON, `encrypt` crée un coffre depuis un fichier JSON (`-e` efface le JSON, `-r` remplace un coffre existant) | `v0.1` |
| **Coffres compatibles** : un coffre créé par une version plus ancienne s'ouvre ; un coffre créé par une version plus récente est refusé avec un message clair | `v0.2` |
| **Deux versions compatibles** : un coffre fait par STABLE s'ouvre dans UNSTABLE, et inversement | `v0.4` |
| **Sauvegardes automatiques** : à l'ouverture d'un coffre qui a changé, une fois par jour au plus. Les 5 dernières sont gardées par défaut (de 0 à 100), toujours chiffrées. `backups` les liste, `restore` en remet une en place | `v0.5` |
| **Protégé des coupures de courant** : un coffre et la configuration sont entièrement écrits sur le disque avant de remplacer l'ancien fichier | `v0.5` |
| [🖥️] *Application de bureau*                                                     |             |
| **Application** GTK 4 + libadwaita : applications, identifiants et détails en trois colonnes, thème clair, sombre ou celui du système | `v0.3` |
| **Tout ce que fait la CLI** : coffres, entrées, recherche, générateur, journaux et configuration | `v0.3` |
| **Verrouillage automatique** après un temps d'inactivité (5 min par défaut)      | `v0.3`      |
| **Copie d'un mot de passe**, puis presse-papier vidé tout seul (20 s par défaut) | `v0.3`      |
| **Aucun travail écrasé** : si la CLI modifie un coffre ouvert dans l'application, l'application refuse de l'écraser | `v0.3` |
| [📝] *Entrées*                                                                   |             |
| **Entrées par application et identifiant** (login, mail...), avec des **tags** et une **note** | `v0.1` |
| **Lien** dans chaque entrée (`youtube.com`) avec `--link` : cherche-le, copie-le, ouvre-le dans le navigateur depuis l'interface | `v0.5` |
| **Ajouter / modifier / supprimer** avec `crt`, `mdf`, `dlt` : mot de passe, lien, note, tags, renommer une application ou un identifiant, supprimer une entrée ou une application entière | `v0.1` |
| **Historique des mots de passe** : chaque ancien mot de passe est gardé avec sa date (`shw --history`) | `v0.1` |
| [🔎] *Recherche & affichage*                                                     |             |
| **Recherche** par tags (`shw --tags`) ou par mots partout (`shw --search`), avec `--and` / `--or` | `v0.1` |
| **Mots de passe masqués** sauf avec `--show`                                     | `v0.1`      |
| **Affichage fancy** (couleurs, tableaux Unicode) ou **affichage simple** (ASCII seul, pour les vieux terminaux) | `v0.1` |
| [🛠️] *Outils*                                                                    |             |
| **Générateur de mots de passe** `gen` : longueur et jeux de caractères (A-Z, a-z, 0-9, symboles) | `v0.1` |
| **Force du mot de passe** : faible, moyen, fort ou extrême. Un mot de passe courant est toujours faible, et les répétitions et les suites (`abcd`) ne comptent pas | `v0.5` |
| **Configuration** en ligne de commande avec `config`, affichée avec `--info`     | `v0.1`      |
| **Journal des actions** (optionnel) et **journal des erreurs**, lus avec `log` et ses filtres (`--type`, `--length`, `--since`, `--vault`, `--action`) | `v0.1` |
| **Aide détaillée** pour chaque commande : `cshield <commande> --help`            | `v0.1`      |
| [🔩] *Technique*                                                                 |             |
| **Saisie masquée** : une `*` par caractère, accents compris, Ctrl+C annule. Un mot de passe n'est jamais tapé dans la commande elle-même | `v0.1` |
| **Scriptable** : les réponses peuvent venir d'une entrée redirigée, chaque commande renvoie `0` en cas de succès et `1` en cas d'erreur | `v0.1` |
| **Réponses par défaut** : Entrée seule donne la lettre en majuscule de `[Y/n]` / `[y/N]` | `v0.2` |
| **Accents** dans les noms de coffres, les entrées et les mots de passe           | `v0.1`      |
| **Portable** : configuration, coffres et journaux sont à côté de l'exécutable    | `v0.1`      |
| **CLI UNSTABLE sans dépendance** : C11 et le système seulement, avec [CSON](https://github.com/BetaTetras/CSON) (JSON) et [AES-256-GCM](https://github.com/BetaTetras/AES-256-GCM) (chiffrement) en sous-modules | `v0.1` |
| **Linux et Windows**, sur les deux versions                                      | `v0.1`      |
| **184 tests automatiques** (`tests/test.c`), les mêmes pour STABLE et UNSTABLE   | `v0.5`      |
| **Installateur Windows** (`v0.3`) et **archive Linux** avec `install.sh` (`v0.4`), sans droits administrateur | `v0.4` |
| **Compilation optimisée et durcie** (`-O3`, LTO, protection de la pile, `_FORTIFY_SOURCE`, PIE et RELRO sous Linux), aucun avertissement avec les options strictes | `v0.2` |

</details>

## 🧩 | Utilisation
### L'application :
Au premier lancement, crée un coffre et choisis son mot de passe maître. Tes applications sont ensuite à gauche, leurs identifiants au milieu et les détails à droite. Le mot de passe reste masqué, et un clic suffit pour le copier :

<p align="center"><img src="docs/images/app.png" width="800" alt="L'application CShield avec un coffre de démo : applications, identifiants et détails en trois colonnes"></p>

Le reste se fait à la souris, ou avec les raccourcis :

| **Raccourci**      | **Ce qu'il fait**              |
|--------------------|--------------------------------|
| `Ctrl+N`           | Nouvelle entrée                |
| `Ctrl+F`           | Rechercher                     |
| `Ctrl+Shift+C`     | Copier le mot de passe         |
| `Ctrl+L`           | Verrouiller le coffre          |
| `Ctrl+,`           | Préférences                    |
| `Ctrl+Q`           | Quitter                        |

### La ligne de commande :
```sh
cshield init perso                              # crée un coffre (demande un mot de passe maître)
cshield config --default_vault perso            # l'utilise quand --vault n'est pas donné
cshield crt --app Google --id main --password   # ajoute une entrée, le mot de passe est demandé ensuite
cshield crt --app Github --id work              # pareil, avec un mot de passe généré
cshield shw                                     # liste les applications
cshield shw --app Google --id main --show       # affiche une entrée avec son mot de passe
cshield mdf --app Google --id main --password   # change un mot de passe (l'ancien va dans l'historique)
cshield gen --length 32                         # génère un mot de passe
```

Avec beaucoup d'entrées, les tags permettent de retrouver vite les bonnes. Par exemple, `cshield shw --tags gaming` :

<p align="center"><img src="docs/images/terminal.png" width="800" alt="cshield shw --tags gaming : un tableau avec les 9 entrées qui ont ce tag"></p>

### Les commandes :
| **Commande**                      | **Ce qu'elle fait**                                           |
|-----------------------------------|---------------------------------------------------------------|
| `crt` / `create`                  | Ajoute une entrée                                             |
| `mdf` / `modify`                  | Modifie une entrée, renomme une application ou un identifiant |
| `dlt` / `delete`                  | Supprime une entrée ou une application entière                |
| `shw` / `show`                    | Liste, affiche ou cherche des entrées                         |
| `init`                            | Crée un coffre                                                |
| `vaults`                          | Liste les coffres et leur taille                              |
| `password`                        | Change le mot de passe maître d'un coffre                     |
| `decrypt` / `encrypt`             | Écrit un coffre en JSON / crée un coffre depuis un fichier JSON |
| `remove`, `rename`, `copy`        | Efface de façon sûre, renomme, copie un coffre                |
| `backups` / `restore`             | Liste les sauvegardes d'un coffre / en remet une en place     |
| `gen` / `generate`                | Génère un mot de passe                                        |
| `config`                          | Modifie la configuration                                      |
| `log`                             | Lit le journal des actions ou celui des erreurs               |
| `--info`, `--version`, `--help`   | Affiche la configuration, la version, l'aide                  |

### Les fichiers :
Le premier lancement crée tout à côté de l'exécutable. L'application et la CLI utilisent les mêmes fichiers :

| **Chemin**              | **Contenu**                                                            |
|-------------------------|------------------------------------------------------------------------|
| `.config/conf.json`     | La configuration (`cshield --info` pour la voir)                       |
| `vaults/<nom>.cshield`  | Les coffres chiffrés                                                   |
| `vaults/.backups/<nom>/` | Les sauvegardes d'un coffre, un fichier par jour (`2026-12-30.cshield`) |
| `log/action.log`        | Ce qui a été fait sur quel coffre, seulement si `log_action` vaut `true` (jamais aucun secret) |
| `log/error.log`         | Les erreurs internes                                                   |

### La configuration :
| **Option**            | **Par défaut**         | **Rôle**                                          |
|-----------------------|------------------------|---------------------------------------------------|
| `--default_vault`     | *(aucun)*              | Coffre utilisé sans `--vault`                     |
| `--vaults_dir_path`   | `vaults/`              | Dossier des coffres                               |
| `--log_action`        | `false`                | Active / désactive le journal des actions         |
| `--log_action_path`   | `log/action.log`       | Fichier du journal des actions                    |
| `--pbkdf2_iterations` | `600000`               | Coût de la dérivation de clé (100 000 minimum)    |
| `--fancy`             | `true`                 | Couleurs et Unicode, ou ASCII seul                |
| `--backups`           | `5`                    | Sauvegardes gardées par coffre (0 à 100, 0 = aucune) |
| `--length`            | `20`                   | Longueur des mots de passe générés                |
| `--uppercase`, `--lowercase`, `--digits`, `--symbols` | `true` | Jeux de caractères du générateur |

Exemple : `cshield config --length 32 --symbols false`

## ⚙️ | Compilation
### Prérequis :
- *Linux* (Debian / Ubuntu)
  ```sh
  sudo apt install git gcc make
  sudo apt install libssl-dev                                                          # STABLE
  sudo apt install pkg-config libgtk-4-dev libadwaita-1-dev libglib2.0-dev-bin         # l'application
  ```
- *Windows* - [MSYS2](https://www.msys2.org/) : dans le terminal **MSYS2 UCRT64**
  ```sh
  pacman -S git make mingw-w64-ucrt-x86_64-gcc
  pacman -S mingw-w64-ucrt-x86_64-openssl                                              # STABLE
  pacman -S mingw-w64-ucrt-x86_64-pkgconf mingw-w64-ucrt-x86_64-gtk4 mingw-w64-ucrt-x86_64-libadwaita   # l'application
  ```

### Compilation :
```sh
git clone --recursive https://github.com/BetaTetras/CShield.git
cd CShield/STABLE            # ou CShield/UNSTABLE
make                         # la CLI : cshield (cshield.exe sous Windows)
make -f gui.mk               # l'application : cshield-gui (cshield-gui.exe sous Windows)
make clean                   # supprime ce que make a compilé
make -f gui.mk clean-gui     # supprime ce que gui.mk a créé
```

Déjà cloné sans `--recursive` ? Si `UNSTABLE/include/CSON` ou `UNSTABLE/include/AES-256-GCM` est vide :
```sh
git submodule update --init
```

### Tests :
```sh
make test       # sous Linux (avec AddressSanitizer) ou sous Windows (MSYS2 UCRT64)
```
Les tests compilent CShield dans un dossier temporaire et y lancent les vraies commandes : seul leur programme, `tests/test`, est créé dans le projet. Un test propre à l'autre système affiche `(skip)`.

### Créer les fichiers à publier :
```sh
make -f gui.mk dist              # Windows : dist/CShield-STABLE-0.5-WINDOWS.exe
bash packaging/linux/dist.sh     # Linux : dist/CShield-STABLE-0.5-LINUX.tar.gz
```
Tout est expliqué dans [packaging/windows/README.md](STABLE/packaging/windows/README.md).

## ⚠️ | Bon à savoir
- **Un mot de passe maître perdu ne se récupère pas** : le coffre est alors perdu.
- **Garde une copie de tes coffres ailleurs** : il suffit de copier les fichiers `.cshield`. Les sauvegardes automatiques sont sur le même disque : elles ne servent à rien s'il casse.
- **`decrypt` écrit tes mots de passe en clair** dans un fichier JSON : supprime-le une fois fini, ou rechiffre-le avec `encrypt ... -e`.
- **CLI** : le mot de passe maître est demandé à chaque commande, et un mot de passe s'affiche avec `--show` (pas de copie dans le presse-papier). L'application, elle, garde le coffre ouvert et sait copier.
- **Windows** : les noms de coffres sont limités aux caractères de la page de code Windows (Windows-1252).
- **Les émojis** ne sont pas pris en charge.
- **En dessous d'environ 45 colonnes**, les tableaux sont plus larges que le terminal.
- **Mémoire** : tout le coffre est déchiffré en mémoire pendant qu'une commande s'exécute, ou tant qu'il est ouvert dans l'application.

## 💡 | Remarques
**CShield** est un projet fait pour apprendre et progresser en C (pointeurs, mémoire, chiffrement, ligne de commande, interface graphique), dans le cadre de mes études d'informatique. Aucune des deux versions n'a été auditée par des experts : prends STABLE pour un usage normal, et garde toujours une copie de tes coffres.

Un bug ? Ouvre une [issue](https://github.com/BetaTetras/CShield/issues) avec `log/error.log`. Il ne contient aucun mot de passe, mais il peut montrer des noms de coffres et des chemins : relis-le avant de l'envoyer.

## 📜 | Licence

Ce projet est open source, sous licence **MIT** ([LICENSE](LICENSE)) – Tu peux utiliser, modifier et partager CShield librement, y compris dans d'autres projets, à condition de garder la mention de copyright et le texte de la licence (crédit à BetaTetras). CShield est fourni sans garantie.

STABLE utilise [OpenSSL](https://github.com/openssl/openssl) (Apache 2.0) et [yyjson](https://github.com/ibireme/yyjson) (MIT), et l'application [GTK](https://gtk.org) et [libadwaita](https://gnome.pages.gitlab.gnome.org/libadwaita/) (LGPL). L'installateur Windows contient les licences de tout ce qu'il installe, dans le dossier `licenses`.
