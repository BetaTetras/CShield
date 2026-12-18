# 🛡️ | CShield
![Badge Langage](https://img.shields.io/badge/Langage%20:-C-blue?style=plastic)
![Badge Licence](https://img.shields.io/badge/Licence%20:-PolyForm%20Noncommercial-darkblue?style=plastic)
![Badge Version](https://img.shields.io/badge/Version%20:-v0.2-lime?style=plastic)
![Badge OS](https://img.shields.io/badge/OS%20:-LINUX%20%7C%20WINDOWS-blue?style=plastic)
![Badge État](https://img.shields.io/badge/État%20%3A-Beta-orange?style=plastic)

[English](README.md) | *Français*

**CShield** est un gestionnaire de mots de passe en ligne de commande écrit en C : tes mots de passe sont rangés dans des coffres chiffrés sur ta propre machine, sans cloud, sans compte et sans dépendance.

## 📋 | Fonctionnalités de CShield

| **Fonctionnalités**                                                              | **Version** |
|----------------------------------------------------------------------------------|:-----------:|
| [🔐] *Coffres & chiffrement*                                                     |             |
| **Coffres chiffrés** : AES-256-GCM, clé dérivée du mot de passe maître avec PBKDF2 (600 000 itérations par défaut, 100 000 minimum) | `v0.1` |
| **Plusieurs coffres** (perso, travail...) avec un **coffre par défaut**          | `v0.1`      |
| **Gestion des coffres** : `init`, `vaults`, `password`, `rename`, `copy`         | `v0.1`      |
| **Effacement sûr** d'un coffre avec `remove` : le fichier est réécrit, puis supprimé | `v0.1`  |
| **Export / import** : `decrypt` écrit un coffre en JSON, `encrypt` crée un coffre depuis un fichier JSON (`-e` efface le JSON, `-r` remplace un coffre existant) | `v0.1` |
| **Coffres compatibles** : un coffre créé par une version plus ancienne s'ouvre ; un coffre créé par une version plus récente est refusé avec un message clair | `v0.2` |
| [📝] *Entrées*                                                                   |             |
| **Entrées par application et identifiant** (login, mail...), avec des **tags** et une **note** | `v0.1` |
| **Ajouter / modifier / supprimer** avec `crt`, `mdf`, `dlt` : mot de passe, note, tags, renommer une application ou un identifiant, supprimer une entrée ou une application entière | `v0.1` |
| **Historique des mots de passe** : chaque ancien mot de passe est gardé avec sa date (`shw --history`) | `v0.1` |
| [🔎] *Recherche & affichage*                                                     |             |
| **Recherche** par tags (`shw --tags`) ou par mots partout (`shw --search`), avec `--and` / `--or` | `v0.1` |
| **Mots de passe masqués** sauf avec `--show`                                     | `v0.1`      |
| **Affichage fancy** (couleurs, tableaux Unicode) ou **affichage simple** (ASCII seul, pour les vieux terminaux) | `v0.1` |
| [🛠️] *Outils*                                                                    |             |
| **Générateur de mots de passe** `gen` : longueur et jeux de caractères (A-Z, a-z, 0-9, symboles) | `v0.1` |
| **Configuration** en ligne de commande avec `config`, affichée avec `--info`     | `v0.1`      |
| **Journal des actions** (optionnel) et **journal des erreurs**, lus avec `log` et ses filtres (`--type`, `--length`, `--since`, `--vault`, `--action`) | `v0.1` |
| **Aide détaillée** pour chaque commande : `cshield <commande> --help`            | `v0.1`      |
| [🔩] *Technique*                                                                 |             |
| **Saisie masquée** : une `*` par caractère, accents compris, Ctrl+C annule. Un mot de passe n'est jamais tapé dans la commande elle-même | `v0.1` |
| **Scriptable** : les réponses peuvent venir d'une entrée redirigée, chaque commande renvoie `0` en cas de succès et `1` en cas d'erreur | `v0.1` |
| **Réponses par défaut** : Entrée seule donne la lettre en majuscule de `[Y/n]` / `[y/N]` | `v0.2` |
| **Accents** dans les noms de coffres, les entrées et les mots de passe           | `v0.1`      |
| **Portable** : configuration, coffres et journaux sont à côté de l'exécutable    | `v0.1`      |
| **Aucune dépendance** : C11 et le système seulement, avec [CSON](https://github.com/BetaTetras/CSON) (JSON) et [AES-256-GCM](https://github.com/BetaTetras/AES-256-GCM) (chiffrement) en sous-modules | `v0.1` |
| **Linux et Windows**, avec 86 tests automatiques sur les deux (`tests/run.sh`)   | `v0.1`      |
| **Compilation optimisée et durcie** (`-O3`, LTO, protection de la pile, `_FORTIFY_SOURCE`, PIE et RELRO sous Linux), aucun avertissement avec les options strictes | `v0.2` |

## ⚙️ | Compilation et déploiement
### Prérequis :
- *Linux* - `git`, `gcc` et `make`
- *Windows* - [MSYS2](https://www.msys2.org/) : dans le terminal **MSYS2 UCRT64**, installer les outils avec
  ```sh
  pacman -S git make mingw-w64-ucrt-x86_64-gcc
  ```

### Compilation :
```sh
git clone --recursive https://github.com/BetaTetras/CShield.git
cd CShield/UNSTABLE
make            # compile cshield (cshield.exe sous Windows) dans UNSTABLE/
make clean      # supprime tout ce qui a été compilé
```

Déjà cloné sans `--recursive` ? Si `include/CSON` ou `include/AES-256-GCM` est vide :
```sh
git submodule update --init
```

### Tests :
```sh
bash tests/run.sh          # depuis UNSTABLE/, sous Linux (avec AddressSanitizer) ou sous Windows (Git Bash / MSYS2)
FAST=1 bash tests/run.sh   # Linux, sans AddressSanitizer
```
Les tests compilent CShield dans un dossier temporaire et y lancent les vraies commandes : rien n'est écrit dans `UNSTABLE/`.

## 🧩 | Utilisation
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
| `gen` / `generate`                | Génère un mot de passe                                        |
| `config`                          | Modifie la configuration                                      |
| `log`                             | Lit le journal des actions ou celui des erreurs               |
| `--info`, `--version`, `--help`   | Affiche la configuration, la version, l'aide                  |

### Les fichiers :
La première commande crée tout à côté de l'exécutable :

| **Chemin**              | **Contenu**                                                            |
|-------------------------|------------------------------------------------------------------------|
| `.config/conf.json`     | La configuration (`cshield --info` pour la voir)                       |
| `vaults/<nom>.cshield`  | Les coffres chiffrés                                                   |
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
| `--length`            | `20`                   | Longueur des mots de passe générés                |
| `--uppercase`, `--lowercase`, `--digits`, `--symbols` | `true` | Jeux de caractères du générateur |

Exemple : `cshield config --length 32 --symbols false`

## ⚠️ | Bon à savoir
- **Un mot de passe maître perdu ne se récupère pas** : le coffre est alors perdu.
- **`decrypt` écrit tes mots de passe en clair** dans un fichier JSON : supprime-le une fois fini, ou rechiffre-le avec `encrypt ... -e`.
- **Le mot de passe maître est demandé à chaque commande** : il n'y a pas de session.
- **Pas de copie dans le presse-papier** : un mot de passe s'affiche avec `--show`.
- **Windows** : les noms de coffres sont limités aux caractères de la page de code Windows (Windows-1252).
- **Les émojis** ne sont pas pris en charge.
- **En dessous d'environ 45 colonnes**, les tableaux sont plus larges que le terminal.
- **Mémoire** : tout le coffre est déchiffré en mémoire pendant qu'une commande s'exécute.

## 💡 | Remarques
**CShield** est un projet fait pour apprendre et progresser en C (pointeurs, mémoire, chiffrement, outils en ligne de commande), dans le cadre de mes études d'informatique. Il n'a pas été audité : ne l'utilise pas pour protéger de vrais mots de passe sensibles.

## 📜 | Licence

Ce projet est sous licence **PolyForm Noncommercial 1.0.0** ([LICENSE](LICENSE)) – Tu peux utiliser, modifier et partager CShield pour tout usage **non commercial**, à condition de garder la ligne `Required Notice` de la licence (crédit à BetaTetras). L'usage commercial n'est pas autorisé.
