# 🛡️ | CShield
![Badge Language](https://img.shields.io/badge/Language%20:-C-blue?style=plastic)
![Badge License](https://img.shields.io/badge/License%20:-PolyForm%20Noncommercial-darkblue?style=plastic)
![Badge Version](https://img.shields.io/badge/Version%20:-v0.2-lime?style=plastic)
![Badge OS](https://img.shields.io/badge/OS%20:-LINUX%20%7C%20WINDOWS-blue?style=plastic)
![Badge Status](https://img.shields.io/badge/Status%20%3A-Beta-orange?style=plastic)

*English* | [Français](README.fr.md)

**CShield** is a command-line password manager written in C: your passwords are stored in encrypted vaults on your own machine, with no cloud, no account and no dependency.

## 📋 | Features of CShield

| **Features**                                                                     | **Version** |
|----------------------------------------------------------------------------------|:-----------:|
| [🔐] *Vaults & encryption*                                                       |             |
| **Encrypted vaults**: AES-256-GCM, key derived from the master password with PBKDF2 (600 000 iterations by default, 100 000 minimum) | `v0.1` |
| **Several vaults** (personal, work...) with a **default vault**                  | `v0.1`      |
| **Vault management**: `init`, `vaults`, `password`, `rename`, `copy`            | `v0.1`      |
| **Safe erase** of a vault with `remove`: the file is overwritten, then deleted   | `v0.1`      |
| **Export / import**: `decrypt` writes a vault as JSON, `encrypt` creates a vault from a JSON file (`-e` erases the JSON, `-r` replaces an existing vault) | `v0.1` |
| **Compatible vaults**: a vault made by an older version opens; a vault made by a newer version is refused with a clear message | `v0.2` |
| [📝] *Entries*                                                                   |             |
| **Entries by application and ID** (login, mail...), with **tags** and a **note** | `v0.1`      |
| **Add / modify / delete** with `crt`, `mdf`, `dlt`: password, note, tags, rename an application or an ID, delete an entry or a whole application | `v0.1` |
| **Password history**: every old password is kept with its date (`shw --history`) | `v0.1`      |
| [🔎] *Search & display*                                                          |             |
| **Search** by tags (`shw --tags`) or by words everywhere (`shw --search`), with `--and` / `--or` | `v0.1` |
| **Hidden passwords** unless `--show` is given                                    | `v0.1`      |
| **Fancy display** (colors, Unicode tables) or **simple display** (plain ASCII, for old terminals) | `v0.1` |
| [🛠️] *Tools*                                                                     |             |
| **Password generator** `gen`: length and character sets (A-Z, a-z, 0-9, symbols) | `v0.1`      |
| **Configuration** from the command line with `config`, shown with `--info`      | `v0.1`      |
| **Action log** (optional) and **error log**, read with `log` and its filters (`--type`, `--length`, `--since`, `--vault`, `--action`) | `v0.1` |
| **Detailed help** for every command: `cshield <command> --help`                 | `v0.1`      |
| [🔩] *Technical*                                                                 |             |
| **Masked input**: one `*` per character, accents included, Ctrl+C cancels. A password is never typed in the command itself | `v0.1` |
| **Scriptable**: answers can come from a redirected input, every command returns `0` on success and `1` on error | `v0.1` |
| **Default answers**: Enter alone answers the capital letter of `[Y/n]` / `[y/N]` | `v0.2` |
| **Accents** in vault names, entries and passwords                                | `v0.1`      |
| **Portable**: configuration, vaults and logs live next to the executable         | `v0.1`      |
| **No dependency**: C11 and the system only, with [CSON](https://github.com/BetaTetras/CSON) (JSON) and [AES-256-GCM](https://github.com/BetaTetras/AES-256-GCM) (encryption) as submodules | `v0.1` |
| **Linux and Windows**, with 86 automatic tests on both (`tests/run.sh`)          | `v0.1`      |
| **Optimized and hardened build** (`-O3`, LTO, stack protector, `_FORTIFY_SOURCE`, PIE and RELRO on Linux), no warning with strict options | `v0.2` |

## ⚙️ | Build and deployment
### Requirements:
- *Linux* - `git`, `gcc` and `make`
- *Windows* - [MSYS2](https://www.msys2.org/): in the **MSYS2 UCRT64** terminal, install the tools with
  ```sh
  pacman -S git make mingw-w64-ucrt-x86_64-gcc
  ```

### Build:
```sh
git clone --recursive https://github.com/BetaTetras/CShield.git
cd CShield/UNSTABLE
make            # builds cshield (cshield.exe on Windows) in UNSTABLE/
make clean      # removes everything that was built
```

Already cloned without `--recursive`? If `include/CSON` or `include/AES-256-GCM` is empty:
```sh
git submodule update --init
```

### Tests:
```sh
bash tests/run.sh          # from UNSTABLE/, on Linux (with AddressSanitizer) or on Windows (Git Bash / MSYS2)
FAST=1 bash tests/run.sh   # Linux, without AddressSanitizer
```
The tests build CShield in a temporary folder and run the real commands there: nothing is written in `UNSTABLE/`.

## 🧩 | Usage
```sh
cshield init perso                              # create a vault (asks a master password)
cshield config --default_vault perso            # use it when --vault is not given
cshield crt --app Google --id main --password   # add an entry, the password is asked after
cshield crt --app Github --id work              # same, with a generated password
cshield shw                                     # list the applications
cshield shw --app Google --id main --show       # show an entry with its password
cshield mdf --app Google --id main --password   # change a password (the old one goes to the history)
cshield gen --length 32                         # generate a password
```

### The commands:
| **Command**                       | **What it does**                                              |
|-----------------------------------|---------------------------------------------------------------|
| `crt` / `create`                  | Add an entry                                                  |
| `mdf` / `modify`                  | Change an entry, rename an application or an ID               |
| `dlt` / `delete`                  | Remove an entry or a whole application                        |
| `shw` / `show`                    | List, show or search entries                                  |
| `init`                            | Create a vault                                                |
| `vaults`                          | List the vaults and their size                                |
| `password`                        | Change the master password of a vault                         |
| `decrypt` / `encrypt`             | Write a vault as JSON / create a vault from a JSON file       |
| `remove`, `rename`, `copy`        | Safe-erase, rename, copy a vault                              |
| `gen` / `generate`                | Generate a password                                           |
| `config`                          | Change the configuration                                      |
| `log`                             | Read the action log or the error log                          |
| `--info`, `--version`, `--help`   | Show the configuration, the version, the help                 |

### The files:
The first command creates everything next to the executable:

| **Path**                | **Content**                                                            |
|-------------------------|------------------------------------------------------------------------|
| `.config/conf.json`     | The configuration (`cshield --info` to see it)                        |
| `vaults/<name>.cshield` | The encrypted vaults                                                   |
| `log/action.log`        | What was done on which vault, only if `log_action` is `true` (never any secret) |
| `log/error.log`         | The internal errors                                                    |

### The configuration:
| **Option**            | **Default**            | **Role**                                          |
|-----------------------|------------------------|---------------------------------------------------|
| `--default_vault`     | *(none)*               | Vault used without `--vault`                      |
| `--vaults_dir_path`   | `vaults/`              | Folder of the vaults                              |
| `--log_action`        | `false`                | Turn the action log on / off                      |
| `--log_action_path`   | `log/action.log`       | File of the action log                            |
| `--pbkdf2_iterations` | `600000`               | Key derivation cost (100 000 minimum)             |
| `--fancy`             | `true`                 | Colors and Unicode, or plain ASCII                |
| `--length`            | `20`                   | Length of the generated passwords                 |
| `--uppercase`, `--lowercase`, `--digits`, `--symbols` | `true` | Character sets of the generator |

Example: `cshield config --length 32 --symbols false`

## ⚠️ | Good to know
- **There is no way to recover a lost master password**: the vault is then lost.
- **`decrypt` writes your passwords in clear** in a JSON file: delete it once done, or re-encrypt it with `encrypt ... -e`.
- **The master password is asked for every command**: there is no session.
- **No clipboard copy**: a password is shown with `--show`.
- **Windows**: vault names are limited to the characters of the Windows code page (Windows-1252).
- **Emojis** are not supported.
- **Below about 45 columns**, the tables are wider than the terminal.
- **Memory**: the whole vault is decrypted in memory while a command runs.

## 💡 | Remarks
**CShield** is a project made to learn and improve in C (pointers, memory, encryption, command-line tools), as part of my computer science studies. It has not been audited: don't use it to protect real sensitive passwords.

## 📜 | License

This project is under the **PolyForm Noncommercial 1.0.0** license ([LICENSE](LICENSE)) – You can use, modify and share CShield for any **noncommercial** purpose, as long as you keep the `Required Notice` line of the license (credit to BetaTetras). Commercial use is not allowed.
