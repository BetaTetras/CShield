# 🛡️ | CShield
![Badge Language](https://img.shields.io/badge/Language%20:-C-blue?style=plastic)
![Badge License](https://img.shields.io/badge/License%20:-MIT-darkblue?style=plastic)
![Badge Version](https://img.shields.io/badge/Version%20:-v0.5-lime?style=plastic)
![Badge OS](https://img.shields.io/badge/OS%20:-LINUX%20%7C%20WINDOWS-blue?style=plastic)
[![Badge OpenSSL](https://img.shields.io/badge/Crypto%20:-OpenSSL-darkred?style=plastic)](https://github.com/openssl/openssl)
[![Badge yyjson](https://img.shields.io/badge/JSON%20:-yyjson-green?style=plastic)](https://github.com/ibireme/yyjson)

![CShield: your passwords, fast and safe](docs/images/banner.png)

*English* | [Français](README.fr.md)

**CShield** is a password manager written in C, with a desktop app and a command line: your passwords are stored in encrypted vaults on your own machine, with no cloud and no account.

**[⬇️ Download the latest version](https://github.com/BetaTetras/CShield/releases/latest)** for Windows or Linux

https://github.com/user-attachments/assets/1edd53b6-e27e-4d15-948e-8a5eb8b8afec

*Music: [Nassau of Lyrailie](https://www.youtube.com/watch?v=ECkSkq0dRmo)*

## 🔀 | STABLE or UNSTABLE?
CShield comes in two versions. They do the same thing, pass the same tests and open the same vaults: only the libraries change.

|                    | **STABLE** 🟢                                          | **UNSTABLE** 🔴                                                             |
|--------------------|--------------------------------------------------------|-----------------------------------------------------------------------------|
| **Encryption**     | [OpenSSL](https://github.com/openssl/openssl)          | [AES-256-GCM](https://github.com/BetaTetras/AES-256-GCM), written from scratch |
| **JSON**           | [yyjson](https://github.com/ibireme/yyjson)            | [CSON](https://github.com/BetaTetras/CSON), written from scratch            |
| **For whom?**      | Everyone: this is the recommended version              | The curious: the whole core is homemade, with no dependency                 |

**UNSTABLE** does not mean you will lose your data: its encryption and its JSON have only been used and checked by far fewer people than OpenSSL and yyjson.

## 📦 | Installation
The files to download are in the [Releases](https://github.com/BetaTetras/CShield/releases). STABLE and UNSTABLE can be installed at the same time, each with its own vaults.

### Windows (10 / 11, 64-bit):
Run `CShield-STABLE-0.5-WINDOWS.exe` and follow the steps. The installer is not signed: if Windows shows *"Windows protected your PC"*, click **More info**, then **Run anyway**.

### Linux:
You need GTK 4 and libadwaita 1.5 or newer: Debian 13, Ubuntu 24.04 or more recent.
```sh
tar xf CShield-STABLE-0.5-LINUX.tar.gz
cd CShield-STABLE-0.5-linux
./install.sh
```
CShield is added to the applications menu, and the `cshield` command to the terminal (`cshield-unstable` for UNSTABLE).

### Update or uninstall:
| **System**  | **Update**                              | **Uninstall**                 | **Where the vaults are**                             |
|-------------|-----------------------------------------|-------------------------------|------------------------------------------------------|
| *Windows*   | Run the new installer                   | Settings > Apps               | `%LOCALAPPDATA%\Programs\CShield STABLE\vaults`     |
| *Linux*     | `./install.sh` from the new archive     | `./install.sh --remove`       | `~/.local/opt/CShield-STABLE/vaults`                 |

In both cases, **your vaults are never deleted**.

## 📋 | Features of CShield
- 🔐 **Encrypted vaults**: AES-256-GCM, with a key derived from your master password
- 🖥️ **An app and a command line**, which use the same vaults
- 📋 **Password copy**: the clipboard clears itself after 20 s
- 🔒 **Auto-lock** after 5 min of inactivity
- 🔎 **Search** by tags or by words, everywhere
- 🕓 **Password history**: every old password is kept with its date
- 🎲 **Password generator**: length and characters of your choice
- 💪 **Password strength**: a bar goes from weak to extreme while you type
- 🗂️ **Automatic backups**: one copy a day of each vault, restored in a few clicks
- 🐧 **Linux and Windows**, with no administrator rights needed

When you change a password, the old one is not lost. `cshield shw --history` shows each one, with its date and how long it was used:

<p align="center"><img src="docs/images/history.png" width="560" alt="cshield shw --history: the 6 passwords of an entry, from the newest to the oldest"></p>

<details>
<summary><b>See all the features, with the version they arrived in</b></summary>

| **Features**                                                                     | **Version** |
|----------------------------------------------------------------------------------|:-----------:|
| [🔐] *Vaults & encryption*                                                       |             |
| **Encrypted vaults**: AES-256-GCM, key derived from the master password with PBKDF2 (600 000 iterations by default, 100 000 minimum) | `v0.1` |
| **Several vaults** (personal, work...) with a **default vault**                  | `v0.1`      |
| **Vault management**: `init`, `vaults`, `password`, `rename`, `copy`            | `v0.1`      |
| **Safe erase** of a vault with `remove`: the file is overwritten, then deleted   | `v0.1`      |
| **Export / import**: `decrypt` writes a vault as JSON, `encrypt` creates a vault from a JSON file (`-e` erases the JSON, `-r` replaces an existing vault) | `v0.1` |
| **Compatible vaults**: a vault made by an older version opens; a vault made by a newer version is refused with a clear message | `v0.2` |
| **Two compatible versions**: a vault made by STABLE opens in UNSTABLE, and the other way around | `v0.4` |
| **Automatic backups**: when a vault that changed is opened, once a day at most. The last 5 are kept by default (0 to 100), still encrypted. `backups` lists them, `restore` brings one back | `v0.5` |
| **Safe against power cuts**: a vault and the configuration are fully written to the disk before they replace the old file | `v0.5` |
| [🖥️] *Desktop app*                                                               |             |
| **App** made with GTK 4 + libadwaita: applications, IDs and details in three columns, light, dark or system theme | `v0.3` |
| **Everything the CLI does**: vaults, entries, search, generator, logs and configuration | `v0.3` |
| **Auto-lock** after some inactivity (5 min by default)                           | `v0.3`      |
| **Password copy**, then the clipboard clears itself (20 s by default)            | `v0.3`      |
| **No work overwritten**: if the CLI changes a vault that is open in the app, the app refuses to overwrite it | `v0.3` |
| [📝] *Entries*                                                                   |             |
| **Entries by application and ID** (login, mail...), with **tags** and a **note** | `v0.1`      |
| **Link** in each entry (`youtube.com`) with `--link`: search it, copy it, open it in the browser from the interface | `v0.5` |
| **Add / modify / delete** with `crt`, `mdf`, `dlt`: password, link, note, tags, rename an application or an ID, delete an entry or a whole application | `v0.1` |
| **Password history**: every old password is kept with its date (`shw --history`) | `v0.1`      |
| [🔎] *Search & display*                                                          |             |
| **Search** by tags (`shw --tags`) or by words everywhere (`shw --search`), with `--and` / `--or` | `v0.1` |
| **Hidden passwords** unless `--show` is given                                    | `v0.1`      |
| **Fancy display** (colors, Unicode tables) or **simple display** (plain ASCII, for old terminals) | `v0.1` |
| [🛠️] *Tools*                                                                     |             |
| **Password generator** `gen`: length and character sets (A-Z, a-z, 0-9, symbols) | `v0.1`      |
| **Password strength**: weak, medium, strong or extreme. A common password is always weak, and repetitions and sequences (`abcd`) do not count | `v0.5` |
| **Configuration** from the command line with `config`, shown with `--info`      | `v0.1`      |
| **Action log** (optional) and **error log**, read with `log` and its filters (`--type`, `--length`, `--since`, `--vault`, `--action`) | `v0.1` |
| **Detailed help** for every command: `cshield <command> --help`                 | `v0.1`      |
| [🔩] *Technical*                                                                 |             |
| **Masked input**: one `*` per character, accents included, Ctrl+C cancels. A password is never typed in the command itself | `v0.1` |
| **Scriptable**: answers can come from a redirected input, every command returns `0` on success and `1` on error | `v0.1` |
| **Default answers**: Enter alone answers the capital letter of `[Y/n]` / `[y/N]` | `v0.2` |
| **Accents** in vault names, entries and passwords                                | `v0.1`      |
| **Portable**: configuration, vaults and logs live next to the executable         | `v0.1`      |
| **UNSTABLE CLI with no dependency**: C11 and the system only, with [CSON](https://github.com/BetaTetras/CSON) (JSON) and [AES-256-GCM](https://github.com/BetaTetras/AES-256-GCM) (encryption) as submodules | `v0.1` |
| **Linux and Windows**, for both versions                                         | `v0.1`      |
| **184 automatic tests** (`tests/test.c`), the same for STABLE and UNSTABLE       | `v0.5`      |
| **Windows installer** (`v0.3`) and **Linux archive** with `install.sh` (`v0.4`), no administrator rights needed | `v0.4` |
| **Optimized and hardened build** (`-O3`, LTO, stack protector, `_FORTIFY_SOURCE`, PIE and RELRO on Linux), no warning with strict options | `v0.2` |

</details>

## 🧩 | Usage
### The app:
On the first launch, create a vault and choose its master password. Your applications are then on the left, their IDs in the middle and the details on the right. The password stays hidden, and one click copies it:

<p align="center"><img src="docs/images/app.png" width="800" alt="The CShield app with a demo vault: applications, IDs and details in three columns"></p>

The rest is done with the mouse, or with the shortcuts:

| **Shortcut**       | **What it does**               |
|--------------------|--------------------------------|
| `Ctrl+N`           | New entry                      |
| `Ctrl+F`           | Search                         |
| `Ctrl+Shift+C`     | Copy the password              |
| `Ctrl+L`           | Lock the vault                 |
| `Ctrl+,`           | Preferences                    |
| `Ctrl+Q`           | Quit                           |

### The command line:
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

With many entries, tags find the right ones quickly. For example, `cshield shw --tags gaming`:

<p align="center"><img src="docs/images/terminal.png" width="800" alt="cshield shw --tags gaming: a table with the 9 entries that have this tag"></p>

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
| `backups` / `restore`             | List the backups of a vault / bring one back                  |
| `gen` / `generate`                | Generate a password                                           |
| `config`                          | Change the configuration                                      |
| `log`                             | Read the action log or the error log                          |
| `--info`, `--version`, `--help`   | Show the configuration, the version, the help                 |

### The files:
The first launch creates everything next to the executable. The app and the CLI use the same files:

| **Path**                | **Content**                                                            |
|-------------------------|------------------------------------------------------------------------|
| `.config/conf.json`     | The configuration (`cshield --info` to see it)                        |
| `vaults/<name>.cshield` | The encrypted vaults                                                   |
| `vaults/.backups/<name>/` | The backups of a vault, one file per day (`2026-12-30.cshield`)      |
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
| `--backups`           | `5`                    | Backups kept for each vault (0 to 100, 0 = off)   |
| `--length`            | `20`                   | Length of the generated passwords                 |
| `--uppercase`, `--lowercase`, `--digits`, `--symbols` | `true` | Character sets of the generator |

Example: `cshield config --length 32 --symbols false`

## ⚙️ | Build
### Requirements:
- *Linux* (Debian / Ubuntu)
  ```sh
  sudo apt install git gcc make
  sudo apt install libssl-dev                                                          # STABLE
  sudo apt install pkg-config libgtk-4-dev libadwaita-1-dev libglib2.0-dev-bin         # the app
  ```
- *Windows* - [MSYS2](https://www.msys2.org/): in the **MSYS2 UCRT64** terminal
  ```sh
  pacman -S git make mingw-w64-ucrt-x86_64-gcc
  pacman -S mingw-w64-ucrt-x86_64-openssl                                              # STABLE
  pacman -S mingw-w64-ucrt-x86_64-pkgconf mingw-w64-ucrt-x86_64-gtk4 mingw-w64-ucrt-x86_64-libadwaita   # the app
  ```

### Build:
```sh
git clone --recursive https://github.com/BetaTetras/CShield.git
cd CShield/STABLE            # or CShield/UNSTABLE
make                         # the CLI: cshield (cshield.exe on Windows)
make -f gui.mk               # the app: cshield-gui (cshield-gui.exe on Windows)
make clean                   # removes what make built
make -f gui.mk clean-gui     # removes what gui.mk created
```

Already cloned without `--recursive`? If `UNSTABLE/include/CSON` or `UNSTABLE/include/AES-256-GCM` is empty:
```sh
git submodule update --init
```

### Tests:
```sh
make test       # on Linux (with AddressSanitizer) or on Windows (MSYS2 UCRT64)
```
The tests build CShield in a temporary folder and run the real commands there: only their own program, `tests/test`, is created in the project. A test specific to the other system shows `(skip)`.

### Create the files to publish:
```sh
make -f gui.mk dist              # Windows: dist/CShield-STABLE-0.5-WINDOWS.exe
bash packaging/linux/dist.sh     # Linux: dist/CShield-STABLE-0.5-LINUX.tar.gz
```
Everything is explained (in French) in [packaging/windows/README.md](STABLE/packaging/windows/README.md).

## ⚠️ | Good to know
- **There is no way to recover a lost master password**: the vault is then lost.
- **Keep a copy of your vaults somewhere else**: just copy the `.cshield` files. The automatic backups are on the same disk: they do not help if it breaks.
- **`decrypt` writes your passwords in clear** in a JSON file: delete it once done, or re-encrypt it with `encrypt ... -e`.
- **CLI**: the master password is asked for every command, and a password is shown with `--show` (no clipboard copy). The app keeps the vault open and can copy.
- **Windows**: vault names are limited to the characters of the Windows code page (Windows-1252).
- **Emojis** are not supported.
- **Below about 45 columns**, the tables are wider than the terminal.
- **Memory**: the whole vault is decrypted in memory while a command runs, or as long as it is open in the app.

## 💡 | Remarks
**CShield** is a project made to learn and improve in C (pointers, memory, encryption, command line, graphical interface), as part of my computer science studies. Neither version has been audited by experts: use STABLE for everyday use, and always keep a copy of your vaults.

Found a bug? Open an [issue](https://github.com/BetaTetras/CShield/issues) with `log/error.log`. It holds no password, but it can show vault names and paths: read it before sending it.

## 📜 | License

This project is open source under the **MIT** license ([LICENSE](LICENSE)) – You can use, modify and share CShield freely, including in other projects, as long as you keep the copyright notice and the license text (credit to BetaTetras). CShield comes with no warranty.

STABLE uses [OpenSSL](https://github.com/openssl/openssl) (Apache 2.0) and [yyjson](https://github.com/ibireme/yyjson) (MIT), and the app uses [GTK](https://gtk.org) and [libadwaita](https://gnome.pages.gitlab.gnome.org/libadwaita/) (LGPL). The Windows installer contains the licenses of everything it installs, in the `licenses` folder.
