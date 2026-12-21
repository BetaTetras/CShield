# GUI de CShield (GTK 4 + libadwaita). Reprend le Makefile de la CLI : même cœur (LIB_OBJ), mêmes options.
# Depuis UNSTABLE :
#   make -f gui.mk              compile le GUI : cshield-gui (Linux) ou cshield-gui.exe (Windows, terminal MSYS2 UCRT64)
#   make -f gui.mk run-gui      compile puis lance le GUI
#   make -f gui.mk test-gui     tests de la couche de session (src/GUI/gui_session.c) + relecture par la CLI
#   make -f gui.mk dist         Windows : dossier dist/CShield prêt pour l'installateur (voir packaging/windows/README.md)
#   make -f gui.mk clean-gui    supprime ce que ce fichier a créé
# Dépendances : Linux  -> libgtk-4-dev libadwaita-1-dev (Debian/Ubuntu)
#               MSYS2  -> pacman -S mingw-w64-ucrt-x86_64-gtk4 mingw-w64-ucrt-x86_64-libadwaita mingw-w64-ucrt-x86_64-pkgconf

include Makefile
.DEFAULT_GOAL := gui

# Sous Windows, ce fichier a besoin des outils Unix de MSYS2 (mkdir -p, bash, ldd, cygpath) :
# depuis PowerShell ou cmd, make passerait les commandes à cmd.exe, qui ne les comprend pas.
ifeq ($(OS),Windows_NT)
    ifneq ($(MSYSTEM),UCRT64)
        $(error Lance "make -f gui.mk" depuis le terminal MSYS2 UCRT64, pas depuis PowerShell ni cmd)
    endif
endif

GUI_DIR  = src/GUI
GUI_RES  = $(GUI_DIR)/resources
GUI_SRC  = gui_main gui_vault_view gui_dialogs gui_manage gui_settings gui_clipboard gui_clipboard_win32 gui_session gui_crash
GUI_OBJ  = $(GUI_SRC:%=$(BUILD)/gui/%.o) $(BUILD)/gui/gui_resources.o

GTK_PKGS   = gtk4 libadwaita-1
GTK_CFLAGS = $(shell pkg-config --cflags $(GTK_PKGS))
GTK_LIBS   = $(shell pkg-config --libs $(GTK_PKGS))

# Pas "CShield.exe" : Windows ne distingue pas les majuscules, ce serait le même fichier que la CLI (cshield.exe)
GUI = cshield-gui$(EXE)

ifeq ($(OS),Windows_NT)
    GUI_LDFLAGS = -mwindows                 # pas de console derrière la fenêtre
    GUI_OBJ    += $(BUILD)/gui/cshield_rc.o # icône de l'exe, manifeste (Windows 10/11), version
else
    GUI_LDFLAGS =
endif

# gnu11 : les en-têtes de GLib utilisent des extensions de GCC. Les en-têtes de GTK passent en -isystem (pas d'avertissements dedans).
GUI_CFLAGS = -std=gnu11 -Iinclude/CSON -Iinclude/AES-256-GCM -Iinclude/common -I$(GUI_DIR) \
             $(patsubst -I%,-isystem %,$(GTK_CFLAGS))
GUI_WARN   = -Wall -Wextra -Wshadow -Wformat=2 -Wno-unused-parameter -Wno-missing-field-initializers

gui: $(GUI)

$(GUI): $(GUI_OBJ) $(LIB_OBJ)
	$(CC) $(OPT) $(HARDEN) $(LDFLAGS) $(GUI_LDFLAGS) $^ -o $@ $(GTK_LIBS) $(LDLIBS)

# gui_session.c n'utilise pas GTK : il garde les avertissements stricts du cœur
$(BUILD)/gui/gui_session.o: $(GUI_DIR)/gui_session.c $(GUI_DIR)/gui_session.h $(HEADERS) | $(BUILD)/gui
	$(CC) $(CFLAGS) $(OPT) $(WARN) $(WARN_CS) $(HARDEN) -c $< -o $@

$(BUILD)/gui/gui_clipboard_win32.o: $(GUI_DIR)/gui_clipboard_win32.c $(GUI_DIR)/gui_clipboard.h | $(BUILD)/gui
	$(CC) $(CFLAGS) $(OPT) $(WARN) $(HARDEN) -c $< -o $@

$(BUILD)/gui/%.o: $(GUI_DIR)/%.c $(wildcard $(GUI_DIR)/*.h) $(HEADERS) | $(BUILD)/gui
	$(CC) $(GUI_CFLAGS) $(OPT) $(GUI_WARN) $(HARDEN) -c $< -o $@

# Style et icône compilés dans l'exécutable
$(BUILD)/gui/gui_resources.c: $(GUI_RES)/cshield.gresource.xml $(GUI_RES)/style.css $(GUI_RES)/splashes.txt $(GUI_RES)/icons/scalable/apps/me.tetras.CShield.svg | $(BUILD)/gui
	glib-compile-resources --sourcedir=$(GUI_RES) --generate-source --target=$@ $<

$(BUILD)/gui/gui_resources.o: $(BUILD)/gui/gui_resources.c
	$(CC) $(GUI_CFLAGS) $(OPT) $(HARDEN) -c $< -o $@

$(BUILD)/gui/cshield_rc.o: $(GUI_RES)/cshield.rc $(GUI_RES)/cshield.ico $(GUI_RES)/cshield.manifest | $(BUILD)/gui
	windres $< -O coff -o $@

$(BUILD)/gui:
	mkdir -p $(BUILD)/gui

run-gui: $(GUI)
	./$(GUI)

test-gui:
	bash tests/gui_session_test.sh

dist: $(GUI) $(CLI)
	bash packaging/windows/dist.sh

clean-gui:
	rm -rf $(BUILD)/gui $(GUI) dist

.PHONY: gui run-gui test-gui dist clean-gui
