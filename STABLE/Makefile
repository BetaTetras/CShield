# Makefile CShield (STABLE) : CLI avec yyjson + OpenSSL
# Utilisation : make | make run | make test | make clean

CC      = gcc
CFLAGS  = -std=c11 -Iinclude/yyJSON -Iinclude/OpenSSL -Iinclude/common
LDLIBS  = -lcrypto

# Optimisation : -O3 et -flto (le compilateur optimise tous les fichiers ensemble à l'édition de liens).
# Environ 6 % plus rapide que -O2 sur PBKDF2 (là où passe presque tout le temps).
# -flto-partition=one : un seul bloc à optimiser (sinon gcc avertit qu'il ne peut pas les faire en parallèle sous Windows).
OPT     = -O3 -flto -flto-partition=one

# Avertissements : -Wall -Wextra pour tout. Les autres seulement pour le code de CShield (cli.c et bt_*.c) :
# yyjson et ce qui l'entoure (include/yyJSON, include/OpenSSL) sont compilés sans.
WARN    = -Wall -Wextra
WARN_CS = -Wpedantic -Wshadow -Wconversion -Wformat=2 -Wstrict-prototypes -Wmissing-prototypes \
          -Wnull-dereference -Wcast-qual

# Durcissement : arrête le programme si un tableau local déborde (stack-protector), vérifie memcpy, sprintf...
# pendant l'exécution (FORTIFY_SOURCE). -U d'abord : certaines distributions le définissent déjà.
HARDEN  = -fstack-protector-strong -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=2
LDFLAGS =

# Sous Windows (MSYS2), bt_pwdgen.c a besoin de bcrypt pour BCryptGenRandom
ifeq ($(OS),Windows_NT)
    LDLIBS += -lbcrypt
    EXE     = .exe
else
    # Linux : programme chargé à une adresse aléatoire (PIE) et tables d'adresses en lecture seule (RELRO)
    HARDEN  += -fPIE
    LDFLAGS += -pie -Wl,-z,relro,-z,now
endif

BUILD = build
CLI   = cshield$(EXE)

# Les fichiers include/common/bt_<nom>.c : pour en ajouter un, mettre son nom ici
COMMON  = string memory conf vault backup input password pwdgen log api printf box help
# Un header modifié recompile tout ce qui peut l'inclure
HEADERS = $(wildcard include/common/*.h) include/yyJSON/bt_yyJSON_usage.h

LIB_OBJ = $(BUILD)/yyjson.o $(BUILD)/bt_yyJSON_usage.o $(BUILD)/bt_OpenSSL_usage.o $(COMMON:%=$(BUILD)/bt_%.o)
CLI_OBJ = $(BUILD)/cli.o

# Compilation d'un fichier : du code de CShield (avec WARN_CS) ou d'une bibliothèque (sans)
COMPILE_CS  = $(CC) $(CFLAGS) $(OPT) $(WARN) $(WARN_CS) $(HARDEN) -c $< -o $@
COMPILE_LIB = $(CC) $(CFLAGS) $(OPT) $(WARN) $(HARDEN) -c $< -o $@

all: $(CLI)

# OPT et HARDEN aussi à l'édition de liens : -flto y fait l'optimisation, -fstack-protector y ajoute sa bibliothèque
$(CLI): $(CLI_OBJ) $(LIB_OBJ)
	$(CC) $(OPT) $(HARDEN) $(LDFLAGS) $^ -o $@ $(LDLIBS)

$(BUILD)/cli.o: src/CLI/cli.c include/OpenSSL/bt_OpenSSL_usage.h $(HEADERS) | $(BUILD)
	$(COMPILE_CS)

$(BUILD)/yyjson.o: include/yyJSON/yyjson.c include/yyJSON/yyjson.h | $(BUILD)
	$(COMPILE_LIB)

$(BUILD)/bt_yyJSON_usage.o: include/yyJSON/bt_yyJSON_usage.c include/yyJSON/bt_yyJSON_usage.h include/yyJSON/yyjson.h | $(BUILD)
	$(COMPILE_LIB)

$(BUILD)/bt_OpenSSL_usage.o: include/OpenSSL/bt_OpenSSL_usage.c include/OpenSSL/bt_OpenSSL_usage.h | $(BUILD)
	$(COMPILE_LIB)

$(BUILD)/bt_%.o: include/common/bt_%.c $(HEADERS) | $(BUILD)
	$(COMPILE_CS)

$(BUILD):
	mkdir -p $(BUILD)

run: $(CLI)
	./$(CLI)

# Tous les tests de CShield (CLI et couche de session du GUI). MAKEFLAGS vidé : les tests lancent leur propre make.
test:
	$(CC) -o tests/test$(EXE) tests/test.c
	MAKEFLAGS= ./tests/test$(EXE)

clean:
	rm -rf $(BUILD) $(CLI)

.PHONY: all run test clean
