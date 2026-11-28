# Makefile CShield (UNSTABLE) : CLI avec CSON + AES-256-GCM
# Utilisation : make | make run | make clean

CC      = gcc
CFLAGS  = -std=c11 -Wall -Wextra -O2 -Iinclude/CSON -Iinclude/AES-256-GCM -Iinclude/common
LDLIBS  =

# Sous Windows (MSYS2), AES.c a besoin de bcrypt pour BCryptGenRandom
ifeq ($(OS),Windows_NT)
    LDLIBS += -lbcrypt
    EXE     = .exe
endif

BUILD = build
CLI   = cshield$(EXE)

# Les fichiers include/common/bt_<nom>.c : pour en ajouter un, mettre son nom ici
COMMON  = string memory conf vault input pwdgen log api printf
# Un header modifié recompile tout ce qui peut l'inclure
HEADERS = $(wildcard include/common/*.h) include/CSON/cson.h

LIB_OBJ = $(BUILD)/cson.o $(BUILD)/AES.o $(COMMON:%=$(BUILD)/bt_%.o)
CLI_OBJ = $(BUILD)/cli.o

all: $(CLI)

$(CLI): $(CLI_OBJ) $(LIB_OBJ)
	$(CC) $^ -o $@ $(LDLIBS)

$(BUILD)/cli.o: src/CLI/cli.c include/AES-256-GCM/AES.h $(HEADERS) | $(BUILD)
	$(CC) $(CFLAGS) -c $< -o $@

$(BUILD)/cson.o: include/CSON/cson.c include/CSON/cson.h | $(BUILD)
	$(CC) $(CFLAGS) -c $< -o $@

$(BUILD)/AES.o: include/AES-256-GCM/AES.c include/AES-256-GCM/AES.h | $(BUILD)
	$(CC) $(CFLAGS) -c $< -o $@

$(BUILD)/bt_%.o: include/common/bt_%.c $(HEADERS) | $(BUILD)
	$(CC) $(CFLAGS) -c $< -o $@

$(BUILD):
	mkdir -p $(BUILD)

run: $(CLI)
	./$(CLI)

clean:
	rm -rf $(BUILD) $(CLI)

.PHONY: all run clean
