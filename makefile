# Compile la CLI et la GUI de STABLE et UNSTABLE (terminal MSYS2 UCRT64)
#   make           compile ce qui a changé
#   make rebuild   recompile tout à neuf
#   make test      lance les tests des deux versions

all:
	$(MAKE) -C STABLE -f gui.mk gui all
	$(MAKE) -C UNSTABLE -f gui.mk gui all

rebuild:
	$(MAKE) -C STABLE clean
	$(MAKE) -C UNSTABLE clean
	$(MAKE) all

test:
	$(MAKE) -C STABLE test
	$(MAKE) -C UNSTABLE test

.PHONY: all rebuild test