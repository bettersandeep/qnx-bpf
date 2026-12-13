# Targets:
#   all       compile every *.bpf.c to *.bpf.o (needs a clang with the BPF backend)
#   fallback  check every *.bpf.c with the host compiler (no BPF backend, no objects)
#   clean     remove the *.bpf.o files

# Apple clang has no BPF backend, so also look for the Homebrew LLVM.
ifndef CLANG
CLANG := $(shell for candidate in clang /opt/homebrew/opt/llvm/bin/clang /usr/local/opt/llvm/bin/clang; do \
	if "$$candidate" --print-targets 2>/dev/null | grep -qw bpf; then echo "$$candidate"; break; fi; done)
endif

BPF_CFLAGS := -O2 -target bpf -I../include -I.
SOURCES := $(wildcard *.bpf.c)
OBJECTS := $(SOURCES:.bpf.c=.bpf.o)

.PHONY: all fallback clean

all: $(OBJECTS)

%.bpf.o: %.bpf.c qnxbpf_helpers.h
	@test -n "$(CLANG)" || { \
		echo "error: no clang with the BPF backend (macOS: brew install llvm)" >&2; \
		echo "       'make fallback' checks the sources with the host compiler" >&2; \
		exit 1; }
	$(CLANG) $(BPF_CFLAGS) -c $< -o $@

fallback:
	$(CC) -std=c11 -Wall -Wextra -I../include -I. -fsyntax-only $(SOURCES)
	@echo "Host syntax check passed. No .bpf.o files were built."

clean:
	rm -f $(OBJECTS)
