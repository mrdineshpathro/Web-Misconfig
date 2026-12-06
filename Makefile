# ============================================================================
#  WebMisconfigurationScanner - build file for the compiled modules
#  by mrdineshpathro (https://github.com/mrdineshpathro)
#
#  "make" compiles everything it can and skips the rest with a warning, so a
#  partial toolchain never blocks the scan (Python falls back gracefully).
#
#  Targets:
#     make            build every available module
#     make all        same as `make`
#     make c cpp go rust asm      build one module
#     make check      verify the built binaries answer with valid JSON
#     make test       run the offline test suite (tests/)
#     make lint       quick syntax checks for the script modules
#     make clean      remove build/ artefacts (keeps the sources)
#     make distclean  also remove reports/, scan_results.db and logs/
#     make dist       create a release tarball
#     make logo       regenerate the SVG logo assets
# ============================================================================

SHELL      := /bin/bash
BUILD      := build
MODULES    := modules

CC         ?= gcc
CXX        ?= g++
CFLAGS     ?= -O2 -Wall -Wextra -Werror
CXXFLAGS   ?= -O2 -Wall -Wextra -Werror -std=c++17
LDFLAGS    ?=
# OpenSSL is optional for the C++ module: it is detected automatically.
OPENSSL_LIBS := $(shell pkg-config --silent --libs openssl 2>/dev/null || echo "-lssl -lcrypto")
GO         ?= go
RUSTC      ?= rustc
CARGO      ?= cargo
NASM       ?= nasm
LD         ?= ld

PYTHON     ?= python3

GREEN := \033[38;5;48m
CYAN  := \033[38;5;51m
YELL  := \033[38;5;221m
DIM   := \033[2m
OFF   := \033[0m

.PHONY: all c cpp go rust asm portcheck timing pathfinder tlscheck banner \
        check test lint clean distclean dist logo help catalogue schemas \
        example-report

# Friendly aliases so `make timing` / `make tlscheck` work like the module names.
portcheck: c
timing: cpp
pathfinder: go
tlscheck: rust
banner: asm
.DEFAULT_GOAL := all

$(BUILD):
	@mkdir -p $(BUILD)

# Friendly "toolchain missing" guard: prints a hint and leaves the target
# successful so `make all` keeps going (the scanner tolerates the absence).
define need
	@command -v $(1) >/dev/null 2>&1 || { \
		printf '$(YELL)[skip]$(OFF) %-10s %s not found - install: %s\n' "$(2)" "$(1)" "$(3)"; exit 0; }
endef

# --------------------------------------------------------------------- C
c: | $(BUILD)
	@if ! command -v $(CC) >/dev/null 2>&1; then \
		printf '$(YELL)[skip]$(OFF) %-10s gcc not found - install: build-essential\n' portcheck; \
	else \
		printf '$(CYAN)[build]$(OFF) %-10s modules/portcheck/portcheck.c\n' portcheck; \
		$(CC) $(CFLAGS) -o $(BUILD)/portcheck $(MODULES)/portcheck/portcheck.c && \
		printf '$(GREEN)[ ok  ]$(OFF) %s\n' "$(BUILD)/portcheck"; \
	fi

# ------------------------------------------------------------------- C++
cpp: | $(BUILD)
	@if ! command -v $(CXX) >/dev/null 2>&1; then \
		printf '$(YELL)[skip]$(OFF) %-10s g++ not found - install: build-essential\n' timing; \
	elif printf '#include <openssl/ssl.h>\n' | $(CXX) -E -x c++ - >/dev/null 2>&1; then \
		$(CXX) $(CXXFLAGS) -o $(BUILD)/timing $(MODULES)/timing/timing.cpp $(OPENSSL_LIBS) && \
		printf '$(GREEN)[ ok  ]$(OFF) %s (OpenSSL enabled)\n' "$(BUILD)/timing"; \
	else \
		printf '$(YELL)[note]$(OFF) libssl-dev missing: building without TLS timing\n'; \
		$(CXX) $(CXXFLAGS) -o $(BUILD)/timing $(MODULES)/timing/timing.cpp && \
		printf '$(GREEN)[ ok  ]$(OFF) %s (TCP-only)\n' "$(BUILD)/timing"; \
	fi

# -------------------------------------------------------------------- Go
go: | $(BUILD)
	@if ! command -v $(GO) >/dev/null 2>&1; then \
		printf '$(YELL)[skip]$(OFF) %-10s go not found - install: golang-go\n' pathfinder; \
	else \
		printf '$(CYAN)[build]$(OFF) %-10s modules/pathfinder/pathfinder.go\n' pathfinder; \
		GOCACHE=$${GOCACHE:-$$HOME/.cache/go-build} $(GO) build -trimpath \
			-ldflags "-s -w" -o $(BUILD)/pathfinder ./$(MODULES)/pathfinder/pathfinder.go && \
		printf '$(GREEN)[ ok  ]$(OFF) %s\n' "$(BUILD)/pathfinder"; \
	fi

# ------------------------------------------------------------------ Rust
rust: | $(BUILD)
	@if command -v $(CARGO) >/dev/null 2>&1; then \
		printf '$(CYAN)[build]$(OFF) %-10s cargo build --release\n' tlscheck; \
		cd $(MODULES)/tlscheck && $(CARGO) build --quiet --release && \
		mkdir -p ../../$(BUILD) && cp -f target/release/tlscheck ../../$(BUILD)/tlscheck && \
		printf '$(GREEN)[ ok  ]$(OFF) %s\n' "$(BUILD)/tlscheck"; \
	elif command -v $(RUSTC) >/dev/null 2>&1; then \
		printf '$(CYAN)[build]$(OFF) %-10s rustc -O\n' tlscheck; \
		$(RUSTC) -O -o $(BUILD)/tlscheck $(MODULES)/tlscheck/tlscheck.rs && \
		printf '$(GREEN)[ ok  ]$(OFF) %s\n' "$(BUILD)/tlscheck"; \
	else \
		printf '$(YELL)[skip]$(OFF) %-10s rustc/cargo not found - install: rustc cargo\n' tlscheck; \
	fi

# ------------------------------------------------------------------ NASM
asm: | $(BUILD)
	@if ! command -v $(NASM) >/dev/null 2>&1; then \
		printf '$(YELL)[skip]$(OFF) %-10s nasm not found - install: nasm\n' banner; \
		printf '$(DIM)       fallback: modules/banner/banner.sh prints the same banner$(OFF)\n'; \
	else \
		printf '$(CYAN)[build]$(OFF) %-10s modules/banner/banner.asm\n' banner; \
		$(NASM) -f elf64 -o $(BUILD)/banner.o $(MODULES)/banner/banner.asm && \
		$(LD) -o $(BUILD)/banner $(BUILD)/banner.o && \
		printf '$(GREEN)[ ok  ]$(OFF) %s (%s bytes)\n' "$(BUILD)/banner" "$$(stat -c%s $(BUILD)/banner)"; \
	fi

# ------------------------------------------------------------------ all
all:
	@printf '\n  WebMisconfigurationScanner - building native modules\n'
	@printf '  $(DIM)compilers that are missing are skipped; the scanner still runs$(OFF)\n\n'
	@$(MAKE) --no-print-directory c
	@$(MAKE) --no-print-directory cpp
	@$(MAKE) --no-print-directory go
	@$(MAKE) --no-print-directory rust
	@$(MAKE) --no-print-directory asm
	@printf '\n  Done. Run the scanner:\n'
	@printf '    $(GREEN)python3 main.py -u https://example.com --i-have-permission$(OFF)\n\n'
	@$(PYTHON) main.py --list-modules 2>/dev/null || true

# ---------------------------------------------------------------- tests
check: all
	@printf '\n  Verifying that every built module answers with JSON\n'
	@./tests/check_modules.sh

test:
	@$(PYTHON) -m unittest discover -s tests -p 'test_*.py' -v

# v2: regenerate the check catalogue and the JSON schemas (generated files).
catalogue:
	@$(PYTHON) tools/build_catalogue.py
	@$(PYTHON) tools/build_catalogue.py --check

schemas:
	@$(PYTHON) -c "from wmscore import schemas; print(schemas.write_all('schemas'))"

# v2: rebuild docs/example-report.* from the bundled mock server.
example-report: all
	@$(PYTHON) tools/build_example_report.py

lint:
	@printf '$(CYAN)[lint]$(OFF) python\n'
	@$(PYTHON) -m compileall -q main.py wmscore tests && echo "  python ok"
	@printf '$(CYAN)[lint]$(OFF) perl\n'
	@command -v perl >/dev/null && perl -c modules/robots/robots_parser.pl || echo "  perl not installed"
	@printf '$(CYAN)[lint]$(OFF) node\n'
	@command -v node >/dev/null && node --check modules/jscheck/jscheck.js && echo "  node ok" || echo "  node not installed"
	@printf '$(CYAN)[lint]$(OFF) ruby\n'
	@command -v ruby >/dev/null && ruby -c modules/cors/cors_check.rb || echo "  ruby not installed"
	@printf '$(CYAN)[lint]$(OFF) php\n'
	@command -v php >/dev/null && php -l modules/php/phpcheck.php || echo "  php not installed"
	@printf '$(CYAN)[lint]$(OFF) shell\n'
	@command -v shellcheck >/dev/null && shellcheck -S warning install.sh modules/banner/banner.sh tests/*.sh || echo "  shellcheck not installed"

logo:
	@$(PYTHON) -m wmscore.logo
	@ls -l logo/*.svg

# ---------------------------------------------------------------- clean
clean:
	@rm -rf $(BUILD) $(MODULES)/tlscheck/target
	@find . -name '__pycache__' -type d -prune -exec rm -rf {} + 2>/dev/null || true
	@printf '$(GREEN)[clean]$(OFF) build artefacts removed\n'

distclean: clean
	@rm -rf reports logs scan_results.db docs/screenshots/*.tmp
	@printf '$(GREEN)[clean]$(OFF) reports, database and logs removed\n'

dist: clean
	@mkdir -p dist
	@VERSION=$$($(PYTHON) -c "import wmscore;print(wmscore.__version__)"); \
	ARCH=$$(uname -m); \
	TARBALL=dist/web-misconfig-scanner-v$$VERSION.tar.gz; \
	tar --exclude='./dist' --exclude='./.git' --exclude='./build' \
	    --exclude='./node_modules' -czf $$TARBALL . ; \
	printf '$(GREEN)[dist]$(OFF) %s\n' "$$TARBALL"

help:
	@sed -n '3,20p' Makefile | sed 's/^#  \{0,1\}//'
