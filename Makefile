# Copyright (c) 2026 anonysec
# SPDX-License-Identifier: MIT

.PHONY: setup test check check-bash check-shell check-installer check-version lint format verify clean

setup:
	go mod download

test:
	go test ./...

# Every shell file in the tree, found rather than listed: a list drifts and a
# file that escaped the check is a file nobody checked.
SHELL_FILES = find . -name '*.sh' -not -path './.git/*' -not -path './.slim/*' -not -path './data/*'

check: check-bash check-shell check-installer

# With `-exec … \;` find ignores the exit status, and `bash -n a b` reads only a.
# So: one bash per file, and the failure is passed on through `-exec … +`.
check-bash:
	@$(SHELL_FILES) -exec sh -c 'rc=0; for f; do bash -n "$$f" || rc=1; done; exit $$rc' sh {} +
	@echo "bash syntax OK"

# The operator CLI's shell helpers. One part needs root and is skipped without.
check-shell:
	@bash scripts/test-shell.sh

# Fresh-install and existing-install paths, end to end, with the release
# fixture instead of the network.
check-installer:
	@bash scripts/test-installer-go.sh

lint: check-bash
	@out="$$(gofmt -l .)"; if [ -n "$$out" ]; then echo "gofmt: not formatted:"; echo "$$out"; exit 1; fi
	go vet ./...

format:
	gofmt -w .

check-version:
	@v=$$(grep -m1 'var Version' internal/version/version.go | cut -d'"' -f2); \
	bv=$$(printf "%s" "$$v" | sed "s/-/--/g"); \
	grep -q "VERSION=\"$$v\"" internal/assets/ovnode.sh || { echo "ovnode.sh version mismatch ($$v)"; exit 1; }; \
	grep -q "badge/version-$$bv-blue" README.md || { echo "README badge mismatch ($$v)"; exit 1; }; \
	echo "version parity OK: $$v"

verify: lint check-version
	go run ./cmd/ovnode version
	@echo "Version parity: binary reports above"

clean:
	rm -f ovnode
	rm -rf out
