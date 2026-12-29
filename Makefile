.PHONY: check build test release-check staticcheck-path

# Single version source of truth: repository-root VERSION (mirrored by internal/version.Version).
# VERSION is read and validated inside each recipe shell only: parsing it at make
# parse time would (a) emit stderr noise when the file is missing and (b) let
# `cat` fold a newline into a space, smuggling extra -X flags into -ldflags.

# staticcheck resolution order: $PATH, then $(go env GOBIN), then the first $(go env GOPATH) entry's bin/.
# Override explicitly with `make check STATICCHECK=/path/to/staticcheck`.
STATICCHECK ?= $(shell command -v staticcheck 2>/dev/null || { b="$$(go env GOBIN 2>/dev/null)"; p="$$(go env GOPATH 2>/dev/null)"; if [ -n "$$b" ] && [ -x "$$b/staticcheck" ]; then echo "$$b/staticcheck"; else echo "$${p%%:*}/bin/staticcheck"; fi; })

check:
	@test -x "$(STATICCHECK)" || { \
		echo "staticcheck not found in PATH, GOBIN, or GOPATH/bin (resolved: '$(STATICCHECK)'; install: go install honnef.co/go/tools/cmd/staticcheck@2026.1)" >&2; \
		exit 1; \
	}
	@unformatted="$$(gofmt -l .)" || exit $$?; \
	if [ -n "$$unformatted" ]; then \
		echo "Files not gofmt-formatted:" >&2; \
		echo "$$unformatted" >&2; \
		exit 1; \
	fi
	go vet ./...
	CGO_ENABLED=0 go build -o /dev/null ./cmd/engram
	go test -race -count=1 ./...
	"$(STATICCHECK)" ./...

staticcheck-path:
	@echo "$(STATICCHECK)"

build:
	@test -f VERSION || { \
		echo "make build: FAIL: VERSION file is missing at repository root" >&2; exit 1; \
	}; \
	v="$$(head -n1 VERSION)" || exit $$?; \
	if ! printf '%s\n' "$$v" | grep -Eq '^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$$'; then \
		echo "make build: FAIL: VERSION first line '$$v' is not a valid SemVer X.Y.Z (no leading zeros, no missing patch segment, no prerelease suffixes)" >&2; exit 1; \
	fi; \
	printf '%s\n' "$$v" | cmp -s - VERSION || { \
		echo "make build: FAIL: VERSION must contain exactly one SemVer line ending with a single LF newline (no CR, no extra lines or trailing text)" >&2; exit 1; \
	}; \
	mkdir -p dist; \
	CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X github.com/dorokuma/engram/internal/version.Version=$$v" -o dist/engram ./cmd/engram

release-check:
	bash scripts/release-check.sh

test:
	go test -race -count=1 ./...
