.PHONY: check build test staticcheck-path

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
	@mkdir -p dist
	CGO_ENABLED=0 go build -trimpath -o dist/engram ./cmd/engram

test:
	go test -race -count=1 ./...
