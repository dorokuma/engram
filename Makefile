.PHONY: check build test

check:
	@test -x "$$(go env GOPATH)/bin/staticcheck" || { \
		echo "staticcheck not found at $$(go env GOPATH)/bin/staticcheck (install: go install honnef.co/go/tools/cmd/staticcheck@2026.1)" >&2; \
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
	"$$(go env GOPATH)/bin/staticcheck" ./...

build:
	@mkdir -p dist
	CGO_ENABLED=0 go build -trimpath -o dist/engram ./cmd/engram

test:
	go test -race -count=1 ./...
