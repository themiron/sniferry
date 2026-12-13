GO ?= go
GOFMT ?= gofmt
GOLANGCI_LINT ?= golangci-lint
GOFILES := $(wildcard *.go)
PREFIX ?= /usr/local
BINDIR ?= $(PREFIX)/bin

.PHONY: build install test race vet fmt fmt-check lint lint-fix check clean vendor clean-vendor

build: sniferry

sniferry: $(filter-out %_test.go,$(GOFILES)) go.mod go.sum Makefile $(wildcard vendor/modules.txt)
	CGO_ENABLED=0 $(GO) build -trimpath -buildvcs=false -o $@ .

install: build
	install -d "$(DESTDIR)$(BINDIR)"
	install -m 0755 sniferry "$(DESTDIR)$(BINDIR)/sniferry"

test:
	$(GO) test ./...

race:
	$(GO) test -race ./...

vet:
	$(GO) vet ./...

fmt:
	$(GOFMT) -w $(GOFILES)

fmt-check:
	@files="$$($(GOFMT) -l $(GOFILES))" || exit 1; \
	if [ -n "$$files" ]; then \
		printf 'Run make fmt to format:\n%s\n' "$$files"; \
		exit 1; \
	fi

lint:
	$(GOLANGCI_LINT) run ./...

lint-fix:
	$(GOLANGCI_LINT) run --fix ./...

check: fmt-check build vet lint race
	./sniferry --check -c config.example.yaml

clean:
	rm -f sniferry

vendor:
	$(GO) mod vendor

clean-vendor:
	rm -rf vendor
