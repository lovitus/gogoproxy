GO ?= go
BUILD_TAGS ?= with_gvisor

.PHONY: build test race vet clean

build:
	$(GO) build -tags=$(BUILD_TAGS) -trimpath -o proxy .

test:
	$(GO) test -tags=$(BUILD_TAGS) ./...

race:
	$(GO) test -race -tags=$(BUILD_TAGS) ./...

vet:
	$(GO) vet -tags=$(BUILD_TAGS) ./...

clean:
	rm -f proxy
