GO ?= go
CLANG ?= clang
CC ?= cc
PREFIX ?= /usr/local
DESTDIR ?=
BUILD := build

.PHONY: all test test-packet test-linux install

all: $(BUILD)/terrabpf $(BUILD)/terrabpf.bpf.o

$(BUILD):
	mkdir -p $@

GO_SOURCES := $(shell find cmd internal -name '*.go' -type f)

$(BUILD)/terrabpf: go.mod $(GO_SOURCES) | $(BUILD)
	CGO_ENABLED=0 $(GO) build -trimpath -o $@ ./cmd/terrabpf

$(BUILD)/terrabpf.bpf.o: bpf/terrabpf.bpf.c bpf/abi.h bpf/filter.h bpf/evaluate.h | $(BUILD)
	$(CLANG) -target bpfel -O2 -g -Wall -Wextra -Werror -c $< -o $@

$(BUILD)/packet-test: tests/packet_test.c bpf/abi.h bpf/filter.h bpf/evaluate.h | $(BUILD)
	$(CC) -std=c11 -O2 -Wall -Wextra -Werror $< -o $@

test-packet: $(BUILD)/packet-test
	$(BUILD)/packet-test

test: test-packet
	$(GO) vet ./...
	$(GO) test ./...

test-linux: all
	bash tests/linux.sh

install: all
	install -D -m 0755 $(BUILD)/terrabpf "$(DESTDIR)$(PREFIX)/bin/terrabpf"
	install -D -m 0644 $(BUILD)/terrabpf.bpf.o "$(DESTDIR)$(PREFIX)/lib/terrabpf/terrabpf.bpf.o"
