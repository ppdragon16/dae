#
#  SPDX-License-Identifier: AGPL-3.0-only
#  Copyright (c) 2022-2025, daeuniverse Organization <dae@v2raya.org>
#

# The development version of clang is distributed as the 'clang' binary,
# while stable/released versions have a version number attached.
# Pin the default clang to a stable version.
CLANG ?= clang
STRIP ?= llvm-strip
CFLAGS := -O2 -Wall -Werror $(CFLAGS)
GOAMD64 ?= v2
TARGET ?= bpfel,bpfeb
OUTPUT ?= dae
MAX_MATCH_SET_LEN ?= 1024
CFLAGS := -DMAX_MATCH_SET_LEN=$(MAX_MATCH_SET_LEN) $(CFLAGS)
NOSTRIP ?= n
STRIP_PATH := $(shell command -v $(STRIP) 2>/dev/null)
BUILD_TAGS_FILE := .build_tags
ifeq ($(strip $(NOSTRIP)),y)
	STRIP_FLAG := -no-strip
else ifeq ($(wildcard $(STRIP_PATH)),)
	STRIP_FLAG := -no-strip
else
	STRIP_FLAG := -strip=$(STRIP_PATH)
endif

GOARCH ?= $(shell go env GOARCH)

# Do NOT remove the line below. This line is for CI.
#export GOMODCACHE=$(PWD)/go-mod

# Get version from .git.
date=$(shell git log -1 --format="%cd" --date=short | sed s/-//g)
count=$(shell git rev-list --count HEAD)
commit=$(shell git rev-parse --short HEAD)
ifeq ($(wildcard .git/.),)
	VERSION ?= next-ppdn-0.nogit
else
	VERSION ?= next-ppdn-$(date).r$(count).$(commit)
endif

# Version / build-time ldflags (always present).
VERSION_LDFLAGS := -X github.com/daeuniverse/dae/cmd.Version=$(VERSION) -X github.com/daeuniverse/dae/common/consts.MaxMatchSetLen_=$(MAX_MATCH_SET_LEN)

# By default strip the Go symbol table + DWARF and trim source paths for a
# smaller, reproducible binary. With NOSTRIP=y keep both so `go tool pprof`
# can annotate profiles with source file/line info (e.g. `pprof -list`).
ifeq ($(strip $(NOSTRIP)),y)
	TRIM_PATH_FLAG :=
	GO_LDFLAGS := $(VERSION_LDFLAGS)
else
	TRIM_PATH_FLAG := -trimpath
	GO_LDFLAGS := -s -w $(VERSION_LDFLAGS)
endif

BUILD_ARGS := $(TRIM_PATH_FLAG) -pgo=auto -ldflags "$(GO_LDFLAGS)" $(BUILD_ARGS)

.PHONY: clean-ebpf ebpf ebpf-verify ebpf-test dae submodule submodules check-ui

## Begin Dae Build
dae: export GOOS=linux
dae: export GOEXPERIMENT=newinliner,runtimefreegc,simd,arenas,loopvar
ifndef CGO_ENABLED
dae: export CGO_ENABLED=0
endif
dae: ebpf
	@echo $(CFLAGS)
	GOAMD64=$(GOAMD64) go build -tags=$(shell cat $(BUILD_TAGS_FILE)) -o $(OUTPUT) $(BUILD_ARGS) .
## End Dae Build

## Begin Git Submodules
.gitmodules.d.mk: .gitmodules
	@set -e && \
	submodules=$$(grep '\[submodule "' .gitmodules | cut -d'"' -f2 | tr '\n' ' ' | tr ' \n' '\n') && \
	echo "submodule_paths=$${submodules}" > $@

-include .gitmodules.d.mk

$(submodule_paths): .gitmodules.d.mk
	git submodule update --init --recursive -- $@ && \
	touch $@

submodule submodules: $(submodule_paths)
	@if [ -z "$(submodule_paths)" ]; then \
		rm -f .gitmodules.d.mk; \
		echo "Failed to generate submodules list. Please try again."; \
		exit 1; \
	fi
## End Git Submodules

## Begin Ebpf
clean-ebpf:
	@rm -f control/bpf_bpf*.go && \
		rm -f control/bpf_bpf*.o
	@rm -f trace/bpf_bpf*.go && \
		rm -f trace/bpf_bpf*.o
	@rm -f control/kern/tests/bpftest_bpf*.go && \
		rm -f control/kern/tests/bpftest_bpf*.o
fmt:
	go fmt ./...

# Static dashboard under ui/ (plain HTML/JS, no build step). The checks need Node
# and Python 3 but no packages: dictionary/theme/variable audits plus behaviour
# tests that run the page scripts against small stubs.
check-ui:
	@sh ui/tests/run.sh

BPF_VERIFY_TEST_REGEX := ^(TestIsEpermErrRejectsVerifierError|TestBpfLinux612To74VerifierInvariants|TestRoutingEpochDoubleBufferMapSpecs|TestRetireGraceMapSpec|TestTcpSocketBindingSpec|TestFragVerdictMapSpec|TestLiveLoadAllBpfPrograms|TestLiveRetireGraceBarrier|TestLiveFragVerdictMap|TestSkPidMapVerifierAndSocketRoundTrip|TestLiveTcpSocketBindingMap|TestLiveTCXAttachAndQuery)$$
BPF_TEST_RUNNER ?=

# $BPF_CLANG is used in go:generate invocations.
ebpf: export BPF_CLANG := $(CLANG)
ebpf: export BPF_STRIP_FLAG := $(STRIP_FLAG)
ebpf: export BPF_CFLAGS := $(CFLAGS)
ebpf: export BPF_TARGET := $(TARGET)
ebpf: export BPF_TRACE_TARGET := $(GOARCH)
ebpf: submodule clean-ebpf
	@unset GOOS && \
    unset GOARCH && \
    unset GOARM && \
    echo $(STRIP_FLAG) && \
    go generate ./control/control.go && \
    { go generate ./trace/trace.go && echo trace > $(BUILD_TAGS_FILE) || echo > $(BUILD_TAGS_FILE); }

ebpf-lint:
	./scripts/checkpatch.pl --no-tree --strict --no-summary --show-types --color=always control/kern/tproxy.c --ignore COMMIT_COMMENT_SYMBOL,NOT_UNIFIED_DIFF,COMMIT_LOG_LONG_LINE,LONG_LINE_COMMENT,VOLATILE,ASSIGN_IN_IF,PREFER_DEFINED_ATTRIBUTE_MACRO,CAMELCASE,LEADING_SPACE,OPEN_ENDED_LINE,SPACING,BLOCK_COMMENT_STYLE

ebpf-verify:
	@set -e; \
	go test -c -o ./control.test ./control; \
	trap 'rm -f ./control.test' EXIT; \
	$(BPF_TEST_RUNNER) ./control.test -test.v -test.run '$(BPF_VERIFY_TEST_REGEX)'

ebpf-test: export BPF_CLANG := $(CLANG)
ebpf-test: export BPF_STRIP_FLAG := $(STRIP_FLAG)
ebpf-test: export BPF_CFLAGS := $(CFLAGS)
ebpf-test: export BPF_TARGET := $(TARGET)
ebpf-test: export BPF_TRACE_TARGET := $(GOARCH)
ebpf-test: submodule clean-ebpf
	@set -e; \
	unset GOOS GOARCH GOARM; \
	echo $(STRIP_FLAG); \
	go generate ./control/kern/tests/bpf_test.go; \
	go test -c -o ./bpftest.test ./control/kern/tests; \
	trap 'rm -f ./bpftest.test' EXIT; \
	$(BPF_TEST_RUNNER) ./bpftest.test -test.v

## End Ebpf

# Out of scope: generated code (config_dist, pkg/geodata) and
# control/kern/tests, whose test binary needs the eBPF *test* objects that
# `make ebpf` does not build.
#
# Everything else, control and trace included, needs the bpf2go types
# (bpfObjects and friends) that `make ebpf` produces and that are gitignored:
# run that first, as the lint workflow does, or go vet and staticcheck will
# report "undefined: bpfObjects" instead of lint findings.
LINT_GO_PKGS := $(shell go list ./... 2>/dev/null | grep -vE 'control/kern/tests|config_dist|pkg/geodata')
STATICCHECK_VERSION := 2026.2.2

# Go lint gate: gofmt, go vet and staticcheck (see staticcheck.conf for the
# deliberate exclusions). Out of scope: generated code (config_dist,
# pkg/geodata) and control/kern/tests, whose test binary needs the eBPF
# objects from `make ebpf`.
lint-go:
	@files="$$(gofmt -l .)"; if [ -n "$$files" ]; then echo "gofmt needed on:"; echo "$$files"; exit 1; fi
	go vet $(LINT_GO_PKGS)
	go run honnef.co/go/tools/cmd/staticcheck@$(STATICCHECK_VERSION) $(LINT_GO_PKGS)
