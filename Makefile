# SPDX-License-Identifier: Apache-2.0
# Copyright 2014 Peter Lemenkov <lemenkov@gmail.com>

all: test

test:
	go test -v ./...

clean:
	go clean -testcache

.PHONY: all test clean
