# SPDX-FileCopyrightText: Copyright (C) 2026 Tern Labs
# SPDX-License-Identifier: AGPL-3.0-only
#
# Everything builds in Docker (no Rust on the hosts).

REV := $(shell git rev-parse --short=12 HEAD 2>/dev/null || echo unknown)$(shell git diff --quiet HEAD 2>/dev/null || echo -dirty)
# RUE_CPU: rustc CPU flags, AVX2 + FMA unless given (`make image RUE_CPU=` = portable)
RUE_CPU ?= -C target-feature=+avx2,+fma
BUILD := docker build --progress=plain -f docker/Dockerfile --build-arg RUE_REV=$(REV) --build-arg "RUE_CPU=$(RUE_CPU)"

.PHONY: check image
check:
	$(BUILD) --target test -t rust-ue-test .

image:
	$(BUILD) -t rust-ue:latest -t rust-ue:$(REV) .
	@echo "rust-ue:$(REV)"
