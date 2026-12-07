# SPDX-FileCopyrightText: Copyright (C) 2026 Tern Labs
# SPDX-License-Identifier: AGPL-3.0-only
#
# rust-ue builds here: no Rust on the host needed. Distro rustc + cargo,
# the system libzmq.
#
#   build    the release binaries
#   test     `make check`: fmt, clippy, tests, licence + clean-room checks
#   runtime  the binaries + libzmq5 (`make image`)

ARG OS_VERSION=26.04
FROM ubuntu:$OS_VERSION AS build
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends \
        cargo rustc rustfmt rust-clippy libzmq3-dev ca-certificates python3 \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /src
COPY Cargo.toml Cargo.lock rustfmt.toml ./
COPY src src
COPY tests tests
ARG RUE_REV=unknown
ENV RUE_REV=$RUE_REV
# CPU features for the whole crate. AVX2 + FMA by default: the LDPC and PDSCH
# loops vectorise 8 wide instead of 4, with no `unsafe`. A binary built this
# way stops with an illegal instruction on a CPU without AVX2; for one, build
# with `make image RUE_CPU=` (portable, x86-64 baseline). The test stage
# inherits it, so `make check` tests the same code the image runs.
ARG RUE_CPU="-C target-feature=+avx2,+fma"
ENV RUSTFLAGS=$RUE_CPU
RUN cargo build --release --locked

FROM build AS test
COPY scripts scripts
RUN cargo fmt --check \
    && cargo clippy --release --locked --all-targets -- -D warnings \
    && cargo test --release --locked \
    && python3 scripts/licence_check.py \
    && sh scripts/cleanroom_check.sh

FROM ubuntu:$OS_VERSION
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends libzmq5 iproute2 \
    && rm -rf /var/lib/apt/lists/*
COPY --from=build /src/target/release/rue-capture /src/target/release/rue-replay \
     /src/target/release/rue-cellsearch /src/target/release/rue-sib1 /src/target/release/rue-sniff \
     /src/target/release/rue-bler /usr/local/bin/
ARG RUE_REV=unknown
ARG RUE_CPU="-C target-feature=+avx2,+fma"
LABEL org.opencontainers.image.revision=$RUE_REV org.opencontainers.image.vendor="Tern Labs" rue.cpu="$RUE_CPU"
ENTRYPOINT ["/usr/local/bin/rue-capture"]
