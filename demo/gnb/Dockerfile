# The ocudu gNB for the demo, built from ocudu's repository at a pinned commit,
# with only what the demo uses: the gnb application and its ZMQ RF driver.
ARG OS_VERSION=26.04
FROM ubuntu:${OS_VERSION} AS build

ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends \
        cmake make gcc g++ pkg-config git ca-certificates \
        libfftw3-dev libmbedtls-dev libsctp-dev libyaml-cpp-dev libzmq3-dev \
    && rm -rf /var/lib/apt/lists/*

# The commit rust-ue is tested against. ocudu's release_26_04 rejects this
# cell's random access settings; later releases renamed config keys.
ARG OCUDU_REF=3e52188e5d164d6b37cf60e864ee59395c137710
RUN git init -q /src && cd /src \
    && git fetch -q --depth 1 https://github.com/ocudu/ocudu.git "$OCUDU_REF" \
    && git checkout -q FETCH_HEAD

# MARCH: ocudu's default is "native", which ties the image to the build
# machine's CPU; x86-64-v3 (AVX2) runs on most x86 machines of the last decade.
ARG MARCH=x86-64-v3
ARG NUM_JOBS=""
RUN cmake -S /src -B /build -DCMAKE_BUILD_TYPE=Release -DBUILD_TESTING=OFF -DMARCH="$MARCH" \
        -DENABLE_WERROR=OFF -DENABLE_ZEROMQ=ON -DENABLE_UHD=OFF -DENABLE_DPDK=OFF \
    && cmake --build /build --target gnb -j "${NUM_JOBS:-$(nproc)}" \
    && install -m 755 /build/apps/gnb/gnb /usr/local/bin/gnb

FROM ubuntu:${OS_VERSION}
ENV DEBIAN_FRONTEND=noninteractive
# The -dev packages bring the exact runtime libraries the binary links.
RUN apt-get update && apt-get install -y --no-install-recommends \
        libfftw3-dev libmbedtls-dev libsctp-dev libyaml-cpp-dev libzmq3-dev \
    && rm -rf /var/lib/apt/lists/*
COPY --from=build /usr/local/bin/gnb /usr/local/bin/gnb
ENTRYPOINT ["gnb"]
