# syntax=docker/dockerfile:1.7

FROM rust:1.100-bookworm@sha256:ade39a710ef85f3506cffcfec3e8a24ba090badef1dff2fb798f71d878833fea AS builder

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        build-essential \
        clang \
        cmake \
        g++ \
        libboost-dev \
        libclang-dev \
        libzmq3-dev \
        pkg-config \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /workspace
COPY . .

RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/cargo-target,id=bitcoin-rs-cargo-target-ade39a710ef85f \
    CARGO_TARGET_DIR=/cargo-target cargo build --locked --release -p bitcoin-rs \
    --no-default-features --features kernel \
    && cp /cargo-target/release/bitcoin-rs /bitcoin-rs

FROM debian:bookworm-slim@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e AS runtime

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        ca-certificates \
        curl \
        libgcc-s1 \
        libstdc++6 \
        libzmq5 \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --gid 10001 bitcoin-rs \
    && useradd --uid 10001 --gid bitcoin-rs --no-create-home bitcoin-rs \
    && install -d -o bitcoin-rs -g bitcoin-rs /data

COPY --from=builder /bitcoin-rs /usr/local/bin/bitcoin-rs

# The image's engine selection lives at the config-file layer, below
# environment and CLI in the documented precedence
# (defaults -> file -> environment -> CLI): bare `docker run` keeps the
# historical kernel behavior, while `BITCOIN_RS_VALIDATION_ENGINE=native`
# or a config file mounted over this one still override it without touching
# CMD. A CLI override (`--validation-engine`) replaces CMD wholesale under
# docker semantics — `docker run IMAGE args` runs `bitcoin-rs args` — so
# going that route means repeating the whole argument list
# (`--config --data-dir --p2p-listen` included).
RUN install -d -o bitcoin-rs -g bitcoin-rs /etc/bitcoin-rs \
    && printf 'validation_engine = "kernel"\n' > /etc/bitcoin-rs/default.toml \
    && chown bitcoin-rs:bitcoin-rs /etc/bitcoin-rs/default.toml

# RPC stays loopback-only unless an operator supplies credentials and
# explicitly changes BITCOIN_RS_RPC_BIND. P2P remains network-accessible.
USER bitcoin-rs
VOLUME ["/data"]
EXPOSE 8332 8333

ENTRYPOINT ["bitcoin-rs"]
CMD ["--config", "/etc/bitcoin-rs/default.toml", "--data-dir", "/data", "--p2p-listen", "0.0.0.0:8333"]
