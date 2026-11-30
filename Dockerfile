# syntax=docker/dockerfile:1

FROM rust:1-slim-bookworm AS builder

WORKDIR /src

# Cache dependency compilation separately from source changes.
COPY Cargo.toml Cargo.lock ./
RUN mkdir -p src \
    && echo "pub fn _placeholder() {}" > src/lib.rs \
    && echo "fn main() {}" > src/main.rs \
    && cargo build --release --locked \
    && rm -rf src

COPY src ./src
RUN find src -type f -name '*.rs' -exec touch {} + \
    && cargo build --release --locked --bin pigcode-relay

FROM debian:bookworm-slim AS runtime

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --system pigcode \
    && useradd --system --gid pigcode --home-dir /var/lib/pigcode-relay --create-home --shell /usr/sbin/nologin pigcode

COPY --from=builder /src/target/release/pigcode-relay /usr/local/bin/pigcode-relay

ENV PIGCODE_RELAY_LISTEN=0.0.0.0:18765 \
    PIGCODE_RELAY_STATUS_FILE=/var/lib/pigcode-relay/status.json \
    RUST_LOG=pigcode_relay=info,warn

EXPOSE 18765
VOLUME ["/var/lib/pigcode-relay"]

USER pigcode

ENTRYPOINT ["/usr/local/bin/pigcode-relay"]
