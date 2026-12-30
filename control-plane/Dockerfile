FROM rust:1.100-slim-trixie AS builder
WORKDIR /build
COPY Cargo.toml Cargo.lock ./
COPY src ./src
COPY migrations ./migrations
COPY openapi.yaml ./openapi.yaml
RUN cargo build --locked --release

FROM debian:trixie-slim
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates curl nftables cryptsetup-bin e2fsprogs mount \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --system --uid 2000 --create-home starmail \
    && install -d -o starmail -g starmail -m 0700 /var/lib/starmail/backups /var/lib/starmail-edge /var/lib/starmail-host
COPY THIRD_PARTY_NOTICES.md /usr/share/doc/starmail/THIRD_PARTY_NOTICES.md
COPY --from=builder /build/target/release/starmail-control-plane /usr/local/bin/starmail-control-plane
COPY --from=builder /build/target/release/starmail-edge /usr/local/bin/starmail-edge
COPY --from=builder /build/target/release/starmail-docker-proxy /usr/local/bin/starmail-docker-proxy
COPY --from=builder /build/target/release/starmail-netguard /usr/local/bin/starmail-netguard
COPY --from=builder /build/target/release/starmail-cellcrypt /usr/local/bin/starmail-cellcrypt
USER starmail
EXPOSE 8088 2525
ENTRYPOINT ["/usr/local/bin/starmail-control-plane"]

