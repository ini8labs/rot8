# Rot8 agent container: rot8 plus cbomkit-theia. Images are read straight from their registries,
# so no Docker socket is needed.
#   docker run --rm -e ROT8_URL=... -e ROT8_KEY=... -v "$PWD:/scan:ro" ghcr.io/ini8labs/rot8 scan --repos /scan
FROM rust:1-trixie AS build
WORKDIR /src
COPY . .
RUN cargo build --release --locked

FROM golang:1.26-trixie AS theia
RUN GOTOOLCHAIN=auto go install github.com/cbomkit/cbomkit-theia@latest

FROM debian:trixie-slim
LABEL org.opencontainers.image.source="https://github.com/ini8labs/rot8" \
      org.opencontainers.image.description="Rot8: find every RSA and elliptic-curve lock, then rotate it. By INI8 Labs." \
      org.opencontainers.image.licenses="Apache-2.0"
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates && rm -rf /var/lib/apt/lists/* \
 && useradd --uid 10001 --create-home rot8
COPY --from=build /src/target/release/rot8 /usr/local/bin/rot8
COPY --from=theia /go/bin/cbomkit-theia /usr/local/bin/cbomkit-theia
USER 10001
WORKDIR /home/rot8
ENTRYPOINT ["rot8"]
CMD ["--help"]
