# syntax=docker/dockerfile:1

# ---- 1. build: a static (musl) binary, cross-compiled on the build machine for each platform (no slow emulation) ----
FROM --platform=$BUILDPLATFORM ghcr.io/rust-cross/rust-musl-cross:x86_64-musl AS build-amd64
FROM --platform=$BUILDPLATFORM ghcr.io/rust-cross/rust-musl-cross:aarch64-musl AS build-arm64
FROM build-${TARGETARCH} AS build
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY src ./src
COPY web ./web
# one cache per architecture: amd64 and arm64 are built at the same time and must not unpack crates into the same folder
ARG TARGETARCH
RUN --mount=type=cache,id=cargo-registry-${TARGETARCH},target=/root/.cargo/registry \
    cargo build --release --locked --target "$RUST_MUSL_CROSS_TARGET" \
 && cp "target/$RUST_MUSL_CROSS_TARGET/release/backupator" /backupator

# ---- 2. rclone, for Proton Drive (beta): the official image, pinned by digest (dependabot proposes updates) ----
FROM rclone/rclone:1.76.1@sha256:62dae32d3bf7a5d665b6bdb184ae8a154f94a4ef3481de0172d9f25768166134 AS rclone

# ---- 3. runtime: the binary, rclone, time zones, nothing else ----
FROM alpine:3.25

ARG APP_VERSION=dev
ENV DATA_DIR=/data \
    PORT=8080 \
    TZ=UTC \
    APP_VERSION=$APP_VERSION

RUN apk add --no-cache tzdata && mkdir -p /data /sources /restore
COPY --from=build /backupator /usr/local/bin/backupator
COPY --from=rclone /usr/local/bin/rclone /usr/local/bin/rclone

# /data holds the settings, the keys and the local cache. Mount a NAS folder here.
VOLUME ["/data"]
EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD wget -qO- "http://127.0.0.1:${PORT}/healthz" >/dev/null || exit 1

# Runs as root inside the container by default: a backup must be able to read every file, and a restore to give
# files back their owner and permissions. Set PUID/PGID to run as another user.
ENTRYPOINT ["backupator"]
CMD ["serve"]
