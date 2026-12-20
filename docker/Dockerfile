# =============================================================================
# Build Stage - Compile Go binary
# =============================================================================
FROM casjaysdev/go:latest AS builder

# Install git and bash (git: required for go mod download; bash: for build scripts)
RUN apk upgrade --no-cache && apk add --no-cache git bash

ARG TARGETARCH
ARG VERSION
# BUILD_EPOCH is the single embedded time source; BuildDate is derived from it at process start
ARG BUILD_EPOCH
ARG COMMIT_ID
# Optional: set via --build-arg OFFICIAL_SITE=... (empty by default)
ARG OFFICIAL_SITE

WORKDIR /app

# Copy go.mod first for layer caching
COPY go.mod go.sum ./
COPY third_party/libsql-client-go/go.mod third_party/libsql-client-go/go.sum ./third_party/libsql-client-go/
RUN go mod download

# Copy source and build
COPY . .
RUN if [ -z "$VERSION" ]; then VERSION="$(git rev-parse --short=7 HEAD 2>/dev/null || echo devel)"; fi && \
    CGO_ENABLED=0 GOOS=linux GOARCH=${TARGETARCH} GOFLAGS=-buildvcs=false go build \
    -trimpath \
    -ldflags "-s -w -X 'github.com/apimgr/qurvynex/src/common/version.Version=${VERSION}' -X 'github.com/apimgr/qurvynex/src/common/version.CommitID=${COMMIT_ID}' -X 'github.com/apimgr/qurvynex/src/common/version.BuildEpoch=${BUILD_EPOCH}' -X 'github.com/apimgr/qurvynex/src/common/version.OfficialSite=${OFFICIAL_SITE}'" \
    -o /app/binary/qurvynex ./src

# =============================================================================
# Runtime Stage - Minimal Alpine image
# =============================================================================
FROM alpine:latest

# ARGs for build-time values (set by docker build --build-arg)
# BUILD_DATE is passed here only because org.opencontainers.image.created
# annotations are set from this value at build time
ARG BUILD_DATE
ARG BUILD_EPOCH
ARG COMMIT_ID
ARG LICENSE=MIT

# No LABEL blocks — all image metadata is applied as OCI annotations at build time.

# Install required packages
# NOTE: Tor binary installed but NOT configured here - binary handles all Tor setup (see PART 31)
RUN apk upgrade --no-cache && apk add --no-cache \
    git \
    curl \
    bash \
    tini \
    shadow \
    tor \
    i2pd \
    tzdata \
    ca-certificates

# NO directory creation - binary handles ALL setup based on env vars
# This allows users to override CONFIG_DIR, DATA_DIR, etc.
# Docker volume mounts auto-create mount points

# Copy binary from builder stage (multi-stage build)
COPY --from=builder /app/binary/qurvynex /usr/local/bin/qurvynex

# Copy BUILD-TIME overlay (entrypoint.sh) from docker/rootfs/ into image
# Note: This is docker/rootfs/ (build context), NOT runtime ./volumes/ mounts
COPY docker/rootfs/ /

# Copy Dockerfile to image (for reference and backup)
COPY docker/Dockerfile /root/Dockerfile

# Make all binaries/scripts in /usr/local/bin executable (755)
RUN chmod 755 /usr/local/bin/*

# Set environment
# Note: Tor available (binary installed) but server binary controls Tor startup (see PART 31)
# DATABASE_DIR: SQLite location (binary auto-detects container, but explicit is clearer)
# MODE is never baked into the image — binary defaults to production; compose sets MODE explicitly
ENV TZ=America/New_York \
    DATABASE_DIR=/data/db/sqlite

# Expose internal port (always 80)
EXPOSE 80

# Stop signal for graceful shutdown
STOPSIGNAL SIGRTMIN+3

# Health check (long start period for services that need initialization)
HEALTHCHECK --start-period=10m --interval=5m --timeout=15s --retries=3 \
    CMD /usr/local/bin/qurvynex --status || exit 1

# Use tini as init with signal propagation
# -p SIGTERM: propagate SIGTERM to child processes
ENTRYPOINT [ "tini", "-p", "SIGTERM", "--", "/usr/local/bin/entrypoint.sh" ]
