# Build stage
FROM --platform=$BUILDPLATFORM golang:1.27-alpine AS builder

# Build arguments for version information and target platform
ARG TARGETOS=linux
ARG TARGETARCH=amd64
ARG VERSION=""
ARG GIT_HASH=""
ARG BRANCH=""

WORKDIR /build

# Copy go.mod and go.sum first for better layer caching
COPY go.mod go.sum ./
RUN go mod download

# Copy source code
COPY . .

# Build the binary with version information
# -s -w strips debug symbols for a smaller binary
RUN CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} go build -trimpath \
    -ldflags="-s -w -X main.Version=${VERSION} -X main.GitHash=${GIT_HASH} -X main.Branch=${BRANCH}" \
    -o rbldnsd .

# Final stage - Chainguard static: zero known CVEs, rebuilt nightly,
# non-root by default (UID 65532), no shell, no package manager.
FROM cgr.dev/chainguard/static:latest

# Copy binary from builder
COPY --from=builder /build/rbldnsd /usr/local/bin/rbldnsd

# Create volumes
VOLUME ["/data", "/config"]

# Default port for DNS
EXPOSE 53/udp

# Default config path (read directly by rbldnsd when -c is not provided)
ENV CONFIG_PATH=/config/rbldnsd.yaml

# Use the binary directly
ENTRYPOINT ["/usr/local/bin/rbldnsd"]
