# syntax=docker/dockerfile:1.7
# Lightweight multi-stage image for fusion-control (single static Go binary).
#
# Build default alpine target (includes ca-certificates & wget for Compose healthchecks):
#   docker build -t fusionsync/fusion-control:local .
# Build minimal zero-shell distroless target (recommended for Kubernetes production):
#   docker build --target distroless -t fusionsync/fusion-control:distroless .

# -----------------------------------------------------------------------------
# Stage 1: Static Go build (Go 1.23, CGO_ENABLED=0)
# -----------------------------------------------------------------------------
FROM golang:1.23-alpine AS go-builder

WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY migrations ./migrations
COPY cmd ./cmd
COPY pkg ./pkg
COPY internal ./internal

ARG TARGETOS=linux
ARG TARGETARCH=amd64

RUN CGO_ENABLED=0 GOOS="${TARGETOS}" GOARCH="${TARGETARCH}" \
    go build -trimpath -ldflags="-s -w" -o /out/fusion-control ./cmd/fusion-control

# -----------------------------------------------------------------------------
# Stage 2a: Ultra-minimal distroless target (--target distroless)
# -----------------------------------------------------------------------------
FROM gcr.io/distroless/static-debian12:nonroot AS distroless

COPY --from=go-builder /out/fusion-control /usr/local/bin/fusion-control

USER 65532:65532
EXPOSE 8080

ENTRYPOINT ["/usr/local/bin/fusion-control"]

# -----------------------------------------------------------------------------
# Stage 2b: Minimal Alpine non-root target (default)
# -----------------------------------------------------------------------------
FROM alpine:3.21 AS runtime

RUN apk add --no-cache ca-certificates tzdata && \
    addgroup -g 1000 fusion && \
    adduser -D -u 1000 -G fusion fusion && \
    find / -xdev -perm /6000 -type f -exec chmod a-s {} +

COPY --from=go-builder /out/fusion-control /usr/local/bin/fusion-control
RUN chmod 0555 /usr/local/bin/fusion-control

USER 1000:1000
EXPOSE 8080

ENTRYPOINT ["/usr/local/bin/fusion-control"]
