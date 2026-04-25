# syntax=docker/dockerfile:1
#
# Minimal multi-arch build for the Qwick headscale fork.
# Builds the headscale binary from source and produces a slim runtime image
# with just sqlite + CA certs available at /usr/local/bin/headscale.

FROM golang:1.25.5-bookworm AS build
WORKDIR /src

# Cache deps first so source changes don't blow the layer cache.
COPY go.mod go.sum ./
RUN --mount=type=cache,target=/go/pkg/mod \
    --mount=type=cache,target=/root/.cache/go-build \
    go mod download

COPY . .

ARG VERSION=qwick-fork
RUN --mount=type=cache,target=/go/pkg/mod \
    --mount=type=cache,target=/root/.cache/go-build \
    CGO_ENABLED=0 GOFLAGS="-trimpath" \
    go build \
      -ldflags="-s -w -X github.com/juanfont/headscale/cmd/headscale/cli.Version=${VERSION}" \
      -o /out/headscale ./cmd/headscale

FROM debian:bookworm-slim AS runtime
RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates sqlite3 \
 && rm -rf /var/lib/apt/lists/*

COPY --from=build /out/headscale /usr/local/bin/headscale

# Same expected paths as upstream so compose overrides are drop-in.
RUN mkdir -p /etc/headscale /var/lib/headscale
VOLUME ["/var/lib/headscale"]
EXPOSE 8080 9090

ENTRYPOINT ["/usr/local/bin/headscale"]
CMD ["serve"]
