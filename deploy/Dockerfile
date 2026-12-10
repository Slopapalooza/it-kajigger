# Build the web UI, then the server (which embeds it), then ship a minimal image.
# Build from the repository root: docker build -f deploy/Dockerfile -t it-kajigger .
# The updater image (docs/self-update.md) comes from the same file: docker build -f deploy/Dockerfile --target updater .
#
# Release builds pass VERSION (such as 1.4.0) and RELEASE_KEY (the base64 Ed25519 public key release manifests are
# signed with); a build without them is version "dev" and never offers or installs updates.

FROM node:24-alpine AS web
WORKDIR /src/web
COPY web/package.json web/package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY web/ ./
# vite.config.ts writes the build to ../server/web/dist
RUN mkdir -p /src/server/web && npm run build

FROM golang:1.26-alpine AS server
ARG VERSION=dev
ARG COMMIT=
ARG RELEASE_KEY=
WORKDIR /src/server
COPY server/go.mod server/go.sum ./
RUN go mod download
COPY server/ ./
COPY --from=web /src/server/web/dist ./web/dist
RUN CGO_ENABLED=0 go build -trimpath \
      -ldflags="-s -w -X kajigger/internal/version.Version=${VERSION} -X kajigger/internal/version.Commit=${COMMIT} -X kajigger/internal/version.ReleaseKey=${RELEASE_KEY}" \
      -o /out/kajigger ./cmd/kajigger \
 && mkdir -p /out/update /out/data

# The updater service: the same program, next to the Docker CLI and the Compose plugin. It is the only container
# with the Docker socket; see deploy/docker-compose.yml.
FROM docker:27-cli AS updater
COPY --from=server /out/kajigger /usr/local/bin/kajigger
ENTRYPOINT ["/usr/local/bin/kajigger", "updater"]

FROM gcr.io/distroless/static-debian12:nonroot
WORKDIR /app
COPY --from=server /out/kajigger /app/kajigger
# The data folder and the folder shared with the updater, owned by the nonroot user so that new volumes start out
# writable by the server (a volume mounted on a folder that does not exist in the image belongs to root).
COPY --from=server --chown=65532:65532 /out/data /data
COPY --from=server --chown=65532:65532 /out/update /update
# The Windows builds that go with this version (deploy/bundle: filled by the release workflow, only a README in a
# source build). The server registers them when it starts.
COPY deploy/bundle/ /app/bundle/
ENV KAJIGGER_LISTEN=:8080 KAJIGGER_DATA_DIR=/data KAJIGGER_UPDATE_DIR=/update KAJIGGER_BUNDLE_DIR=/app/bundle
VOLUME /data
EXPOSE 8080 8443
USER nonroot
ENTRYPOINT ["/app/kajigger"]
