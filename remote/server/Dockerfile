# ITKJ Remote rendezvous and relay servers.
#
# A patched build of RustDesk Server (https://github.com/rustdesk/rustdesk-server, AGPL-3.0):
# the upstream source at a pinned commit, plus the patches in ./patches. See README.md.
#
#   docker build -t itkj-remote-server:local .
#   docker build -t itkj-remote-server:local --build-arg RUN_TESTS=1 .    (also runs the unit tests)
#
# Works with the classic builder and with BuildKit. The image is built locally and is not
# meant to be pushed to a registry.

# Pinned by digest (taken on 2026-11-28), so a tag that is moved to another image does not change
# what is built. To update, pull the new tag, check it, and put its digest here.
ARG RUST_IMAGE=rust:1.100-alpine@sha256:8d0e82abfdf9a38071e07cabc5afba4ddbe077631a80e4e742a760c38beadc33
ARG RUNTIME_IMAGE=alpine:3.24@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf

FROM ${RUST_IMAGE} AS build

RUN apk add --no-cache git musl-dev make gcc g++ perl pkgconfig cmake linux-headers \
        openssl-dev openssl-libs-static

# The upstream source this build starts from. To move to a newer upstream commit, change it
# here and refresh the patches as README.md describes.
ARG UPSTREAM_REPO=https://github.com/rustdesk/rustdesk-server
ARG UPSTREAM_COMMIT=680b60395ecf99a76f74a1d934e453bb6e5e0aa2

WORKDIR /src
RUN git init -q . \
 && git remote add origin "$UPSTREAM_REPO" \
 && git fetch -q --depth 1 origin "$UPSTREAM_COMMIT" \
 && git checkout -q FETCH_HEAD \
 && test "$(git rev-parse HEAD)" = "$UPSTREAM_COMMIT" \
 && git submodule update -q --init --recursive --depth 1 \
 && git submodule status

COPY patches/ /patches/
RUN git -c user.name=itkj-build -c user.email=itkj-build@localhost am /patches/*.patch \
 && git log --oneline -n 8

# Dependencies come from Cargo.lock as the patches leave it (patch 0007 moves reqwest and rustls forward).
RUN cargo build --locked --release --bin hbbs --bin hbbr --bin itkj-probe

ARG RUN_TESTS=0
RUN if [ "$RUN_TESTS" = "1" ]; then cargo test --locked; fi

# What a recipient of the image needs to rebuild it: where the source is and what was changed.
RUN mkdir -p /out/doc/patches \
 && cp target/release/hbbs target/release/hbbr target/release/itkj-probe /out/ \
 && cp LICENSE /out/doc/LICENSE \
 && cp /patches/*.patch /out/doc/patches/ \
 && printf '%s\n' \
      'ITKJ Remote rendezvous and relay servers' \
      '' \
      'This is a modified build of RustDesk Server (hbbs and hbbr), copyright Purslane Ltd. and the' \
      'RustDesk contributors, licensed under the GNU Affero General Public License v3.0 (see LICENSE).' \
      '' \
      "Source: $UPSTREAM_REPO at commit $UPSTREAM_COMMIT," \
      'with the patches in ./patches applied in order (git am).' \
      > /out/doc/SOURCE

FROM ${RUNTIME_IMAGE}

ARG UPSTREAM_REPO=https://github.com/rustdesk/rustdesk-server
ARG UPSTREAM_COMMIT=680b60395ecf99a76f74a1d934e453bb6e5e0aa2
LABEL org.opencontainers.image.title="ITKJ Remote rendezvous and relay servers" \
      org.opencontainers.image.description="hbbs and hbbr from RustDesk Server, patched to require IT-Kajigger session tokens" \
      org.opencontainers.image.licenses="AGPL-3.0-only" \
      com.it-kajigger.remote.upstream="${UPSTREAM_REPO}@${UPSTREAM_COMMIT}"

# CA certificates for an https ITKJ_SERVER_URL. The binaries are static.
RUN apk add --no-cache ca-certificates \
 && mkdir -p /data && chown 1000:1000 /data

COPY --from=build /out/hbbs /out/hbbr /out/itkj-probe /usr/local/bin/
COPY --from=build /out/doc/ /usr/share/doc/itkj-remote-server/

# hbbs keeps its key pair (id_ed25519, id_ed25519.pub) and its database in the working directory.
WORKDIR /data
USER 1000:1000

# 21115 NAT test and online status, 21116 rendezvous (TCP and UDP), 21117 relay.
# 21118 and 21119 are the WebSocket variants; see README.md before publishing them.
EXPOSE 21115 21116 21116/udp 21117

CMD ["hbbs", "-k", "_"]
