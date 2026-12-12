# vulngo with headless Chromium and git, so every check runs on CI systems and
# servers that have no browser. Released as ghcr.io/aycan214/vulngo.
#
# GoReleaser builds the binaries and puts each platform's at
# $TARGETPLATFORM/vulngo in the build context (CI does the same for its test).
FROM debian:trixie-slim

RUN apt-get update \
 && apt-get install -y --no-install-recommends chromium git ca-certificates fonts-liberation \
 && rm -rf /var/lib/apt/lists/* \
 && useradd --create-home --uid 10001 --shell /usr/sbin/nologin vulngo

ARG TARGETPLATFORM
COPY $TARGETPLATFORM/vulngo /usr/local/bin/vulngo

# Chrome's own sandbox can't start inside a container (Docker blocks the
# namespaces it needs), so vulngo turns it off here. The container is the
# isolation instead: run it with --rm, as this non-root user, and ideally
# with --read-only --tmpfs /tmp so every scan starts from a clean slate.
ENV VULNGO_CONTAINER=1
# Chrome's crash reporter needs a writable config folder or Chrome won't
# start; with --read-only only /tmp (a tmpfs) is writable.
ENV XDG_CONFIG_HOME=/tmp/.config XDG_CACHE_HOME=/tmp/.cache
USER vulngo
WORKDIR /work
ENTRYPOINT ["vulngo"]
