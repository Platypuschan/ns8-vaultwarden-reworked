# Build the module page (Vue 2 / Carbon, like the other NS8 modules)
FROM docker.io/library/node:24.24.0 AS ui
WORKDIR /usr/src/ui
COPY ui/package.json ui/yarn.lock ui/.yarnrc.yml ./
RUN corepack enable && yarn install --immutable
COPY ui/ ./
RUN yarn build

# Ship a small, Python-version-independent verifier for the PHC emitted by
# Vaultwarden. The Debian release must still get security updates, otherwise the
# scan of the library means nothing; its glibc baseline (2.34) works on Rocky 9
# and Debian 13. Next to the library go Debian's own package records (status,
# md5sums, OS release) so that Trivy reports it as the package it is, and a
# provenance record that binds the copied bytes; scan_policy.py checks them all.
FROM docker.io/library/debian:trixie-slim@sha256:faa19aad47c2bab02ff384beff2e98af8a452d6a089015a639b502e123d48979 AS credential-verifier
RUN set -eu; apt-get update; apt-get install -y --no-install-recommends libargon2-1; \
    mkdir -p /out/imageroot/lib /out/etc /out/var/lib/dpkg/status.d; \
    so="$(dpkg -L libargon2-1 | grep '/libargon2\.so\.1$')"; \
    md5sums="/var/lib/dpkg/info/libargon2-1:$(dpkg --print-architecture).md5sums"; \
    grep "  ${so#/}\$" "$md5sums" | (cd / && md5sum -c -); \
    cp "$so" /out/imageroot/lib/libargon2.so.1; \
    cp /usr/share/doc/libargon2-1/copyright /out/imageroot/lib/COPYRIGHT; \
    dpkg-query -s libargon2-1 > /out/var/lib/dpkg/status.d/libargon2-1; \
    cp "$md5sums" /out/var/lib/dpkg/status.d/libargon2-1.md5sums; \
    cp /usr/lib/os-release /out/etc/os-release; cp /etc/debian_version /out/etc/debian_version; \
    origin="$(apt-cache policy libargon2-1 | awk 'found { print $2 " " $3; exit } $1 == "***" { found = 1 }')"; \
    . /usr/lib/os-release; \
    printf '{"package": "libargon2-1", "version": "%s", "source": "%s", "source_version": "%s", "architecture": "%s", "distribution": {"id": "%s", "version_id": "%s", "codename": "%s"}, "origin": "%s", "file": {"path": "imageroot/lib/libargon2.so.1", "sha256": "%s"}}\n' \
        "$(dpkg-query -W -f='${Version}' libargon2-1)" "$(dpkg-query -W -f='${source:Package}' libargon2-1)" \
        "$(dpkg-query -W -f='${source:Version}' libargon2-1)" "$(dpkg-query -W -f='${Architecture}' libargon2-1)" \
        "$ID" "$VERSION_ID" "$VERSION_CODENAME" "$origin" "$(sha256sum "$so" | cut -d' ' -f1)" \
        > /out/imageroot/lib/libargon2.provenance.json

FROM scratch
COPY imageroot /imageroot
COPY --from=credential-verifier /out/ /
COPY --from=ui /usr/src/ui/dist /ui
ENTRYPOINT ["/"]
ARG VAULTWARDEN_IMAGE=ghcr.io/platypuschan/vaultwarden-reworked-server@sha256:ee4e1282aec8d4fa0533dacc664b4cd1f72683f6513fb23f498cb45875464181
LABEL org.opencontainers.image.source="https://github.com/Platypuschan/ns8-vaultwarden-reworked" \
      org.nethserver.authorizations="traefik@node:routeadm cluster:accountconsumer idp-reworked@any:clientadm" \
      org.nethserver.tcp-ports-demand="1" \
      org.nethserver.rootfull="0" \
      org.nethserver.min-core="3.23.2" \
      org.nethserver.images="${VAULTWARDEN_IMAGE}"
