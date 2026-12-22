# moqt_chat's wired_server as a scratch image: the binary is fully static
# (-ffreestanding -nostdlib -static, see justfile's cflags) and its
# self-signed cert is generated in memory each boot (selfcert.c). At
# startup it reads only the CA bundle its NIP-05 lookups trust (copied in
# below) and /etc/resolv.conf (Docker provides it). Built OUTSIDE this Dockerfile (the repo's pinned clang/ninja
# toolchain lives in flake.nix, not in any public base image):
#
#   just ninja examples/moqt_chat/server/wired_server
#   docker build -t moqt-chat -f examples/moqt_chat/server/Dockerfile .
#
# (examples/moqt_chat/justfile's `up` recipe does both steps for you.)
FROM alpine:3.24@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf AS ca

# The image's copy only loses its symbol tables (~250 KB of 1.4 MB): the
# build output keeps them for debugging, the running server never reads
# them.
FROM ca AS strip
RUN apk add --no-cache binutils
COPY examples/moqt_chat/server/wired_server /wired_server
RUN strip /wired_server

FROM scratch

COPY --from=ca /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/
COPY --from=strip /wired_server /wired_server

# 4433/tcp documents the QMux port used with --qmux-port 4433 (off by
# default; EXPOSE only labels the image, compose uses host networking).
EXPOSE 4433/udp 4434/udp 4433/tcp

ENTRYPOINT ["/wired_server"]
