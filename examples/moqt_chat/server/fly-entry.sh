#!/bin/sh
# Fly.io entrypoint (Dockerfile.fly): bind the fly-global-services address,
# the only local address Fly delivers UDP to and accepts replies from.
set -eu
bind=$(awk '$2 == "fly-global-services" { print $1; exit }' /etc/hosts)
if [ -z "$bind" ]; then
	echo "fly-entry: fly-global-services not in /etc/hosts" >&2
	exit 1
fi
# --no-df: Fly's UDP egress silently drops ~1167+ byte IPv4 DF datagrams.
exec /wired_server --bind "$bind" --no-df --port 4433 \
	--cert /certs/fullchain.pem --key /certs/key.pem \
	--public-url "https://$PUBLIC_HOST:4433" "$@"
