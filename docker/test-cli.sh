#!/usr/bin/env bash
# SPDX-License-Identifier: BSD-2-Clause
# Run with the package installed. Use disposable local tags.
set -euo pipefail
docker build -t bincfi-cli:base - <<'APP'
FROM debian:bookworm-slim
USER 65534:65534
WORKDIR /tmp
ENV DEMO=example
ENTRYPOINT ["/usr/bin/printf", "<%s>"]
CMD ["hello world", "", "$HOME"]
APP
work=$(mktemp -d)
trap 'rm -f "$work/Dockerfile"; rmdir "$work"' EXIT
bincfi docker generate bincfi-cli:base --mode deny --toolkit bincfi-toolkit:phase-b -o "$work/Dockerfile"
docker build -t bincfi-cli:deny - < "$work/Dockerfile"
[[ $(docker run --rm --read-only --network none bincfi-cli:deny) == '<hello world><><$HOME>' ]]
[[ $(docker run --rm --read-only --network none bincfi-cli:deny 'two words') == '<two words>' ]]
docker run --rm --network none --entrypoint /bin/sh bincfi-cli:deny -ec \
    'test "$DEMO" = example && test "$PWD" = /tmp && test "$(id -u)" = 65534 && test ! -e /opt/bincfi'

# A plain service image, with no binCFI-specific configuration.
docker build -t bincfi-cli:nginx-base -f - docker/cloud <<'APP'
FROM ubuntu:24.04
RUN apt-get update && apt-get install -y --no-install-recommends nginx && printf 'Hello from binCFI\n' > /var/www/html/index.html
COPY nginx.conf /etc/nginx/nginx.conf
EXPOSE 8080
STOPSIGNAL SIGQUIT
USER 65534:65534
CMD ["nginx", "-e", "stderr", "-g", "daemon off;"]
APP
toolkit=()
if [[ ${CANDIDATE_TOOLKIT:-0} == 1 ]]; then toolkit=(--toolkit bincfi-toolkit:phase-b); fi
bincfi docker harden bincfi-cli:nginx-base -t bincfi-cli:nginx --validate "${toolkit[@]}"
cid=$(docker run -d --network none --cap-drop ALL bincfi-cli:nginx)
trap 'docker logs "$cid" >&2; docker rm -f "$cid" >/dev/null; rm -f "$work/Dockerfile"; rmdir "$work"' EXIT
docker exec -i "$cid" /opt/bincfi/bin/python3.12 -I - nginx wait < docker/cloud/check.py
docker stop -t 15 "$cid" >/dev/null
[[ $(docker wait "$cid") == 0 ]]
[[ $(docker run --rm --network none bincfi-cli:nginx /usr/bin/id -u) == 65534 ]]
