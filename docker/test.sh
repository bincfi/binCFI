#!/usr/bin/env bash
# SPDX-License-Identifier: BSD-2-Clause
# Run from the repository root. The demo tags are local and disposable.
set -euo pipefail
if [[ ${CANDIDATE_TOOLKIT:-0} != 1 ]]; then docker build -t bincfi-toolkit:phase-b docker; fi
build() {
    local name=$1
    shift
    docker build -f docker/Dockerfile.example -t "bincfi-demo:$name" "$@" docker
}
run() {
    docker run --rm --network none --cap-drop ALL "$@"
}

build wait --target wait
build deny --target deny
output=$(run bincfi-demo:wait)
[[ $output == "Hello from binCFI" ]]
output=$(run --read-only bincfi-demo:deny)
[[ $output == "Hello from binCFI" ]]
# Only echo is prewarmed. No network or extra capabilities for the cold rewrite.
[[ $(run bincfi-demo:wait /usr/bin/printf '<%s>' 'two words' '') == '<two words><>' ]]
[[ $(run bincfi-demo:wait /usr/bin/id -u) == 65534 ]]
rc=0
run bincfi-demo:wait /bin/sh -c 'exit 23' || rc=$?
[[ $rc == 23 ]]
rc=0
output=$(run --read-only bincfi-demo:deny /usr/bin/printf 2>&1) || rc=$?
[[ $rc == 127 && $output == *"denied: not instrumented"* ]]
run --entrypoint /bin/sh bincfi-demo:deny -c 'test ! -e /opt/bincfi && test ! -w /var/lib/bincfi'

# The app's Python and the rewriter's Python must resolve independently.
build python --build-arg APP=python:3.12-slim-bookworm --build-arg PROGRAM=/usr/local/bin/python3
run bincfi-demo:python python3 -S -c '
import sys
assert sys.prefix == "/usr/local", sys.prefix
import math
assert math.sqrt(49) == 7
assert "ld-bincfi64.so.2" in open("/proc/self/maps").read()
assert math.__file__ in open("/var/lib/bincfi/bincfid.log").read()
'

# Exercise PID 1 signal forwarding, including the app's chosen exit status.
cid=$(docker run -d --network none --cap-drop ALL bincfi-demo:python python3 -S -c '
import signal, sys
signal.signal(signal.SIGTERM, lambda *_: sys.exit(42))
print("ready", flush=True)
signal.pause()
')
trap 'docker rm -f "$cid" >/dev/null' EXIT
for _ in {1..60}; do
    if docker logs "$cid" 2>/dev/null | grep -qx ready; then
        docker stop -t 10 "$cid" >/dev/null
        [[ $(docker wait "$cid") == 42 ]]
        exit 0
    fi
    sleep 1
done
docker logs "$cid"
exit 1
