#!/usr/bin/env bash
# SPDX-License-Identifier: BSD-2-Clause
# Run after building the toolkit. Each case uses a fresh, isolated container.
set -euo pipefail

probe() (
    set -e
    local image=$1 service=$2 mode=$3 cid
    local -a args=() cmd=()
    if [[ $mode == original ]]; then
        mapfile -t cmd < <(docker image inspect -f '{{join .Config.Cmd "\n"}}' "$image")
        args=(--entrypoint /opt/bincfi/tini)
        cmd=(-- "${cmd[@]}")
    fi
    local start
    start=$(date +%s%N)
    cid=$(docker run -d --network none --cap-drop ALL "${args[@]}" "$image" "${cmd[@]}")
    trap 'docker logs "$cid" >&2; docker rm -f "$cid" >/dev/null' EXIT
    if [[ -n ${METRICS_DIR:-} ]]; then
        docker exec -i "$cid" /opt/bincfi/bin/python3.12 -I - "$service" "$mode" "$start" \
            < docker/cloud/check.py > "$METRICS_DIR/$service-$mode.txt" || exit 1
        tail -n +2 "$METRICS_DIR/$service-$mode.txt"
    else
        docker exec -i "$cid" /opt/bincfi/bin/python3.12 -I - "$service" "$mode" < docker/cloud/check.py || exit 1
    fi
    docker stop -t 15 "$cid" >/dev/null
    [[ $(docker wait "$cid") == 0 ]]
)

if [[ $# == 0 ]]; then set -- nginx valkey redis memcached; fi
for service in "$@"; do
    image=${TEST_IMAGE:-bincfi-cloud:$service}
    if [[ -z ${TEST_IMAGE:-} ]]; then
        docker build --build-arg SERVICE="$service" -t "$image" docker/cloud
    fi
    baseline=$(probe "$image" "$service" original)
    result=$(probe "$image" "$service" wait)
    [[ $baseline == "$result" ]]
    echo "PASS $result"
done
