# Cloud service recipes

To skip the local build, [choose one of 17 public GHCR images](catalog/index.md).

Run one of four single-UID services from [bincfi-eval](https://github.com/bincfi/bincfi-eval/blob/main/lib/cover.sh)
on a native x86-64 Linux Docker host. These recipes use Ubuntu 24.04 packages
and the [cloud Dockerfile](https://github.com/bincfi/binCFI/blob/main/docker/cloud/Dockerfile).
An upstream image with the same service name may use a different entrypoint,
libc or user.

## Build the toolkit once

Use a fresh checkout or start at the last line from the repository root.
The toolkit downloads binCFI from PyPI. Allow network access for the builds.

```bash
git clone https://github.com/bincfi/binCFI
cd binCFI
docker build -t bincfi-toolkit:phase-b docker
```

## Choose a service

Each tab builds a local image and runs the same workload twice. The first
run uses the original loader. The second starts the binCFI launcher in wait
mode. The script stops and removes both containers. Expect a final `PASS`
line for the selected service.

=== "NGINX"

    ```bash
    bash docker/cloud/test.sh nginx
    ```

    The client checks a static file, byte range and conditional GET. It reloads
    the server and checks the replacement worker. The supplied configuration
    puts the PID and temporary files under `/tmp` so the master and workers
    can use the same non-root UID.

    To serve the page on the Docker host, start the tested image in one
    terminal and run `curl http://127.0.0.1:8080/` in another.

    ```bash
    docker run --rm --cap-drop ALL -p 127.0.0.1:8080:8080 bincfi-cloud:nginx
    ```

    Expect `Hello from binCFI`. Stop the server with Ctrl+C. If port 8080 is
    busy, change the host port in the mapping and URL together.

=== "Redis"

    ```bash
    bash docker/cloud/test.sh redis
    ```

    Redis binds to container loopback on port 6379. The client sets a key,
    increments it, executes Lua and commits a transaction. The final value
    is 44. Snapshots and append-only persistence are disabled. A host client
    cannot reach this listener. Use the in-container check below.

=== "Valkey"

    ```bash
    bash docker/cloud/test.sh valkey
    ```

    Valkey runs on container loopback port 6379. The client checks key updates,
    Lua and a transaction ending at 44. It expects an empty temporary data
    directory and disables persistence. Run the Valkey check against the
    Valkey tag so that the mapping check looks up the correct executable.

=== "Memcached"

    ```bash
    bash docker/cloud/test.sh memcached
    ```

    The client stores 40, increments it to 42, fetches it and deletes the key.
    The server uses four threads and listens on container loopback TCP port
    11211. UDP is disabled. Use the image's non-root user and the text protocol.

## Verify protection

To repeat the comparison manually, set `service` to the tag built above.
Run the following in Bash from the repository root. Keep the checks on
disposable instances because the client changes data or reloads NGINX.

```bash
(
    set -eu
    service=nginx
    image="bincfi-cloud:$service"
    mapfile -t cmd < <(docker image inspect -f '{{join .Config.Cmd "\n"}}' "$image")
    probe() (
        mode=$1
        shift
        cid=$(docker run -d --network none --cap-drop ALL "$@")
        trap 'docker rm -f "$cid" >/dev/null' EXIT
        docker exec -i "$cid" /opt/bincfi/bin/python3.12 -I - "$service" "$mode" < docker/cloud/check.py
    )
    probe original --entrypoint /opt/bincfi/tini "$image" -- "${cmd[@]}"
    probe wait "$image"
)
```

The two runs should print the same result. The [client](https://github.com/bincfi/binCFI/blob/main/docker/cloud/check.py)
also reads the server's live executable mappings. It checks for the binCFI
loader and store copies of the service and libc in the protected run. It
rejects other file-backed executable mappings outside the store, except for
the loader. The original run checks that those binCFI mappings are absent.
The entrypoint override above is for the baseline only.

## Image size and startup

These are local measurements on one x86-64 Linux Docker host with binCFI
0.4.0. Use them to plan an experiment on your hardware.

| Service | App stage | Wait image | Original start | Wait start | Added time |
| --- | ---: | ---: | ---: | ---: | ---: |
| NGINX | 72.4 MB | 124.9 MB | 313 ms | 567 ms | 254 ms |
| Redis | 72.9 MB | 140.0 MB | 294 ms | 583 ms | 289 ms |
| Valkey | 73.2 MB | 140.5 MB | 312 ms | 565 ms | 253 ms |
| Memcached | 84.7 MB | 134.5 MB | 299 ms | 590 ms | 291 ms |

Sizes are Docker's image inspect `.Size` in decimal MB for the service stage
before the toolkit, loader and store are copied, and for the final wait image.
Layer sharing and Docker's storage backend affect disk use. The toolkit includes
Python, compiler tools and the daemon so a missing module can be rewritten.

Times are medians of three fresh containers per mode, alternating the two
launch commands above on the same prebuilt image. Timing began before
`docker run -d` and ended when an in-container Python probe launched via
`docker exec` connected to the service's TCP port. It retried every 10 ms.
These measurements include Docker and probe startup. They exclude the
build, downloads, cold rewrites of additional plugins and sustained traffic.

To check image sizes locally, replace `nginx` with the service you built.
The intermediate stage is a size reference. Use the final image to run the
service.

```bash
service=nginx
stage=$(docker build -q --target "$service" --build-arg SERVICE="$service" docker/cloud)
docker image inspect --format '{{.Size}}' "$stage" "bincfi-cloud:$service"
```

## Other evaluation targets

The [evaluation suite](https://github.com/bincfi/bincfi-eval) covers more
workloads than the four container recipes above. The following Docker checks
are still pending.

| Priority | Services | What to exercise |
| --- | --- | --- |
| Tier 1 | HAProxy, Apache with PHP-FPM, WordPress | Worker lifecycle, extensions and [JIT opt-ins](../jit-status.md) |
| Tier 1 | PostgreSQL, MySQL, MariaDB | Initialization, persistence, restore and restart. The evaluation uses `jit=off` for PostgreSQL |
| Tier 2 | Node.js, Python web service | V8 opt-in and FastAPI with Uvicorn workers |
| Tier 2 | OpenSSH, BIND 9, Unbound, Squid, ImageMagick | Helpers, reloads, protocol clients and loadable modules |

For a smaller Python test, try the [extension example](dockerfile.md#python-example).
