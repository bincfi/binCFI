# Protect an application with Docker

The [Dockerfile template](https://github.com/bincfi/binCFI/blob/main/docker/Dockerfile.example)
uses the application's own dynamic loader and libraries. It builds a separate image
and keeps the original image available for rollback. This is an experimental
integration for native x86-64 Linux, glibc and a single runtime UID.

## Harden an existing image

Use the Docker CLI with a local daemon that can build and run Linux amd64 images.
The host needs the binCFI package with the Docker commands. For this development
version, run `uv sync --locked` and `source .venv/bin/activate` in the checkout.
The published 0.4.0 wheel supplies the in-image rewriter only.

For a first test, build a small application image and give its protected copy
a separate tag.

```bash
docker build -t myapp:original - <<'EOF_APP'
FROM debian:bookworm-slim
USER 65534:65534
ENTRYPOINT ["/usr/bin/echo"]
CMD ["hello"]
EOF_APP
bincfi docker harden myapp:original -t myapp:protected --validate
docker run --rm --network none myapp:protected
docker run --rm --network none myapp:protected "override"
```

The two runs print `hello` and `override`. Use your own image in place of
`myapp:original`. Docker uses its local copy or pulls a missing image. Use a
trusted image and toolkit. The build runs code from both images as root in a
build stage. The CLI sends only the Dockerfile to the builder. It does not
push images, install a loader on the host or run the application to discover
dependencies. Choose an unused output tag. As with `docker build -t`, an
existing destination tag can be replaced.

The default **wait** build prewarms the startup program and its linked
libraries, verifies the store, and includes the toolkit for modules first
seen at runtime. The launcher wraps the original entrypoint, keeping its
arguments separate from the replaceable default command. The final stage
inherits the application's user, environment, working directory, ports and
stop signal. binCFI sets its own store, policy and logging variables.

For an image with a single script as its entrypoint, binCFI also looks up
the first word of `CMD` as a possible server executable. Complex scripts,
shell commands and plugins may require additional paths. Pass
`--prewarm /usr/sbin/nginx` or repeat `--prewarm` for other programs and
shared objects. Check the [runtime limits](#runtime-limits), especially
for services that change UID or launch child processes.

`--validate` starts a network-isolated shell as the image user to check loader
and store access, including write access to the wait service directory.
Run your application's own smoke tests to verify readiness and coverage.
The [CLI integration test](https://github.com/bincfi/binCFI/blob/main/docker/test-cli.sh)
checks NGINX requests, reload and executable mappings.

### Generate a Dockerfile for review

```bash
bincfi docker generate myapp:original --mode deny -o Dockerfile.bincfi
docker build -t myapp:fixed - < Dockerfile.bincfi
docker run --rm --read-only --network none myapp:fixed
```

Omit `-o` to print to stdout. An existing output file is never overwritten.
Both commands accept the same mode, prewarm and toolkit options. The default
Dockerfile embeds the toolkit build from the package and downloads its
dependencies during construction. To reuse a local build, pass
`--toolkit bincfi-toolkit:phase-b` after building the toolkit below.
Use an immutable application reference or regenerate the file whenever the
source tag changes. The startup metadata comes from the inspected image.

**Deny** also prewarms at build time. It omits the toolkit and requires the
startup command to begin with an absolute path to an ELF executable. For a
CMD-only image, a replacement command must also specify an absolute path.
Use wait for script entrypoints and for programs looked up through PATH.
Both modes require an image with a startup command, glibc and `/bin/sh`.
Images with ONBUILD triggers or volumes overlapping binCFI paths are rejected.

## Run a cloud service

The [cloud group in bincfi-eval](https://github.com/bincfi/bincfi-eval/blob/main/lib/cover.sh)
defines the deployment targets. The [service Dockerfile](https://github.com/bincfi/binCFI/blob/main/docker/cloud/Dockerfile)
uses Ubuntu 24.04 packages like the evaluation suite. Each image contains a
single server, its dependencies and the toolkit. Start with NGINX on a native
x86-64 Linux Docker host. From the repository root, run

```bash
docker build -t bincfi-toolkit:phase-b docker
docker build --build-arg SERVICE=nginx -t bincfi-cloud:nginx docker/cloud
docker run --rm --cap-drop ALL -p 127.0.0.1:8080:8080 bincfi-cloud:nginx
```

From another terminal, `curl http://127.0.0.1:8080/` should print
`Hello from binCFI`. Stop the container with Ctrl+C. The example runs the
NGINX master and worker under the same non-root UID.

For the cache services, set `SERVICE` to `valkey`, `redis` or `memcached`.
These examples use container loopback, with no persistent storage or external
access. Use the tests below to exercise them without exposing a port.

```bash
bash docker/cloud/test.sh                    # all four
bash docker/cloud/test.sh redis memcached    # a subset
```

The tests run each service with its original loader and again with the
binCFI launcher. The client runs inside the container with networking
disabled except for loopback. It checks responses and inspects the live
server's executable file mappings. Protected runs must use the binCFI
loader and the store copies of the service and libc. The check rejects other
file-backed executable code outside the store and repeats on NGINX's new worker
after a reload.

| Tier 1 service | Docker checks adapted from the [coverage scenarios](https://github.com/bincfi/bincfi-eval/tree/main/cover) |
| --- | --- |
| NGINX | Static file, byte range, conditional GET, worker replacement on reload |
| Valkey and Redis | Data operations, Lua and a transaction |
| Memcached | Text protocol storage, arithmetic, retrieval and deletion |

These are selected container checks. The full evaluation suite covers 98
scenarios across 17 applications. Remaining Docker targets follow its tiers.

| Priority | Remaining targets | Configuration to preserve from the evaluation |
| --- | --- | --- |
| Tier 1 | HAProxy, Apache with PHP-FPM, WordPress | Explicit JIT opt-ins for the engines in use, PHP extensions and worker lifecycle |
| Tier 1 | PostgreSQL, MySQL, MariaDB | Separate database images, initialization, persistent data, restore and restart tests. PostgreSQL uses `jit=off` |
| Tier 2 | Node.js, Python web service (`pyapp`) | V8 opt-in for Node.js, FastAPI with Uvicorn workers for Python |
| Tier 2 | OpenSSH, BIND 9, Unbound, Squid, ImageMagick | Helpers, reloads, protocol clients and loadable modules |

The evaluation group excludes Varnish and FFmpeg. A passing distribution
package does not certify a different upstream image or a different configuration.

## Toolkit checks

Run from the repository root on a Docker host. The build downloads binCFI 0.4.0
from PyPI. You only need Docker on the host.

```bash
docker build -t bincfi-toolkit:phase-b docker
docker build -f docker/Dockerfile.example -t myapp:wait docker
docker run --rm --network none myapp:wait
docker run --rm --network none myapp:wait /usr/bin/printf '<%s>\n' 'two words'
```

The first run prints `Hello from binCFI`. The build prepared `echo` and its
dependencies. The second run needs `printf`, so the per-user service rewrites
it inside the container while the program waits. No registry access is needed
after building. Service startup messages go to stderr.

For a fixed workload, build the smaller **deny** target.

```bash
docker build -f docker/Dockerfile.example --target deny -t myapp:deny docker
docker run --rm --read-only --network none myapp:deny
docker run --rm --read-only --network none myapp:deny /usr/bin/printf hello
```

The last command should fail with exit code 127 because the store lacks
`printf`. The deny stage omits the toolkit and daemon. It accepts an absolute
path to a prepared ELF executable followed by its arguments.

## Adapt your Dockerfile

1. Start with the template. Use `--build-arg APP=myapp:original` for an existing
   local image, or name the final stage of your own Dockerfile `app` and add
   the template's toolkit stage and the stages after `app`. Finish installing
   packages before preparing binCFI. Rebuild after any change to glibc or the app.
2. Set `PROGRAM` to the executable to prewarm. For multiple programs, replace
   the preparation line with, for example,
   `RUN /opt/bincfi/prepare /bin/sh /usr/local/bin/start /usr/local/bin/server`.
   Preparation uses `--no-discover` for a compact store. Add explicit plugins
   with `--manifest FILE`. Exercise all required paths before choosing deny.
3. Set the numeric UID and GID in both `USER` lines and in the wait stage's
   `COPY --chown`. The example uses `65534:65534`. Only the store needs to
   belong to the runtime user. Reserve `/opt/bincfi`, `/var/lib/bincfi` and
   `/lib64/ld-bincfi64.so.2` for binCFI.
4. Explicitly set the startup command. `PROGRAM` selects build inputs only.
   For example, if the app uses `ENTRYPOINT ["/app/server"]` and
   `CMD ["--port", "8080"]`, use the following in the wait stage to
   keep runtime argument overrides working.

   ```dockerfile
   ENTRYPOINT ["/opt/bincfi/tini", "--", "/opt/bincfi/launch", "/app/server"]
   CMD ["--port", "8080"]
   ```

   For deny, use `ENTRYPOINT ["/lib64/ld-bincfi64.so.2", "/app/server"]`
   and the same `CMD`. An entrypoint override bypasses these wrappers.
   Health checks and commands started with `docker exec` need separate coverage.

### Python example

Use a glibc Python image as the app and override the example command at runtime.

```bash
docker build -f docker/Dockerfile.example -t python-cfi \
    --build-arg APP=python:3.12-slim-bookworm \
    --build-arg PROGRAM=/usr/local/bin/python3 docker
docker run --rm --network none python-cfi python3 -S -c 'import math; print(math.sqrt(49))'
```

The application uses its own interpreter. The toolkit has a private Python,
binCFI, an assembler and the compiler components for binCFI's runtime. Its
library search path applies only to the tools. The application keeps its own
glibc. For the full offline tests, including extension loading and SIGTERM
handling, run `bash docker/test.sh` from the repository root.

## Runtime limits

- Use Debian bookworm slim or a compatible glibc image with `/bin/sh`, an
  executable temporary directory and normal Linux process and socket support.
  Alpine/musl, distroless images and services that switch users are outside
  this template's scope.
- In wait mode Tini handles PID 1 duties. The launcher starts one daemon worker
  at a time and runs the app under the loader. The container's private writable
  layer holds new copies. Removing the container discards them. An empty bind
  mount over the store hides the prewarmed copies. Avoid shared writable stores.
- Cold rewrites consume time and memory. Prewarm startup dependencies and allow
  enough time for readiness checks. If a required library cannot be rewritten,
  loading fails. Unfollowed child programs can still run unprotected in either
  mode. Review warnings and the [user guide](usage.md) before deployment.
- This is a research prototype. See the [security limits](https://github.com/bincfi/binCFI/blob/main/SECURITY.md).
  Review the licenses and source distribution obligations of the bundled tools
  and application before redistributing images.
