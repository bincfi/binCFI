# Integrate binCFI into a Dockerfile

Use this path to maintain the build stages yourself. The [example Dockerfile](https://github.com/bincfi/binCFI/blob/main/docker/Dockerfile.example)
starts from the same application stage twice. The preparation stage runs as
root to create the loader and store. The final stage copies the prepared
files and runs the application as a non-root user.

Run the commands from the repository root on a native x86-64 Linux Docker host
with a compatible glibc image. Check the [runtime limits](../docker.md#runtime-limits)
first. For a tag you already have, the [automatic CLI](../docker.md) can write
the Dockerfile for you.

```bash
git clone https://github.com/bincfi/binCFI
cd binCFI
```

## Toolkit checks

The toolkit build downloads binCFI 0.5.0 from PyPI.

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
3. Set the numeric UID and GID in each final stage’s `USER` line and the wait stage’s
   `COPY --chown`. The example uses `65534:65534`. Keep `USER 0` in the preparation stage. Only the store needs to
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

## Rebuild and roll back

Build a fresh tag after changing the app, loader, glibc or binCFI version.
Exercise cold paths and service restarts before switching traffic. Retain
the previous image digest and deployment configuration so you can redeploy
them together. See the [service checks](services.md#verify-protection).
