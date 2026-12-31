# Protect an application with Docker

The binCFI Docker CLI uses the application's own dynamic loader and libraries. It builds a separate image
and keeps the original image available for rollback. This is an experimental
integration for native x86-64 Linux, glibc and a single runtime UID.

## Harden an existing image

Use the Docker CLI with a local daemon that can build and run Linux amd64 images.
The host needs Git and [uv](https://docs.astral.sh/uv/). Install the CLI from
the repository for these commands. The published 0.4.0 wheel supplies the
in-image rewriter and lacks the Docker subcommand.

```bash
git clone https://github.com/bincfi/binCFI
cd binCFI
uv sync --locked
source .venv/bin/activate
bincfi docker --help
```

You should see both `generate` and `harden`. If either is missing,
[check which installation is active](deploy/troubleshooting.md).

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
`--toolkit bincfi-toolkit:phase-b` after [building the toolkit](deploy/dockerfile.md#toolkit-checks).
Use an immutable application reference or regenerate the file whenever the
source tag changes. The startup metadata comes from the inspected image.

**Deny** also prewarms at build time. It omits the toolkit and requires the
startup command to begin with an absolute path to an ELF executable. For a
CMD-only image, a replacement command must also specify an absolute path.
Use wait for script entrypoints and for programs looked up through PATH.
Both modes require an image with a startup command, glibc and `/bin/sh`.
Images with ONBUILD triggers or volumes overlapping binCFI paths are rejected.

## Roll back

Keep the source image and its configuration. In the example, run
`docker run --rm --network none myapp:original` to return to the unmodified
application. For a service, restore the original image digest and deployment
settings together. A rollback of the image does not revert persistent data.

## Run a cloud service

[Compare the original and protected loaders](deploy/services.md) with NGINX,
Redis, Valkey and Memcached. The examples use Ubuntu packages from the evaluation suite.

## Toolkit checks

[Run the offline wait and deny checks](deploy/dockerfile.md#toolkit-checks)
to see how each mode handles a missing executable.

## Adapt your Dockerfile

[Follow the multi-stage template](deploy/dockerfile.md#adapt-your-dockerfile)
to control the user, store ownership and application startup command.

### Python example

[Run Python with a dynamically loaded extension](deploy/dockerfile.md#python-example)
to test a module that first appears at runtime.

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
