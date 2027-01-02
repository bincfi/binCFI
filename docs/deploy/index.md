# Deploy binCFI

Start with a Linux program or a container image you already use. binCFI keeps
the original available for rollback. Use a test environment while you evaluate
this [research prototype](https://github.com/bincfi/binCFI/blob/main/SECURITY.md).

<div class="deploy-grid" markdown>

<div markdown>
<span class="deploy-label">Linux · PyPI</span>

**Run a native program**

Install with Python 3.12 or later. Try a private loader and store without root.

[Install with Python →](../installation.md)
</div>

<div markdown>
<span class="deploy-label">Docker · CLI</span>

**Harden an existing image**

Build a new tag from image metadata, or generate a Dockerfile for review.

[Harden an image →](../docker.md)
</div>

<div markdown>
<span class="deploy-label">Docker · CI/CD</span>

**Adapt a Dockerfile**

Control the startup programs, runtime user and libraries prepared during the build.

[Use the template →](dockerfile.md)
</div>

<div markdown>
<span class="deploy-label">Cloud · Examples</span>

**Test a service**

Compare NGINX, Redis, Valkey or Memcached under the original and binCFI loaders.

[Run a service →](services.md)
</div>

</div>

## Try it on your machine

Choose a tab for your environment. All examples target native x86-64 Linux.

=== "Linux program"

    With GCC, GNU binutils and glibc installed, use a Python virtual environment.

    ```bash
    python3.12 -m venv ~/.venvs/bincfi
    source ~/.venvs/bincfi/bin/activate
    python -m pip install bincfi
    bincfi --version
    ```

    [Run the rootless example](../installation.md#try-it-without-root) to see a
    prewarmed program and an on-demand rewrite in the same store.

=== "Docker image"

    Use a local Docker daemon and uv. The Docker commands require binCFI 0.5.0 or later.

    ```bash
    uv tool install --python 3.12 --upgrade "bincfi>=0.5.0"
    bincfi docker harden debian:bookworm-slim -t demo:protected --validate
    docker run --rm --network none demo:protected /usr/bin/echo 'Hello from binCFI'
    ```

    The build prepares Debian's default shell. The command override exercises
    an on-demand rewrite of `echo`. Next, [protect your own image](../docker.md).

=== "Dockerfile"

    From the [repository](https://github.com/bincfi/binCFI) root, use Docker alone.

    ```bash
    docker build -t bincfi-toolkit:phase-b docker
    docker build -f docker/Dockerfile.example -t demo:wait docker
    docker run --rm --network none demo:wait
    ```

    Expect `Hello from binCFI`. [Adapt the template](dockerfile.md#adapt-your-dockerfile)
    to your application.

## How prewarming and wait work

Both Docker modes prepare the startup program and its linked libraries before
the container starts. The difference appears when a protected process loads a
shared object that the store lacks.

<div class="deploy-flow" role="group" aria-label="Docker build and runtime decisions">
  <div><span class="deploy-label">Build</span><strong>Original image</strong><span>Install the loader, prewarm modules and verify the store.</span></div>
  <div><span class="deploy-label">Runtime</span><strong>Look up the module</strong><span>Load its verified copy if present. Otherwise apply the selected policy.</span></div>
  <div><span class="deploy-label">Store miss</span><strong>Wait · default</strong><span>Ask the daemon to rewrite it. A failed rewrite blocks the load.</span><strong>Deny</strong><span>Refuse the load immediately.</span></div>
</div>

Choose **wait** for plugins and libraries that appear at runtime. Budget space
for the toolkit and a writable store. Choose **deny** for a fixed workload
after testing all required paths. Its image omits the toolkit and can use a
read-only store. [Compare sizes and startup times](services.md#image-size-and-startup).

These rules cover modules loaded into the protected process. A child program
can still run unprotected in either mode. Review the [runtime limits](../docker.md#runtime-limits)
and [check the running service](services.md#verify-protection).

## Pre-hardened images

[Launch any of the 17 images →](catalog/index.md){ .md-button .md-button--primary }

Pull 17 public Linux amd64 images from GHCR, including 11 based on official
upstream builds and six Debian reference images. Each uses prewarm + deny.
The [local comparison recipes](services.md) cover NGINX, Redis, Valkey and Memcached. If a
build or startup fails, follow the [troubleshooting guide](troubleshooting.md).
