# Pre-hardened images

Four services are published on GHCR as Linux amd64 images. Each is built from
the official upstream image, pinned by digest, and keeps its entrypoint, ports
and volumes. Anyone can pull them without an account. They are
[research builds](https://github.com/bincfi/binCFI/blob/main/SECURITY.md): use
disposable data.

| Service | Image | Upstream series | Port | Tested configurations |
|---|---|---|---:|---|
| NGINX | `ghcr.io/bincfi/nginx` | 1.30 | 80 | [NGINX](https://github.com/bincfi/bincfi-images/blob/main/images/nginx/README.md) |
| Redis | `ghcr.io/bincfi/redis` | 7.2 | 6379 | [Redis](https://github.com/bincfi/bincfi-images/blob/main/images/redis/README.md) |
| Valkey | `ghcr.io/bincfi/valkey` | 9.1 | 6379 | [Valkey](https://github.com/bincfi/bincfi-images/blob/main/images/valkey/README.md) |
| Memcached | `ghcr.io/bincfi/memcached` | 1.6 | 11211 | [Memcached](https://github.com/bincfi/bincfi-images/blob/main/images/memcached/README.md) |

The [bincfi-images releases](https://github.com/bincfi/bincfi-images/releases)
list the exact versions and digests, with a test report and an SPDX inventory
for each image, and the corresponding sources.

<!-- RELEASE_IMAGES -->
<!-- END_RELEASE_IMAGES -->

## Run an image

=== "NGINX"

    ```bash
    docker run -d --name demo -p 127.0.0.1:8080:80 ghcr.io/bincfi/nginx
    curl http://127.0.0.1:8080/
    ```

=== "Redis"

    ```bash
    docker run -d --name demo ghcr.io/bincfi/redis
    docker exec demo redis-cli ping
    ```

=== "Valkey"

    ```bash
    docker run -d --name demo ghcr.io/bincfi/valkey
    docker exec demo valkey-cli ping
    ```

=== "Memcached"

    ```bash
    docker run -d --name demo -p 127.0.0.1:11211:11211 ghcr.io/bincfi/memcached
    printf 'version\r\nquit\r\n' | nc 127.0.0.1 11211
    ```

To see that the server runs protected, list the container's processes. The
server's command starts with the binCFI loader, `/lib64/ld-bincfi64.so.2`.

```bash
docker top demo
docker rm -fv demo     # also deletes the demo's data
```

## Choose a tag

- **`latest`** follows the most recent verified publication. It is the default,
  and can move to a new application version.
- **An application version**, such as `ghcr.io/bincfi/redis:7.2.17`, stays on
  that version, but can move to a newer build of it.
- **A digest** pins the exact image. Copy it from the image's
  [release](https://github.com/bincfi/bincfi-images/releases), and keep the
  previous one for a rollback.

## What is protected

The server and its workers run in **deny** mode from a store prepared during
the build: a library that was not prepared does not load. Extra modules
therefore need an image of their own. The upstream entrypoint script, health
checks and commands you run with `docker exec` can run outside binCFI. Keep the
default entrypoint, and read the
[compatibility contract](https://github.com/bincfi/bincfi-images/blob/main/docs/compatibility.md)
before replacing an image you already use.

For another service or extra modules, [harden your own image](../../docker.md).
To compare original and protected services built locally, use the
[service recipes](../services.md).
