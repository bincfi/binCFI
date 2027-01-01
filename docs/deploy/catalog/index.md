# Pre-hardened images

All 17 images are public on GHCR for Linux amd64. Each uses binCFI 0.5.0 with
prewarm + deny. No login is required. Omitting the tag selects `:latest`.

These are [research builds](https://github.com/bincfi/binCFI/blob/main/SECURITY.md).
Use disposable data. For a quick check, run Node as the unprivileged node user.

```bash
docker run --rm --user node ghcr.io/bincfi/node node --version
```

## Images based on official upstream builds

For the tested configurations, keep the upstream startup command, ports, environment and volumes. Follow the service link to check the limits before changing an existing deployment.

| Service guide | Version | Pull command | Configuration |
| --- | --- | --- | --- |
| [NGINX](https://github.com/bincfi/bincfi-images/blob/main/images/nginx/README.md) | 1.30.9 | `docker pull ghcr.io/bincfi/nginx` | HTTP on port 80 |
| [Redis](https://github.com/bincfi/bincfi-images/blob/main/images/redis/README.md) | 7.2.17 | `docker pull ghcr.io/bincfi/redis` | Redis 7.2 on port 6379 |
| [Valkey](https://github.com/bincfi/bincfi-images/blob/main/images/valkey/README.md) | 9.1.5 | `docker pull ghcr.io/bincfi/valkey` | TCP 6379 |
| [Memcached](https://github.com/bincfi/bincfi-images/blob/main/images/memcached/README.md) | 1.6.47 | `docker pull ghcr.io/bincfi/memcached` | TCP 11211 |
| [HAProxy](https://github.com/bincfi/bincfi-images/blob/main/images/haproxy/README.md) | 3.2.31 | `docker pull ghcr.io/bincfi/haproxy` | Mount haproxy.cfg |
| [Apache HTTP Server](https://github.com/bincfi/bincfi-images/blob/main/images/apache/README.md) | 2.4.72 | `docker pull ghcr.io/bincfi/apache` | Use httpd-foreground |
| [PostgreSQL](https://github.com/bincfi/bincfi-images/blob/main/images/postgresql/README.md) | 17.12 | `docker pull ghcr.io/bincfi/postgresql` | Set POSTGRES_PASSWORD |
| [MySQL](https://github.com/bincfi/bincfi-images/blob/main/images/mysql/README.md) | 8.4.13.1 | `docker pull ghcr.io/bincfi/mysql` | Set MYSQL_ROOT_PASSWORD |
| [MariaDB](https://github.com/bincfi/bincfi-images/blob/main/images/mariadb/README.md) | 11.4.14 | `docker pull ghcr.io/bincfi/mariadb` | Set MARIADB_ROOT_PASSWORD |
| [WordPress](https://github.com/bincfi/bincfi-images/blob/main/images/wordpress/README.md) | 7.2 | `docker pull ghcr.io/bincfi/wordpress` | Apache and PHP setup page |
| [Node.js](https://github.com/bincfi/bincfi-images/blob/main/images/node/README.md) | 22.24.0 | `docker pull ghcr.io/bincfi/node` | V8 JIT enabled for Node |

## Debian reference images

These six images use example configurations from this project. Review the configuration and supply your own data before use.

| Service guide | Version | Pull command | Configuration |
| --- | --- | --- | --- |
| [BIND 9](https://github.com/bincfi/bincfi-images/blob/main/images/bind9/README.md) | 9.20.30 | `docker pull ghcr.io/bincfi/bind9` | Authoritative example.test zone |
| [Unbound](https://github.com/bincfi/bincfi-images/blob/main/images/unbound/README.md) | 1.26.3 | `docker pull ghcr.io/bincfi/unbound` | Local DNS zone |
| [Squid](https://github.com/bincfi/bincfi-images/blob/main/images/squid/README.md) | 6.13 | `docker pull ghcr.io/bincfi/squid` | Local clients only |
| [ImageMagick](https://github.com/bincfi/bincfi-images/blob/main/images/imagemagick/README.md) | 7.1.1.43 | `docker pull ghcr.io/bincfi/imagemagick` | Pass CLI arguments directly |
| [OpenSSH](https://github.com/bincfi/bincfi-images/blob/main/images/ssh/README.md) | 10.0p1 | `docker pull ghcr.io/bincfi/ssh` | Listener only, no accounts provisioned |
| [FastAPI example](https://github.com/bincfi/bincfi-images/blob/main/images/pyapp/README.md) | 0.115.11 | `docker pull ghcr.io/bincfi/pyapp` | Uvicorn on port 8000 |

The [bincfi-images releases](https://github.com/bincfi/bincfi-images/releases)
list the exact versions and digests, with a test report and an SPDX inventory
for each image, and the corresponding sources.

## Run a service locally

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

The documented program runs in **deny** mode. Libraries missing from the
prepared store cannot load. Node opts in to V8 before prewarming. binCFI
does not check dynamically generated JIT code. The OpenSSH checks cover the
listener and banner only. Extra modules
therefore need an image of their own. The upstream entrypoint script, health
checks and commands you run with `docker exec` can run outside binCFI. Keep the
default entrypoint, and read the
[compatibility contract](https://github.com/bincfi/bincfi-images/blob/main/docs/compatibility.md)
before replacing an image you already use.

For another service or extra modules, [harden your own image](../../docker.md).
To compare original and protected services built locally, use the
[service recipes](../services.md).
