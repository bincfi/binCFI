# Pre-hardened images

Run any of **17 public images** on Linux amd64 with Docker. Each uses binCFI
0.5.0 with prewarm + deny. Docker downloads missing images from GHCR without
a login. The examples use [the default tag](#choose-a-tag).

These are unofficial modified builds by the binCFI project. They are not
affiliated with, endorsed or supported by the upstream projects.
[Report problems to us](https://github.com/bincfi/bincfi-images/issues), not
upstream. See [trademarks](#trademarks).

[Web servers & sites](#web) · [Caches](#caches) · [Databases](#databases) ·
[Apps & tools](#apps) · [Network services](#network)

Open a guide to see its commands. Numbers beside image names are GHCR tags.
Use Bash and disposable data for these
[research builds](https://github.com/bincfi/binCFI/blob/main/SECURITY.md).
Run the check after startup. Web examples use curl. If the service is still initializing, retry the
check. Cleanup removes the demo container and its anonymous volumes.

**Upstream** images keep the official image conventions for tested configurations.
**Reference** images include sample Debian configurations. Each guide links to
the image's configuration and compatibility limits.

## Web servers & sites { #web }

<span id="__tabbed_1_1"></span>

<details class="image-demo" id="nginx" markdown="1" open>
<summary>NGINX 1.30.9 <span>Upstream</span></summary>

Look for **Welcome to nginx!** in the HTML or open [localhost:8080](http://127.0.0.1:8080/).

```bash
docker run -d --name bcidemo-nginx -p 127.0.0.1:8080:80 ghcr.io/bincfi/nginx
```

**Check**

```bash
curl -fsS --retry 10 --retry-connrefused --retry-delay 1 http://127.0.0.1:8080/
```

[Check the running process](#check-the-running-process) before cleanup.

**Clean up**

```bash
docker rm -fv bcidemo-nginx
```

[Configuration and limits](https://github.com/bincfi/bincfi-images/blob/main/images/nginx/README.md) · `docker pull ghcr.io/bincfi/nginx`

</details>

<details class="image-demo" id="apache" markdown="1">
<summary>Apache HTTP Server 2.4.72 <span>Upstream</span></summary>

The default Apache page contains **It works!**.

```bash
docker run -d --name bcidemo-apache -p 127.0.0.1:8081:80 ghcr.io/bincfi/apache
```

**Check**

```bash
curl -fsS --retry 10 --retry-connrefused --retry-delay 1 http://127.0.0.1:8081/
```

**Clean up**

```bash
docker rm -fv bcidemo-apache
```

[Configuration and limits](https://github.com/bincfi/bincfi-images/blob/main/images/apache/README.md) · `docker pull ghcr.io/bincfi/apache`

</details>

<details class="image-demo" id="haproxy" markdown="1">
<summary>HAProxy 3.2.31 <span>Upstream</span></summary>

Create a temporary configuration that replies `OK` without a backend. Run all steps in the same shell.

```bash
cfg=$(mktemp)
cat > "$cfg" <<'EOF'
global
    nbthread 2
defaults
    mode http
    timeout connect 2s
    timeout client 5s
    timeout server 5s
frontend demo
    bind :8080
    http-request return status 200 content-type text/plain string OK
EOF
chmod 644 "$cfg"
docker run -d --name bcidemo-haproxy -p 127.0.0.1:8082:8080 \
  -v "$cfg:/usr/local/etc/haproxy/haproxy.cfg:ro" ghcr.io/bincfi/haproxy
```

**Check**

```bash
curl -fsS --retry 10 --retry-connrefused --retry-delay 1 http://127.0.0.1:8082/
```

**Clean up**

```bash
docker rm -fv bcidemo-haproxy
rm -- "$cfg"
```

[Configuration and limits](https://github.com/bincfi/bincfi-images/blob/main/images/haproxy/README.md) · `docker pull ghcr.io/bincfi/haproxy`

</details>

<details class="image-demo" id="wordpress" markdown="1">
<summary>WordPress 7.2 <span>Upstream</span></summary>

Check for the [WordPress setup page](http://127.0.0.1:8083/wp-admin/setup-config.php) in the HTML. Completing installation requires a separate database.

```bash
docker run -d --name bcidemo-wordpress -p 127.0.0.1:8083:80 ghcr.io/bincfi/wordpress
```

**Check**

```bash
curl -fsS --retry 10 --retry-connrefused --retry-delay 1 http://127.0.0.1:8083/wp-admin/setup-config.php
```

**Clean up**

```bash
docker rm -fv bcidemo-wordpress
```

[Configuration and limits](https://github.com/bincfi/bincfi-images/blob/main/images/wordpress/README.md) · `docker pull ghcr.io/bincfi/wordpress`

</details>

## Caches { #caches }

<details class="image-demo" id="redis" markdown="1">
<summary>Redis 7.2.17 <span>Upstream</span></summary>

Send a ping inside the container. Expect `PONG`.

```bash
docker run -d --name bcidemo-redis ghcr.io/bincfi/redis
```

**Check**

```bash
docker exec bcidemo-redis redis-cli ping
```

**Clean up**

```bash
docker rm -fv bcidemo-redis
```

[Configuration and limits](https://github.com/bincfi/bincfi-images/blob/main/images/redis/README.md) · `docker pull ghcr.io/bincfi/redis`

</details>

<details class="image-demo" id="valkey" markdown="1">
<summary>Valkey 9.1.5 <span>Upstream</span></summary>

Send a ping inside the container. Expect `PONG`.

```bash
docker run -d --name bcidemo-valkey ghcr.io/bincfi/valkey
```

**Check**

```bash
docker exec bcidemo-valkey valkey-cli ping
```

**Clean up**

```bash
docker rm -fv bcidemo-valkey
```

[Configuration and limits](https://github.com/bincfi/bincfi-images/blob/main/images/valkey/README.md) · `docker pull ghcr.io/bincfi/valkey`

</details>

<details class="image-demo" id="memcached" markdown="1">
<summary>Memcached 1.6.47 <span>Upstream</span></summary>

Ask for the server version with a temporary BusyBox client. Expect a line starting with `VERSION`.

```bash
docker run -d --name bcidemo-memcached ghcr.io/bincfi/memcached
```

**Check**

```bash
docker run --rm --network container:bcidemo-memcached busybox:1.37 \
  sh -c 'printf "version\r\nquit\r\n" | nc 127.0.0.1 11211'
```

**Clean up**

```bash
docker rm -fv bcidemo-memcached
```

[Configuration and limits](https://github.com/bincfi/bincfi-images/blob/main/images/memcached/README.md) · `docker pull ghcr.io/bincfi/memcached`

</details>

## Databases { #databases }

These demos use OpenSSL to generate temporary passwords and keep database
ports private. Initialization can take a minute. Run the SQL check once the
database accepts TCP connections. Each query should return **42**.

<details class="image-demo" id="postgresql" markdown="1">
<summary>PostgreSQL 17.12 <span>Upstream</span></summary>

Connect as `postgres` from inside the container.

```bash
docker run -d --name bcidemo-postgresql \
  -e POSTGRES_PASSWORD="$(openssl rand -hex 16)" ghcr.io/bincfi/postgresql
```

**Check**

```bash
docker exec bcidemo-postgresql sh -c '
  PGPASSWORD="$POSTGRES_PASSWORD" psql -U postgres -h 127.0.0.1 -c "SELECT 6 * 7 AS answer;"'
```

**Clean up**

```bash
docker rm -fv bcidemo-postgresql
```

[Configuration and limits](https://github.com/bincfi/bincfi-images/blob/main/images/postgresql/README.md) · `docker pull ghcr.io/bincfi/postgresql`

</details>

<details class="image-demo" id="mysql" markdown="1">
<summary>MySQL 8.4.13.1 <span>Upstream</span></summary>

Connect as `root` from inside the container.

```bash
docker run -d --name bcidemo-mysql \
  -e MYSQL_ROOT_PASSWORD="$(openssl rand -hex 16)" ghcr.io/bincfi/mysql
```

**Check**

```bash
docker exec bcidemo-mysql sh -c '
  MYSQL_PWD="$MYSQL_ROOT_PASSWORD" mysql -uroot -h 127.0.0.1 -e "SELECT 6 * 7 AS answer;"'
```

**Clean up**

```bash
docker rm -fv bcidemo-mysql
```

[Configuration and limits](https://github.com/bincfi/bincfi-images/blob/main/images/mysql/README.md) · `docker pull ghcr.io/bincfi/mysql`

</details>

<details class="image-demo" id="mariadb" markdown="1">
<summary>MariaDB 11.4.14 <span>Upstream</span></summary>

Connect as `root` from inside the container.

```bash
docker run -d --name bcidemo-mariadb \
  -e MARIADB_ROOT_PASSWORD="$(openssl rand -hex 16)" ghcr.io/bincfi/mariadb
```

**Check**

```bash
docker exec bcidemo-mariadb sh -c '
  MYSQL_PWD="$MARIADB_ROOT_PASSWORD" mariadb -uroot -h 127.0.0.1 -e "SELECT 6 * 7 AS answer;"'
```

**Clean up**

```bash
docker rm -fv bcidemo-mariadb
```

[Configuration and limits](https://github.com/bincfi/bincfi-images/blob/main/images/mariadb/README.md) · `docker pull ghcr.io/bincfi/mariadb`

</details>

## Apps & tools { #apps }

<details class="image-demo" id="node" markdown="1">
<summary>Node.js 22.24.0 <span>Upstream</span></summary>

Run JavaScript as the unprivileged `node` user. V8 JIT is enabled. This prints `42` and exits.

```bash
docker run --rm --user node ghcr.io/bincfi/node node -e 'console.log(6 * 7)'
```

[Configuration and limits](https://github.com/bincfi/bincfi-images/blob/main/images/node/README.md) · `docker pull ghcr.io/bincfi/node`

</details>

<details class="image-demo" id="pyapp" markdown="1">
<summary>FastAPI example 0.115.11 <span>Reference</span></summary>

Ask the sample FastAPI application to square 7. Expect `{"value":49}`.

```bash
docker run -d --name bcidemo-pyapp -p 127.0.0.1:8084:8000 ghcr.io/bincfi/pyapp
```

**Check**

```bash
curl -fsS --retry 10 --retry-connrefused --retry-delay 1 http://127.0.0.1:8084/square/7
```

**Clean up**

```bash
docker rm -fv bcidemo-pyapp
```

[Configuration and limits](https://github.com/bincfi/bincfi-images/blob/main/images/pyapp/README.md) · `docker pull ghcr.io/bincfi/pyapp`

</details>

<details class="image-demo" id="imagemagick" markdown="1">
<summary>ImageMagick 7.1.1.43 <span>Reference</span></summary>

Resize a generated red rectangle in memory. The command prints `2x1` and exits.

```bash
docker run --rm ghcr.io/bincfi/imagemagick \
  -size 8x4 xc:red -resize '2x1!' -format '%wx%h' info:
```

[Configuration and limits](https://github.com/bincfi/bincfi-images/blob/main/images/imagemagick/README.md) · `docker pull ghcr.io/bincfi/imagemagick`

</details>

## Network services { #network }

A temporary BusyBox container shares the server's network so the client can
reach it on loopback. These examples publish no host ports.

<details class="image-demo" id="bind9" markdown="1">
<summary>BIND 9 9.20.30 <span>Reference</span></summary>

Query the authoritative example zone. Look for `192.0.2.10` in the answer.

```bash
docker run -d --name bcidemo-bind9 ghcr.io/bincfi/bind9
```

**Check**

```bash
docker run --rm --network container:bcidemo-bind9 busybox:1.37 \
  nslookup -type=A www.example.test 127.0.0.1
```

**Clean up**

```bash
docker rm -fv bcidemo-bind9
```

[Configuration and limits](https://github.com/bincfi/bincfi-images/blob/main/images/bind9/README.md) · `docker pull ghcr.io/bincfi/bind9`

</details>

<details class="image-demo" id="unbound" markdown="1">
<summary>Unbound 1.26.3 <span>Reference</span></summary>

Query the local example zone. Look for `192.0.2.10` in the answer.

```bash
docker run -d --name bcidemo-unbound ghcr.io/bincfi/unbound
```

**Check**

```bash
docker run --rm --network container:bcidemo-unbound busybox:1.37 \
  nslookup -type=A www.example.test 127.0.0.1
```

**Clean up**

```bash
docker rm -fv bcidemo-unbound
```

[Configuration and limits](https://github.com/bincfi/bincfi-images/blob/main/images/unbound/README.md) · `docker pull ghcr.io/bincfi/unbound`

</details>

<details class="image-demo" id="squid" markdown="1">
<summary>Squid 6.13 <span>Reference</span></summary>

Start a temporary HTTP server in the client container and fetch its page through the local proxy. Expect `OK`.

```bash
docker run -d --name bcidemo-squid ghcr.io/bincfi/squid
```

**Check**

```bash
docker run --rm --network container:bcidemo-squid busybox:1.37 sh -ec '
  echo OK > /tmp/index.html
  httpd -p 8000 -h /tmp
  http_proxy=http://127.0.0.1:3128 wget -qO- http://127.0.0.1:8000/'
```

**Clean up**

```bash
docker rm -fv bcidemo-squid
```

[Configuration and limits](https://github.com/bincfi/bincfi-images/blob/main/images/squid/README.md) · `docker pull ghcr.io/bincfi/squid`

</details>

<details class="image-demo" id="ssh" markdown="1">
<summary>OpenSSH 10.0p1 <span>Reference</span></summary>

Read the listener banner. Expect a line beginning with `SSH-2.0-OpenSSH`. The image provisions no login accounts. The `10.0p1` image reported `10.0p2` in its Debian server banner during testing.

```bash
docker run -d --name bcidemo-ssh ghcr.io/bincfi/ssh
```

**Check**

```bash
docker run --rm --network container:bcidemo-ssh busybox:1.37 \
  sh -c 'nc -w 3 127.0.0.1 22 | head -n 1'
```

**Clean up**

```bash
docker rm -fv bcidemo-ssh
```

[Configuration and limits](https://github.com/bincfi/bincfi-images/blob/main/images/ssh/README.md) · `docker pull ghcr.io/bincfi/ssh`

</details>

## Check the running process

Before cleanup, inspect the NGINX demo. Look for the binCFI loader
`/lib64/ld-bincfi64.so.2` in the server command.

```bash
docker top bcidemo-nginx
```

## Choose a tag

The [image releases](https://github.com/bincfi/bincfi-images/releases) include
versions, digests, test reports, SPDX inventories and corresponding sources.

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

## Trademarks { #trademarks }

Product names are trademarks of their respective owners and only identify the
original software.

Redis is a registered trademark of Redis Ltd. Any rights therein are reserved
to Redis Ltd.

Postgres, PostgreSQL and the Slonik Logo are trademarks or registered
trademarks of the PostgreSQL Community Association of Canada.
