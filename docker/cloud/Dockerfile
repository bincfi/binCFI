# SPDX-License-Identifier: BSD-2-Clause
# One Ubuntu 24.04 service per image, using the packages from bincfi-eval.
ARG TOOLKIT=bincfi-toolkit:phase-b
ARG SERVICE=nginx
FROM ${TOOLKIT} AS toolkit
FROM ubuntu:24.04 AS base
RUN apt-get update
ENTRYPOINT ["/opt/bincfi/tini", "--", "/opt/bincfi/launch"]

FROM base AS nginx
RUN apt-get install -y --no-install-recommends nginx && printf 'Hello from binCFI\n' > /var/www/html/index.html
COPY nginx.conf /etc/nginx/nginx.conf
EXPOSE 8080
STOPSIGNAL SIGQUIT
CMD ["/usr/sbin/nginx", "-e", "stderr", "-g", "daemon off;"]

FROM base AS redis
RUN apt-get install -y --no-install-recommends redis-server
EXPOSE 6379
CMD ["/usr/bin/redis-server", "--bind", "127.0.0.1", "--dir", "/tmp", "--save", "", "--appendonly", "no"]

FROM base AS valkey
RUN apt-get install -y --no-install-recommends valkey-server
EXPOSE 6379
CMD ["/usr/bin/valkey-server", "--bind", "127.0.0.1", "--dir", "/tmp", "--save", "", "--appendonly", "no"]

FROM base AS memcached
RUN apt-get install -y --no-install-recommends memcached
EXPOSE 11211
CMD ["/usr/bin/memcached", "-l", "127.0.0.1", "-U", "0", "-t", "4"]

FROM ${SERVICE} AS prepare
ARG SERVICE
COPY --from=toolkit /opt/bincfi /opt/bincfi
RUN case "$SERVICE" in \
        nginx) program=/usr/sbin/nginx ;; \
        redis|valkey) program=/usr/bin/$SERVICE-server ;; \
        memcached) program=/usr/bin/memcached ;; \
        *) exit 2 ;; \
    esac && /opt/bincfi/prepare "$program"

FROM ${SERVICE} AS wait
COPY --from=toolkit /opt/bincfi /opt/bincfi
COPY --from=prepare /lib64/ld-bincfi64.so.2 /lib64/ld-bincfi64.so.2
COPY --from=prepare --chown=65534:65534 /var/lib/bincfi /var/lib/bincfi
ENV BINCFI_STORE=/var/lib/bincfi BINCFI_UNINSTRUMENTED=wait BINCFI_LOG=stderr
USER 65534:65534
