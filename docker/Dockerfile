# SPDX-License-Identifier: BSD-2-Clause
# Build with docker/ as the context. Copy /opt/bincfi into a glibc application image.
FROM python:3.12-slim-bookworm AS build
RUN test "$(uname -m)" = x86_64 && apt-get update && \
    apt-get install -y --no-install-recommends gcc binutils patchelf tini
ARG BINCFI_VERSION=0.4.0
RUN pip install --no-cache-dir --only-binary=:all: --no-compile --prefix=/opt/bincfi \
    "bincfi==${BINCFI_VERSION}" capstone==5.0.9 pyelftools==0.33
COPY bundle.sh /tmp/
RUN sh /tmp/bundle.sh
COPY prepare launch /opt/bincfi/

FROM debian:bookworm-slim
COPY --from=build /opt/bincfi /opt/bincfi
LABEL org.opencontainers.image.source="https://github.com/bincfi/binCFI"
ENV PATH="/opt/bincfi/tools:${PATH}"
RUN /opt/bincfi/bin/bincfi --version
ENTRYPOINT ["/opt/bincfi/bin/bincfi"]
CMD ["--help"]
