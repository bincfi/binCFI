#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Build a private Python and toolchain prefix. binCFI calls gcc -S and as only.
set -eu
cd /opt/bincfi
mkdir -p tools
cp /usr/local/bin/python3.12 bin/
cp /usr/local/lib/libpython3.12.so.1.0 lib/
cp -r /usr/local/lib/python3.12/. lib/python3.12/
# Omit the builder's packaging tools and their caches.
find lib/python3.12 -type d -name __pycache__ -prune -exec rm -r {} +
rm -r lib/python3.12/ensurepip lib/python3.12/site-packages/pip*
cp /usr/bin/tini .
cp /usr/bin/as tools/as
cp /usr/bin/gcc tools/gcc
cp "$(gcc -print-prog-name=cc1)" tools/cc1

# Keep glibc and its loader entirely in the application image. The private
# RPATH applies to these tools alone, including Python's extension modules.
ldd tools/* bin/python3.12 lib/python3.12/lib-dynload/*.so |
    awk '/=> \// {print $3}' | sort -u | while read -r path; do
        case "$(basename "$path")" in
            libc.so.*|libm.so.*|libdl.so.*|libpthread.so.*|librt.so.*|libutil.so.*|libresolv.so.*|libpython*) continue ;;
        esac
        cp -L "$path" lib/
    done
for program in bin/python3.12 tools/*; do
    patchelf --force-rpath --set-rpath /opt/bincfi/lib "$program"
done
sed -i '1c#!/opt/bincfi/bin/python3.12 -I' bin/bincfi
mkdir licenses
cp /usr/share/common-licenses/* licenses/
for file in /usr/share/doc/*/copyright; do
    cp "$file" "licenses/$(basename "$(dirname "$file")").copyright"
done
