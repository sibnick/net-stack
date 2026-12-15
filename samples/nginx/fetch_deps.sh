#!/bin/sh
# Fetch the external port libraries for the nginx sample and apply the
# NetKraft backend patch to lib-nginx. Idempotent: existing clones are
# refreshed instead of re-cloned.
set -eu

SAMPLE_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
LIBS_DIR="$SAMPLE_DIR/workdir/libs"
NGINX_PATCH="$SAMPLE_DIR/patches/lib-nginx-netkraft-backend.patch"
EPOLL_PATCH="$SAMPLE_DIR/patches/lib-nginx-epoll-event-method.patch"

NGINX_REV=stable   # lib-nginx port branch (nginx 1.15.6 sources)
MUSL_REV=staging   # musl libc port branch

mkdir -p "$LIBS_DIR"

clone_or_update() {
	name=$1 url=$2 rev=$3
	if [ -d "$LIBS_DIR/$name/.git" ]; then
		git -C "$LIBS_DIR/$name" fetch --depth 1 origin "$rev"
		git -C "$LIBS_DIR/$name" checkout -q -f FETCH_HEAD
	else
		git clone --depth 1 -b "$rev" "$url" "$LIBS_DIR/$name"
	fi
}

clone_or_update nginx https://github.com/unikraft/lib-nginx.git "$NGINX_REV"
clone_or_update musl https://github.com/unikraft/lib-musl.git "$MUSL_REV"

# Apply the NetKraft backend patch: drop the libnginx selects for
# lwip, pthread-embedded, and uktime. nginx socket calls then land on
# the NetKraft AF_INET posix driver registered by posix_netsock_abi.c.
git -C "$LIBS_DIR/nginx" checkout -q -- Config.uk Makefile.uk include/ngx_auto_config.h ngx_modules.c
git -C "$LIBS_DIR/nginx" apply "$NGINX_PATCH"

# Apply the epoll event-method patch: set NGX_HAVE_EPOLL, compile
# ngx_epoll_module.c, and register the module in ngx_modules.c. The
# epoll method replaces the select path, which pays an O(N) epoll set
# rebuild per call on this core. Set NGINX_NK_EPOLL=0 to keep the
# select module only. [Ticket c2bcedcfb0]
if [ "${NGINX_NK_EPOLL:-1}" != 0 ]; then
	git -C "$LIBS_DIR/nginx" apply "$EPOLL_PATCH"
fi
echo "netkraft-nginx: deps ready under $LIBS_DIR (nginx port patched for NetKraft)"