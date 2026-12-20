#!/bin/sh
# Fetch the external port libraries for the nginx sample and apply the
# NetKraft backend patch to lib-nginx. Idempotent: existing clones are
# refreshed instead of re-cloned.
set -eu

SAMPLE_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
LIBS_DIR="$SAMPLE_DIR/workdir/libs"
LTS_ADAPT="$SAMPLE_DIR/patches/lib-nginx-lts-1.28.3.patch"
NGINX_PATCH="$SAMPLE_DIR/patches/lib-nginx-netkraft-backend.patch"
EPOLL_PATCH="$SAMPLE_DIR/patches/lib-nginx-epoll-event-method.patch"

NGINX_REV=stable   # lib-nginx port branch, adapted to nginx 1.28.3 below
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

# Reset the port working tree, so re-runs stay idempotent after the
# patches below have been applied.
git -C "$LIBS_DIR/nginx" checkout -qf -- .
# The patches add new files (untracked): drop them too, so a
# re-run re-applies cleanly. [Ticket e7c1f0fea0]
git -C "$LIBS_DIR/nginx" clean -qfd

# Apply the LTS adaptation patch: bump the port's nginx tarball from
# the EOL 1.15.6 to legacy LTS 1.28.3 (version pin and source list).
# [Ticket 123dcf1b00]
git -C "$LIBS_DIR/nginx" apply "$LTS_ADAPT"

# Apply the NetKraft backend patch: drop the libnginx selects for
# lwip, pthread-embedded, and uktime. nginx socket calls then land on
# the NetKraft AF_INET posix driver registered by posix_netsock_abi.c.
git -C "$LIBS_DIR/nginx" apply "$NGINX_PATCH"

# Apply the epoll event-method patch: set NGX_HAVE_EPOLL, compile
# ngx_epoll_module.c, and register the module in ngx_modules.c. The
# epoll method replaces the select path, which pays an O(N) epoll set
# rebuild per call on this core. The sample drains the stack inline
# from the epoll wait path [Ticket aee47b1377], so the select
# fallback (NGINX_NK_EPOLL=0) is no longer supported: with no pump
# thread, a select-only nginx never moves the stack. [Ticket c2bcedcfb0]
if [ "${NGINX_NK_EPOLL:-1}" != 0 ]; then
	git -C "$LIBS_DIR/nginx" apply "$EPOLL_PATCH"
fi

# Apply the core inline-poll patch [Ticket aee47b1377]: the pinned
# core's posix-poll epoll gains a weak call site for the NetKraft
# inline drain, so the nginx event loop moves the stack itself inside
# epoll_wait and the sample needs no pump thread. It edits the shared
# core store at <repo>/.unikraft/unikraft, the same flow and pin the
# Spring Boot sample uses for its core worker patch.
CORE_DIR=$(CDPATH= cd -- "$SAMPLE_DIR/../.." && pwd)/.unikraft/unikraft
CORE_PATCH="$SAMPLE_DIR/patches/core-epoll-inline-poll.patch"
if git -C "$CORE_DIR" apply --reverse --check "$CORE_PATCH" 2>/dev/null; then
	echo "netkraft-nginx: core inline-poll patch already applied"
else
	git -C "$CORE_DIR" apply "$CORE_PATCH"
	echo "netkraft-nginx: applied core inline-poll patch"
fi

# Core deferred TX kick patch [Ticket 9708d7c1cd]: the pinned virtio
# driver notifies the host per submitted frame. The patch defers the
# doorbell to virtio_netdev_tx_flush, which the NetKraft shim rings
# once per submitted batch, so a drain round or send op costs one
# notify. The shim detects the symbol through a weak extern, so an
# unpatched core stays correct with per-frame notifies. Same file as
# samples/go-httpbin ships. Idempotent: skip when applied.
CORE_KICK_PATCH="$SAMPLE_DIR/patches/core-virtio-deferred-kick.patch"
if git -C "$CORE_DIR" apply --reverse --check "$CORE_KICK_PATCH" 2>/dev/null; then
	echo "netkraft-nginx: core deferred-kick patch already applied"
else
	git -C "$CORE_DIR" apply "$CORE_KICK_PATCH"
	echo "netkraft-nginx: applied core deferred-kick patch"
fi

# Core PIT block-underflow patch [Ticket fdbcf2a4d4]: the pinned KVM
# clock block path subtracts an expired deadline unsigned. The wrap
# arms the PIT for its full 65535-tick range, so a short park slice
# sleeps 54.9 ms. The patch returns on an expired deadline. Same file
# as samples/go-httpbin ships. Idempotent: skip when applied.
CORE_PIT_PATCH="$SAMPLE_DIR/patches/core-pit-block-underflow.patch"
if git -C "$CORE_DIR" apply --reverse --check "$CORE_PIT_PATCH" 2>/dev/null; then
	echo "netkraft-nginx: core pit-block-underflow patch already applied"
else
	git -C "$CORE_DIR" apply "$CORE_PIT_PATCH"
	echo "netkraft-nginx: applied core pit-block-underflow patch"
fi
echo "netkraft-nginx: deps ready under $LIBS_DIR (nginx port patched for NetKraft)"