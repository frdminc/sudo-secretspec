/* SPDX-License-Identifier: GPL-2.0-only OR BSD-2-Clause */
/* Wire format shared by observer_linux.bpf.c and observer_linux.c. */
#ifndef SUDO_SECRETSPEC_OBSERVER_LINUX_H
#define SUDO_SECRETSPEC_OBSERVER_LINUX_H

#define PATH_BYTES 4096		/* power of two; offsets are masked with it */
#define NAME_BYTES 256		/* NAME_MAX + NUL */
#define MAX_DEPTH 128		/* directory levels followed per path */
#define PENDING_ENTRIES 128	/* concurrent watched operations */
#define RING_BYTES (4 * 1024 * 1024)

enum { OP_UNLINK = 1, OP_RMDIR = 2, OP_RENAME = 3 };

/* watch.flags */
#define WATCH_ROOT 1		/* the vault directory: contains and is watched */
#define WATCH_ANCESTOR 2	/* matters only when itself removed or renamed */
#define WATCH_CANARY 4		/* the observer's private self-test directory */

/* path metadata flags */
#define PATH_PRESENT 1
#define PATH_TRUNCATED 2
#define PATH_DISCONNECTED 4

enum { BUF_EXE, BUF_SRC_FS, BUF_SRC_ACTOR, BUF_DST_FS, BUF_DST_ACTOR, BUFS };

struct watch_key {
	__u64 ino;
	__u32 dev;
	__u32 pad;
};

struct watch {
	__u32 flags;
	__u32 index;
};

struct control {
	__u32 self_tgid;
	__u32 resolving;
	struct watch_key identified;
	__u32 identified_ok;
	__u32 pad;
	__u64 seen;		/* successful unlink/rmdir/rename, host wide */
	__u64 canary_seen;
	__u64 ring_drops;
	__u64 pending_failures;
};

struct path_meta {
	__u32 len;		/* bytes of NUL-terminated names, leaf first */
	__u32 flags;
	__u32 match;		/* watch index + 1 of the root met on the walk */
	__u32 match_len;	/* bytes collected below that root */
};

struct event_header {
	__u64 ktime_ns;
	__u32 pid;
	__u32 tid;
	__u32 uid;		/* effective */
	__u32 ruid;
	__u32 op;
	__u32 rename_flags;
	__u32 mnt_ns;
	__u32 canary;
	__u32 self[2];		/* watch index + 1 when the target is watched */
	struct path_meta meta[BUFS];
};

struct pending_key {
	__u64 task;
	__u32 op;
	__u32 depth;
};

struct path_buf {
	char data[PATH_BYTES + NAME_BYTES];
};

struct pending {
	struct event_header h;
	struct path_buf buf[BUFS];
};

#endif
