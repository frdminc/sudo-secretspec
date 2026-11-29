// SPDX-License-Identifier: GPL-2.0-only OR BSD-2-Clause
/*
 * Event-time attribution of successful unlink, rmdir and rename operations
 * that touch the vault. Everything is read in the context of the acting task,
 * so a process that exits immediately afterwards is still identified. Command
 * lines, environments and file contents are never read.
 *
 * security_path_*  remembers the mount each looked-up name was reached through.
 * vfs_* entry      decides relevance by inode identity (independent of mount
 *                  namespaces, bind mounts and relative names) and snapshots
 *                  paths before the dentries move.
 * vfs_* return     publishes the snapshot only when the operation returned 0.
 *
 * Two equivalent hook sets exist and the loader enables exactly one: fentry and
 * fexit (cheaper; arm64 needs Linux 6.4, which added the ftrace direct calls
 * a BPF trampoline attaches through) and kprobe and kretprobe (older arm64).
 */
#include <linux/types.h>
#include <linux/bpf.h>
#include <linux/ptrace.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_tracing.h>
#include "observer_linux.h"

/* Minimal CO-RE views of kernel types; offsets are relocated at load time. */
#pragma clang attribute push(__attribute__((preserve_access_index)), apply_to = record)
struct super_block { __u32 s_dev; };
struct inode { unsigned long i_ino; struct super_block *i_sb; };
struct qstr { const unsigned char *name; };
struct dentry { struct dentry *d_parent; struct qstr d_name; struct inode *d_inode; };
struct vfsmount { struct dentry *mnt_root; };
struct mount { struct mount *mnt_parent; struct dentry *mnt_mountpoint; struct vfsmount mnt; };
struct path { struct vfsmount *mnt; struct dentry *dentry; };
struct file { struct path f_path; };
struct mm_struct { struct file *exe_file; };
struct ns_common { unsigned int inum; };
struct mnt_namespace { struct ns_common ns; };
struct nsproxy { struct mnt_namespace *mnt_ns; };
typedef struct { __u32 val; } kuid_t;
struct cred { kuid_t uid; kuid_t euid; };
struct task_struct { struct mm_struct *mm; struct nsproxy *nsproxy; const struct cred *cred; };
struct renamedata { struct dentry *old_dentry; struct dentry *new_dentry; unsigned int flags; };
#pragma clang attribute pop

char LICENSE[] SEC("license") = "Dual BSD/GPL";

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct control);
} control_map SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 256);
	__type(key, struct watch_key);
	__type(value, struct watch);
} watches SEC(".maps");

/*
 * Per task: the mounts through which it looked up its operands, and how deeply
 * each operation is nested (stacked filesystems call vfs_* from within vfs_*).
 * Entry and return programs pair on (task, operation, depth).
 */
struct stash {
	__u64 dentry[2];
	__u64 mnt[2];
	__u32 depth[OP_RENAME + 1];
};

struct {
	__uint(type, BPF_MAP_TYPE_TASK_STORAGE);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__type(key, int);
	__type(value, struct stash);
} stashes SEC(".maps");


struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, PENDING_ENTRIES);
	__type(key, struct pending_key);
	__type(value, struct pending);
} pendings SEC(".maps");

/* Only a correctly sized source for new pendings entries. */
struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct pending);
} blank SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, RING_BYTES);
} events SEC(".maps");

static __always_inline struct control *ctl(void)
{
	__u32 zero = 0;

	return bpf_map_lookup_elem(&control_map, &zero);
}

static __always_inline void identity(struct dentry *d, struct watch_key *key)
{
	struct inode *inode = BPF_CORE_READ(d, d_inode);

	key->ino = 0;
	key->dev = 0;
	key->pad = 0;
	if (!inode)
		return;
	key->ino = BPF_CORE_READ(inode, i_ino);
	key->dev = BPF_CORE_READ(inode, i_sb, s_dev);
}

static __always_inline struct watch *watched(struct dentry *d)
{
	struct watch_key key;

	identity(d, &key);
	if (!key.ino)
		return 0;
	return bpf_map_lookup_elem(&watches, &key);
}

/* ---- relevance (no names collected) ---------------------------------- */

struct check {
	struct dentry *d;
	struct mount *m;
	__u32 hit;
};

static long check_fs(__u32 i, struct check *c)
{
	struct dentry *d = c->d;
	struct watch *w = watched(d);
	struct dentry *parent;

	if (w && (w->flags & (WATCH_ROOT | WATCH_CANARY))) {
		c->hit = w->flags;
		return 1;
	}
	parent = BPF_CORE_READ(d, d_parent);
	if (parent == d)
		return 1;
	c->d = parent;
	return 0;
}

static long check_mounts(__u32 i, struct check *c)
{
	struct dentry *d = c->d;
	struct mount *m = c->m;
	struct watch *w = watched(d);
	struct dentry *parent;

	if (w && (w->flags & (WATCH_ROOT | WATCH_CANARY))) {
		c->hit = w->flags;
		return 1;
	}
	if (d == BPF_CORE_READ(m, mnt.mnt_root)) {
		struct mount *up = BPF_CORE_READ(m, mnt_parent);

		if (up == m)
			return 1;
		c->d = BPF_CORE_READ(m, mnt_mountpoint);
		c->m = up;
		return 0;
	}
	parent = BPF_CORE_READ(d, d_parent);
	if (parent == d)
		return 1;
	c->d = parent;
	return 0;
}

static __always_inline __u32 relevance(struct dentry *d, struct mount *m)
{
	struct check c = { .d = d, .m = m };
	struct watch *w = watched(d);

	if (w)
		return w->flags;
	bpf_loop(MAX_DEPTH, check_fs, &c, 0);
	if (!c.hit && m) {
		c.d = d;
		bpf_loop(MAX_DEPTH, check_mounts, &c, 0);
	}
	return c.hit;
}

/* ---- path snapshots --------------------------------------------------- */

struct walk {
	struct path_buf *buf;
	struct dentry *d;
	struct mount *m;
	__u32 off;
	__u32 flags;
	__u32 match;
	__u32 match_len;
	__u32 done;
};

static __always_inline int append(struct walk *w, struct dentry *d)
{
	const unsigned char *name = BPF_CORE_READ(d, d_name.name);
	__u32 off = w->off;
	long n;

	if (off >= PATH_BYTES) {
		w->flags |= PATH_TRUNCATED;
		return -1;
	}
	off &= PATH_BYTES - 1;
	n = bpf_probe_read_kernel_str(&w->buf->data[off], NAME_BYTES, name);
	if (n <= 0 || n > NAME_BYTES) {
		w->flags |= PATH_TRUNCATED;
		return -1;
	}
	w->off = off + n;
	return 0;
}

/* Parent chain inside one filesystem, stopping at the vault directory. */
static long walk_fs(__u32 i, struct walk *w)
{
	struct dentry *d = w->d;
	struct watch *x = watched(d);
	struct dentry *parent;

	if (x && (x->flags & (WATCH_ROOT | WATCH_CANARY))) {
		w->match = x->index + 1;
		w->match_len = w->off;
		w->done = 1;
		return 1;
	}
	parent = BPF_CORE_READ(d, d_parent);
	if (parent == d) {
		w->done = 1;
		return 1;
	}
	if (append(w, d))
		return 1;
	w->d = parent;
	return 0;
}

/* The path as the acting task's mount namespace sees it. */
static long walk_mounts(__u32 i, struct walk *w)
{
	struct dentry *d = w->d;
	struct mount *m = w->m;
	struct watch *x = watched(d);
	struct dentry *parent;

	if (x && !w->match && (x->flags & (WATCH_ROOT | WATCH_CANARY))) {
		w->match = x->index + 1;
		w->match_len = w->off;
	}
	if (d == BPF_CORE_READ(m, mnt.mnt_root)) {
		struct mount *up = BPF_CORE_READ(m, mnt_parent);

		if (up == m) {
			w->done = 1;
			return 1;
		}
		w->d = BPF_CORE_READ(m, mnt_mountpoint);
		w->m = up;
		return 0;
	}
	parent = BPF_CORE_READ(d, d_parent);
	if (append(w, d))
		return 1;
	if (parent == d) {
		w->flags |= PATH_DISCONNECTED;
		w->done = 1;
		return 1;
	}
	w->d = parent;
	return 0;
}

static __always_inline void finish_walk(struct walk *w, struct path_meta *meta)
{
	meta->len = w->off;
	meta->flags = w->flags | PATH_PRESENT | (w->done ? 0 : PATH_TRUNCATED);
	meta->match = w->match;
	meta->match_len = w->match_len;
}

#define SNAPSHOT_FS(p, slot, dentry)						\
	do {									\
		struct walk w = { .d = (dentry), .buf = &(p)->buf[slot] };	\
		bpf_loop(MAX_DEPTH, walk_fs, &w, 0);				\
		finish_walk(&w, &(p)->h.meta[slot]);				\
	} while (0)

#define SNAPSHOT_MOUNTS(p, slot, dentry, mount_ptr)				\
	do {									\
		struct walk w = { .d = (dentry), .m = (mount_ptr),		\
				  .buf = &(p)->buf[slot] };			\
		bpf_loop(MAX_DEPTH, walk_mounts, &w, 0);			\
		finish_walk(&w, &(p)->h.meta[slot]);				\
	} while (0)

static __always_inline struct mount *real_mount(struct vfsmount *vfsmnt)
{
	if (!vfsmnt)
		return 0;
	return (void *)vfsmnt - bpf_core_field_offset(struct mount, mnt);
}

static __always_inline struct mount *stashed_mount(struct stash *s, struct dentry *d)
{
	if (!s || !d)
		return 0;
	if (s->dentry[0] == (__u64)d)
		return real_mount((struct vfsmount *)s->mnt[0]);
	if (s->dentry[1] == (__u64)d)
		return real_mount((struct vfsmount *)s->mnt[1]);
	return 0;
}

static __always_inline void count_failure(void)
{
	struct control *c = ctl();

	if (c)
		__sync_fetch_and_add(&c->pending_failures, 1);
}

static __always_inline int begin(__u32 op, struct dentry *src, struct dentry *dst,
				 __u32 rename_flags)
{
	struct task_struct *task = bpf_get_current_task_btf();
	struct stash *s = bpf_task_storage_get(&stashes, task, 0,
					       BPF_LOCAL_STORAGE_GET_F_CREATE);
	struct pending_key key = {};
	struct mount *src_mnt, *dst_mnt;
	struct pending *p, *template;
	struct watch *w;
	struct file *exe;
	__u32 hit, depth, zero = 0;
	__u64 id;

	if (op > OP_RENAME)
		return 0;
	if (!s) {
		count_failure();
		return 0;
	}
	/* Counted for every call, relevant or not, so returns pair up. */
	depth = ++s->depth[op];
	id = bpf_get_current_pid_tgid();
	key.task = id;
	key.op = op;
	key.depth = depth;
	/*
	 * An entry already in this slot never saw its return program (a
	 * kretprobe can run out of instances). Its outcome is unknown, and
	 * this call's return must not publish it: drop it and count the loss,
	 * for every call, relevant or not.
	 */
	if (bpf_map_lookup_elem(&pendings, &key) &&
	    !bpf_map_delete_elem(&pendings, &key))
		count_failure();
	if (!src)
		return 0;
	src_mnt = stashed_mount(s, src);
	dst_mnt = stashed_mount(s, dst);
	hit = relevance(src, src_mnt);
	if (dst)
		hit |= relevance(dst, dst_mnt);
	if (!hit)
		return 0;

	template = bpf_map_lookup_elem(&blank, &zero);
	if (!template || bpf_map_update_elem(&pendings, &key, template, BPF_ANY)) {
		count_failure();
		return 0;
	}
	p = bpf_map_lookup_elem(&pendings, &key);
	if (!p)
		return 0;
	__builtin_memset(&p->h, 0, sizeof(p->h));
	p->h.ktime_ns = bpf_ktime_get_ns();
	p->h.pid = id >> 32;
	p->h.tid = (__u32)id;
	p->h.uid = BPF_CORE_READ(task, cred, euid.val);
	p->h.ruid = BPF_CORE_READ(task, cred, uid.val);
	p->h.op = op;
	p->h.rename_flags = rename_flags;
	p->h.mnt_ns = BPF_CORE_READ(task, nsproxy, mnt_ns, ns.inum);
	p->h.canary = !!(hit & WATCH_CANARY);

	exe = BPF_CORE_READ(task, mm, exe_file);
	if (exe) {
		struct dentry *exe_dentry = BPF_CORE_READ(exe, f_path.dentry);
		struct mount *exe_mnt = real_mount(BPF_CORE_READ(exe, f_path.mnt));

		if (exe_dentry && exe_mnt)
			SNAPSHOT_MOUNTS(p, BUF_EXE, exe_dentry, exe_mnt);
	}

	w = watched(src);
	if (w)
		p->h.self[0] = w->index + 1;
	SNAPSHOT_FS(p, BUF_SRC_FS, src);
	if (src_mnt)
		SNAPSHOT_MOUNTS(p, BUF_SRC_ACTOR, src, src_mnt);
	if (dst) {
		w = watched(dst);
		if (w)
			p->h.self[1] = w->index + 1;
		SNAPSHOT_FS(p, BUF_DST_FS, dst);
		if (dst_mnt)
			SNAPSHOT_MOUNTS(p, BUF_DST_ACTOR, dst, dst_mnt);
	}
	return 0;
}

#define EMIT_PATH(slot)								\
	do {									\
		__u32 n = p->h.meta[slot].len;					\
		/* One bound on one register: 6.1 loses it across copies. */	\
		barrier_var(n);							\
		if (n <= sizeof(p->buf[slot].data)) {				\
			bpf_dynptr_write(&ptr, off, p->buf[slot].data, n, 0);	\
			off += n;						\
		}								\
	} while (0)

#define PATH_LENGTH(slot)							\
	do {									\
		__u32 n = p->h.meta[slot].len;					\
		if (n <= sizeof(p->buf[slot].data))				\
			total += n;						\
	} while (0)

static __always_inline int finish(__u32 op, int ok)
{
	struct task_struct *task = bpf_get_current_task_btf();
	struct stash *s = bpf_task_storage_get(&stashes, task, 0, 0);
	struct pending_key key = { .task = bpf_get_current_pid_tgid(), .op = op };
	struct control *c = ctl();
	struct bpf_dynptr ptr;
	struct pending *p;
	__u32 total = sizeof(struct event_header), off = sizeof(struct event_header);

	if (op > OP_RENAME)
		return 0;
	if (!c)
		return 0;
	if (ok)
		__sync_fetch_and_add(&c->seen, 1);
	if (!s || !s->depth[op])
		return 0;	/* attached while this call was in flight */
	key.depth = s->depth[op]--;
	p = bpf_map_lookup_elem(&pendings, &key);
	if (!p)
		return 0;
	if (ok) {
		if (p->h.canary)
			__sync_fetch_and_add(&c->canary_seen, 1);
		PATH_LENGTH(BUF_EXE);
		PATH_LENGTH(BUF_SRC_FS);
		PATH_LENGTH(BUF_SRC_ACTOR);
		PATH_LENGTH(BUF_DST_FS);
		PATH_LENGTH(BUF_DST_ACTOR);
		if (bpf_ringbuf_reserve_dynptr(&events, total, 0, &ptr)) {
			bpf_ringbuf_discard_dynptr(&ptr, 0);
			__sync_fetch_and_add(&c->ring_drops, 1);
		} else {
			bpf_dynptr_write(&ptr, 0, &p->h, sizeof(p->h), 0);
			EMIT_PATH(BUF_EXE);
			EMIT_PATH(BUF_SRC_FS);
			EMIT_PATH(BUF_SRC_ACTOR);
			EMIT_PATH(BUF_DST_FS);
			EMIT_PATH(BUF_DST_ACTOR);
			bpf_ringbuf_submit_dynptr(&ptr, 0);
		}
	}
	bpf_map_delete_elem(&pendings, &key);
	return 0;
}

static __always_inline int remember(__u32 op, __u64 dir0, __u64 dentry0,
				    __u64 dir1, __u64 dentry1)
{
	struct task_struct *task = bpf_get_current_task_btf();
	struct stash *s = bpf_task_storage_get(&stashes, task, 0,
					       BPF_LOCAL_STORAGE_GET_F_CREATE);

	if (!s || op > OP_RENAME)
		return 0;	/* paths then rest on filesystem identity only */
	/* Only outermost, path-based callers come here: resynchronise. */
	s->depth[op] = 0;
	s->dentry[0] = dentry0;
	s->mnt[0] = (__u64)BPF_CORE_READ((struct path *)dir0, mnt);
	s->dentry[1] = dentry1;
	s->mnt[1] = dir1 ? (__u64)BPF_CORE_READ((struct path *)dir1, mnt) : 0;
	return 0;
}

static __always_inline int begin_rename(struct renamedata *rd)
{
	return begin(OP_RENAME, BPF_CORE_READ(rd, old_dentry),
		     BPF_CORE_READ(rd, new_dentry), BPF_CORE_READ(rd, flags));
}

/* ---- fentry and fexit -------------------------------------------------- */

static __always_inline __u64 arg(void *ctx, __u32 n)
{
	__u64 value = 0;

	bpf_get_func_arg(ctx, n, &value);
	return value;
}

static __always_inline int succeeded(void *ctx)
{
	__u64 ret = 0;

	return !bpf_get_func_ret(ctx, &ret) && (int)ret == 0;
}

SEC("fentry/security_path_unlink")
int f_mount_unlink(__u64 *ctx)
{
	return remember(OP_UNLINK, arg(ctx, 0), arg(ctx, 1), 0, 0);
}

SEC("fentry/security_path_rmdir")
int f_mount_rmdir(__u64 *ctx)
{
	return remember(OP_RMDIR, arg(ctx, 0), arg(ctx, 1), 0, 0);
}

SEC("fentry/security_path_rename")
int f_mount_rename(__u64 *ctx)
{
	return remember(OP_RENAME, arg(ctx, 0), arg(ctx, 1), arg(ctx, 2), arg(ctx, 3));
}

/* The victim is argument 2 of vfs_unlink and vfs_rmdir on all supported kernels. */
SEC("fentry/vfs_unlink")
int f_enter_unlink(__u64 *ctx)
{
	return begin(OP_UNLINK, (struct dentry *)arg(ctx, 2), 0, 0);
}

SEC("fentry/vfs_rmdir")
int f_enter_rmdir(__u64 *ctx)
{
	return begin(OP_RMDIR, (struct dentry *)arg(ctx, 2), 0, 0);
}

SEC("fentry/vfs_rename")
int f_enter_rename(__u64 *ctx)
{
	return begin_rename((struct renamedata *)arg(ctx, 0));
}

SEC("fexit/vfs_unlink")
int f_exit_unlink(__u64 *ctx)
{
	return finish(OP_UNLINK, succeeded(ctx));
}

SEC("fexit/vfs_rmdir")
int f_exit_rmdir(__u64 *ctx)
{
	return finish(OP_RMDIR, succeeded(ctx));
}

SEC("fexit/vfs_rename")
int f_exit_rename(__u64 *ctx)
{
	return finish(OP_RENAME, succeeded(ctx));
}

/* ---- kprobe and kretprobe ---------------------------------------------- */

SEC("kprobe/security_path_unlink")
int k_mount_unlink(struct pt_regs *ctx)
{
	return remember(OP_UNLINK, PT_REGS_PARM1(ctx), PT_REGS_PARM2(ctx), 0, 0);
}

SEC("kprobe/security_path_rmdir")
int k_mount_rmdir(struct pt_regs *ctx)
{
	return remember(OP_RMDIR, PT_REGS_PARM1(ctx), PT_REGS_PARM2(ctx), 0, 0);
}

SEC("kprobe/security_path_rename")
int k_mount_rename(struct pt_regs *ctx)
{
	return remember(OP_RENAME, PT_REGS_PARM1(ctx), PT_REGS_PARM2(ctx),
			PT_REGS_PARM3(ctx), PT_REGS_PARM4(ctx));
}

SEC("kprobe/vfs_unlink")
int k_enter_unlink(struct pt_regs *ctx)
{
	return begin(OP_UNLINK, (struct dentry *)PT_REGS_PARM3(ctx), 0, 0);
}

SEC("kprobe/vfs_rmdir")
int k_enter_rmdir(struct pt_regs *ctx)
{
	return begin(OP_RMDIR, (struct dentry *)PT_REGS_PARM3(ctx), 0, 0);
}

SEC("kprobe/vfs_rename")
int k_enter_rename(struct pt_regs *ctx)
{
	return begin_rename((struct renamedata *)PT_REGS_PARM1(ctx));
}

SEC("kretprobe/vfs_unlink")
int k_exit_unlink(struct pt_regs *ctx)
{
	return finish(OP_UNLINK, (int)PT_REGS_RC(ctx) == 0);
}

SEC("kretprobe/vfs_rmdir")
int k_exit_rmdir(struct pt_regs *ctx)
{
	return finish(OP_RMDIR, (int)PT_REGS_RC(ctx) == 0);
}

SEC("kretprobe/vfs_rename")
int k_exit_rename(struct pt_regs *ctx)
{
	return finish(OP_RENAME, (int)PT_REGS_RC(ctx) == 0);
}

/* Attached only while the loader resolves the identity of its own stat(). */
static __always_inline int resolve(struct path *path)
{
	struct control *c = ctl();

	if (!c || !c->resolving || (bpf_get_current_pid_tgid() >> 32) != c->self_tgid)
		return 0;
	identity(BPF_CORE_READ(path, dentry), &c->identified);
	c->identified_ok = c->identified.ino != 0;
	return 0;
}

SEC("fentry/security_inode_getattr")
int f_identify(__u64 *ctx)
{
	return resolve((struct path *)arg(ctx, 0));
}

SEC("kprobe/security_inode_getattr")
int k_identify(struct pt_regs *ctx)
{
	return resolve((struct path *)PT_REGS_PARM1(ctx));
}
