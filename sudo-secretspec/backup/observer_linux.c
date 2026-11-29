// SPDX-License-Identifier: GPL-2.0-only OR BSD-2-Clause
/*
 * sudo-secretspec-fsobserve --vault DIR [--canary-dir DIR] [--bpf-stats]
 *                           [--probe auto|fentry|kprobe]
 *
 * Loads the embedded kernel programs and writes one JSON object per line to
 * stdout: "ready", "event", "stats" (a heartbeat) or "error". It writes no
 * files other than its private self-test directory, and nothing to stderr.
 * Any condition under which attribution can no longer be vouched for ends the
 * process with an "error" line and a nonzero status.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <limits.h>
#include <signal.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>
#include <linux/types.h>
#include <linux/bpf.h>
#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include "observer_linux.h"

__asm__(".pushsection .rodata, \"a\"\n"
	".balign 8\n"
	".global observer_bpf_start\n"
	"observer_bpf_start:\n"
	".incbin \"" BPF_OBJECT "\"\n"
	".global observer_bpf_end\n"
	"observer_bpf_end:\n"
	".popsection\n");
extern const char observer_bpf_start[], observer_bpf_end[];

#define CANARY_INDEX 255
#define CANARY_INTERVAL 5.0
#define CANARY_DEADLINE 5.0
#define STATS_INTERVAL 5.0
#define IDENTITY_INTERVAL 1.0
#define STALE_PENDING_NS (30ULL * 1000000000ULL)
#define KERNEL_ENOTSUPP 524

static volatile sig_atomic_t stopping;
static struct bpf_object *object;
static struct ring_buffer *ring;
static int control_fd, watches_fd, pendings_fd;
static char canary_dir[PATH_MAX];
static char self_exe[PATH_MAX];
static unsigned canary_outstanding;	/* bit per operation still awaited */
static uint64_t stale_pending;

#define MAX_WATCHED 64
static struct {
	char path[PATH_MAX];
	dev_t dev;
	ino_t ino;
} watched_paths[MAX_WATCHED];
static unsigned watched_count;
static char given_vault[PATH_MAX];
static struct stat given_stat;

/*
 * Program names without their "f_" or "k_" prefix. Entry programs come last so
 * no operation is snapshotted without a program waiting for its return.
 */
static const char *const program_names[] = {
	"exit_unlink", "exit_rmdir", "exit_rename",
	"mount_unlink", "mount_rmdir", "mount_rename",
	"enter_unlink", "enter_rmdir", "enter_rename",
};
#define PROGRAMS (sizeof(program_names) / sizeof(program_names[0]))
#define FIRST_ENTRY 6
static struct bpf_link *links[PROGRAMS];
static char probe_kind;		/* 'f' or 'k' */

static void cleanup_canary(void)
{
	char path[PATH_MAX + 8];
	const char *const names[] = { "a", "b" };

	if (!canary_dir[0])
		return;
	for (unsigned i = 0; i < 2; i++) {
		snprintf(path, sizeof(path), "%s/%s", canary_dir, names[i]);
		unlink(path);
	}
	snprintf(path, sizeof(path), "%s/d", canary_dir);
	rmdir(path);
	rmdir(canary_dir);
	canary_dir[0] = 0;
}

static void fail(const char *code)
{
	printf("{\"v\":1,\"type\":\"error\",\"code\":\"%s\"}\n", code);
	fflush(stdout);
	cleanup_canary();
	exit(1);
}

static void on_signal(int signo)
{
	(void)signo;
	stopping = 1;
}

static int quiet(enum libbpf_print_level level, const char *format, va_list args)
{
	/* libbpf messages are not a stable interface and may contain paths. */
	if (getenv("SUDO_SECRETSPEC_FSOBSERVE_DEBUG"))
		return vfprintf(stderr, format, args);
	(void)level;
	return 0;
}

static double monotonic(void)
{
	struct timespec t;

	clock_gettime(CLOCK_MONOTONIC, &t);
	return t.tv_sec + t.tv_nsec / 1e9;
}

static uint64_t monotonic_ns(void)
{
	struct timespec t;

	clock_gettime(CLOCK_MONOTONIC, &t);
	return (uint64_t)t.tv_sec * 1000000000ULL + t.tv_nsec;
}

/* ---- JSON --------------------------------------------------------------- */

static unsigned utf8_length(const unsigned char *s)
{
	unsigned n, i;
	uint32_t c;

	if (s[0] < 0x80)
		return 1;
	if ((s[0] & 0xe0) == 0xc0) {
		n = 2;
		c = s[0] & 0x1f;
	} else if ((s[0] & 0xf0) == 0xe0) {
		n = 3;
		c = s[0] & 0x0f;
	} else if ((s[0] & 0xf8) == 0xf0) {
		n = 4;
		c = s[0] & 0x07;
	} else {
		return 0;
	}
	for (i = 1; i < n; i++) {
		if ((s[i] & 0xc0) != 0x80)
			return 0;
		c = (c << 6) | (s[i] & 0x3f);
	}
	if ((n == 2 && c < 0x80) || (n == 3 && c < 0x800) || (n == 4 && c < 0x10000) ||
	    (c >= 0xd800 && c <= 0xdfff) || c > 0x10ffff)
		return 0;
	return n;
}

/* Bytes that are not UTF-8 become lone surrogates (Python surrogateescape). */
static void json_string(const char *text)
{
	const unsigned char *s = (const unsigned char *)text;

	if (!text) {
		fputs("null", stdout);
		return;
	}
	putchar('"');
	while (*s) {
		unsigned n = utf8_length(s);

		if (!n) {
			printf("\\udc%02x", *s);
			s++;
		} else if (n == 1 && (*s < 0x20 || *s == 0x7f)) {
			printf("\\u%04x", *s);
			s++;
		} else if (*s == '"' || *s == '\\') {
			putchar('\\');
			putchar(*s++);
		} else {
			fwrite(s, 1, n, stdout);
			s += n;
		}
	}
	putchar('"');
}

/*
 * Join leaf-first NUL-terminated names into "a/b/c" (root first). Returns 0 on
 * success. An empty list yields "".
 */
static int join_names(const char *data, size_t len, char *out, size_t size)
{
	const char *names[MAX_DEPTH + 1];
	size_t count = 0, off = 0, used = 0;

	while (off < len) {
		const char *end = memchr(data + off, 0, len - off);

		if (!end || count > MAX_DEPTH)
			return -1;
		names[count++] = data + off;
		off = (size_t)(end - data) + 1;
	}
	out[0] = 0;
	while (count) {
		const char *name = names[--count];
		size_t n = strlen(name);

		if (used + n + 2 > size || !n || strchr(name, '/'))
			return -1;
		if (used)
			out[used++] = '/';
		memcpy(out + used, name, n + 1);
		used += n;
	}
	return 0;
}

struct side {
	const char *watched;
	char vault_rel[2 * PATH_BYTES];
	char actor[2 * PATH_BYTES];
	int has_vault_rel, has_actor, truncated, disconnected;
};

static void actor_path(const struct event_header *h, unsigned slot, const char *data,
		       char *out, size_t size, int *present)
{
	char joined[2 * PATH_BYTES];

	*present = 0;
	if (!(h->meta[slot].flags & PATH_PRESENT) ||
	    (h->meta[slot].flags & PATH_TRUNCATED) ||
	    join_names(data, h->meta[slot].len, joined, sizeof(joined)))
		return;
	/* The kernel's own spelling for files with no name, such as a memfd. */
	if (snprintf(out, size, "/%s%s", joined,
		     (h->meta[slot].flags & PATH_DISCONNECTED) ? " (deleted)" : "") >= (int)size)
		return;
	*present = 1;
}

static void describe_side(const struct event_header *h, unsigned which,
			  const char *const data[BUFS], struct side *side)
{
	unsigned fs = which ? BUF_DST_FS : BUF_SRC_FS;
	unsigned actor = which ? BUF_DST_ACTOR : BUF_SRC_ACTOR;
	uint32_t self = h->self[which];

	memset(side, 0, sizeof(*side));
	if (self && self - 1 < watched_count)
		side->watched = watched_paths[self - 1].path;
	/* Vault-relative: prefer the filesystem chain, else the mount chain. */
	if (h->meta[fs].match == 1 && !(h->meta[fs].flags & PATH_TRUNCATED))
		side->has_vault_rel = !join_names(data[fs], h->meta[fs].match_len,
						  side->vault_rel, sizeof(side->vault_rel));
	else if (h->meta[actor].match == 1 && h->meta[actor].match_len <= h->meta[actor].len)
		side->has_vault_rel = !join_names(data[actor], h->meta[actor].match_len,
						  side->vault_rel, sizeof(side->vault_rel));
	actor_path(h, actor, data[actor], side->actor, sizeof(side->actor), &side->has_actor);
	side->truncated = !!((h->meta[fs].flags | h->meta[actor].flags) & PATH_TRUNCATED);
	side->disconnected = !!(h->meta[actor].flags & PATH_DISCONNECTED);
}

static void print_side(const struct side *s)
{
	fputs("{\"watched\":", stdout);
	json_string(s->watched);
	fputs(",\"vault_relative\":", stdout);
	json_string(s->has_vault_rel ? s->vault_rel : NULL);
	fputs(",\"actor_path\":", stdout);
	json_string(s->has_actor ? s->actor : NULL);
	printf(",\"truncated\":%s,\"disconnected\":%s}",
	       s->truncated ? "true" : "false", s->disconnected ? "true" : "false");
}

static void event_time(uint64_t ktime_ns, char *out, size_t size)
{
	struct timespec real;
	struct tm tm;
	int64_t ns;
	time_t seconds;

	clock_gettime(CLOCK_REALTIME, &real);
	ns = (int64_t)real.tv_sec * 1000000000LL + real.tv_nsec -
	     (int64_t)(monotonic_ns() - ktime_ns);
	seconds = ns / 1000000000LL;
	gmtime_r(&seconds, &tm);
	snprintf(out, size, "%04d-%02d-%02dT%02d:%02d:%02d.%06" PRId64 "+00:00",
		 tm.tm_year + 1900, tm.tm_mon + 1, tm.tm_mday, tm.tm_hour, tm.tm_min,
		 tm.tm_sec, (int64_t)((ns % 1000000000LL) / 1000));
}

static int on_event(void *unused, void *record, size_t size)
{
	static struct side sides[2];
	static char exe[2 * PATH_BYTES];
	const struct event_header *h = record;
	const char *data[BUFS];
	size_t off = sizeof(*h);
	char when[96];
	int has_exe;

	(void)unused;
	if (size < sizeof(*h))
		fail("kernel_record_invalid");
	for (unsigned i = 0; i < BUFS; i++) {
		if (h->meta[i].len > size - off || h->meta[i].match_len > h->meta[i].len)
			fail("kernel_record_invalid");
		data[i] = (const char *)record + off;
		off += h->meta[i].len;
	}
	actor_path(h, BUF_EXE, data[BUF_EXE], exe, sizeof(exe), &has_exe);

	if (h->canary) {
		/* The self-test proves the hooks still fire and attribute us. */
		if (h->pid == (uint32_t)getpid()) {
			if (!has_exe || strcmp(exe, self_exe) || h->uid != geteuid())
				fail("canary_attribution_mismatch");
			if (h->op >= OP_UNLINK && h->op <= OP_RENAME)
				canary_outstanding &= ~(1u << h->op);
		}
		return 0;
	}
	describe_side(h, 0, data, &sides[0]);
	if (h->op == OP_RENAME)
		describe_side(h, 1, data, &sides[1]);

	event_time(h->ktime_ns, when, sizeof(when));
	printf("{\"v\":1,\"type\":\"event\",\"time\":\"%s\",\"op\":\"%s\",\"pid\":%u,\"tid\":%u,"
	       "\"uid\":%u,\"ruid\":%u,\"mnt_ns\":%u,\"rename_flags\":%u,\"executable\":",
	       when,
	       h->op == OP_RENAME ? "rename" : h->op == OP_RMDIR ? "rmdir" : "unlink",
	       h->pid, h->tid, h->uid, h->ruid, h->mnt_ns, h->rename_flags);
	json_string(has_exe ? exe : NULL);
	fputs(",\"targets\":[", stdout);
	print_side(&sides[0]);
	if (h->op == OP_RENAME) {
		putchar(',');
		print_side(&sides[1]);
	}
	fputs("]}\n", stdout);
	return 0;
}

/* ---- kernel setup ------------------------------------------------------- */

static void read_control(struct control *c)
{
	uint32_t zero = 0;

	if (bpf_map_lookup_elem(control_fd, &zero, c))
		fail("control_map_unreadable");
}

static struct bpf_program *program(const char *name)
{
	char full[64];
	struct bpf_program *p;

	snprintf(full, sizeof(full), "%c_%s", probe_kind, name);
	p = bpf_object__find_program_by_name(object, full);
	if (!p)
		fail("bpf_object_invalid");
	return p;
}

static const char *attach_failure(int error)
{
	return error == KERNEL_ENOTSUPP || error == EOPNOTSUPP ? "kernel_unsupported" :
	       error == EPERM || error == EACCES ? "bpf_permission_denied" :
	       "bpf_attach_failed";
}

static struct bpf_link *attach(const char *name)
{
	struct bpf_link *link = bpf_program__attach(program(name));

	if (!link)
		fail(attach_failure(errno));
	return link;
}

/*
 * Load one hook set and attach its identity probe. Returns NULL when this
 * kernel cannot attach that set, so the caller may try the other one.
 */
static struct bpf_link *load_probes(char kind, int may_fall_back)
{
	struct bpf_program *each;
	struct bpf_link *link;
	int error;

	LIBBPF_OPTS(bpf_object_open_opts, options, .object_name = "fsobserve");

	probe_kind = kind;
	object = bpf_object__open_mem(observer_bpf_start,
				      (size_t)(observer_bpf_end - observer_bpf_start), &options);
	if (!object)
		fail("bpf_object_invalid");
	bpf_object__for_each_program(each, object)
		bpf_program__set_autoload(each, bpf_program__name(each)[0] == kind);
	if (bpf_object__load(object)) {
		error = errno;
		if (may_fall_back && error != EPERM)
			goto unsupported;
		fail(error == EPERM || error == EACCES ? "bpf_load_rejected_or_denied" :
		     error == KERNEL_ENOTSUPP || error == EOPNOTSUPP ? "kernel_unsupported" :
		     "bpf_load_failed");
	}
	link = bpf_program__attach(program("identify"));
	if (link)
		return link;
	error = errno;
	if (!may_fall_back || error == EPERM)
		fail(attach_failure(error));
unsupported:
	bpf_object__close(object);
	object = NULL;
	return NULL;
}

/* Ask the kernel which (device, inode) pair our stat() of this path reached. */
static void watch_path(const char *path, uint32_t flags, uint32_t index)
{
	struct control c;
	struct watch value = { .flags = flags, .index = index };
	struct watch existing;
	struct stat meta;
	uint32_t zero = 0;

	read_control(&c);
	c.self_tgid = getpid();
	c.resolving = 1;
	c.identified_ok = 0;
	if (bpf_map_update_elem(control_fd, &zero, &c, BPF_ANY))
		fail("control_map_unwritable");
	if (stat(path, &meta) || !S_ISDIR(meta.st_mode))
		fail("vault_unavailable");
	read_control(&c);
	if (!c.identified_ok)
		fail("vault_identity_unresolved");
	c.resolving = 0;
	if (bpf_map_update_elem(control_fd, &zero, &c, BPF_ANY))
		fail("control_map_unwritable");
	if (!bpf_map_lookup_elem(watches_fd, &c.identified, &existing)) {
		value.flags |= existing.flags;
		if (existing.flags & WATCH_ROOT)
			value.index = existing.index;
	}
	if (bpf_map_update_elem(watches_fd, &c.identified, &value, BPF_ANY))
		fail("watch_map_unwritable");
	if (index < MAX_WATCHED) {
		watched_paths[index].dev = meta.st_dev;
		watched_paths[index].ino = meta.st_ino;
	}
}

static void check_identity(void)
{
	struct stat meta;

	if (stat(given_vault, &meta) || meta.st_dev != given_stat.st_dev ||
	    meta.st_ino != given_stat.st_ino)
		fail("vault_identity_changed");
	for (unsigned i = 0; i < watched_count; i++) {
		if (stat(watched_paths[i].path, &meta) ||
		    meta.st_dev != watched_paths[i].dev || meta.st_ino != watched_paths[i].ino)
			fail("vault_identity_changed");
	}
}

static void canary_round(void)
{
	char a[PATH_MAX + 8], b[PATH_MAX + 8], d[PATH_MAX + 8];
	int fd;

	snprintf(a, sizeof(a), "%s/a", canary_dir);
	snprintf(b, sizeof(b), "%s/b", canary_dir);
	snprintf(d, sizeof(d), "%s/d", canary_dir);
	canary_outstanding = (1u << OP_UNLINK) | (1u << OP_RMDIR) | (1u << OP_RENAME);
	fd = open(a, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
	if (fd < 0)
		fail("canary_io_failed");
	close(fd);
	if (rename(a, b) || unlink(b) || mkdir(d, 0700) || rmdir(d))
		fail("canary_io_failed");
}

/* A snapshot whose exit program never ran is an operation we lost. */
static void reap_pending(uint64_t older_than_ns)
{
	static struct pending value;
	struct pending_key key, next, doomed[PENDING_ENTRIES];
	unsigned count = 0;
	void *previous = NULL;
	uint64_t now = monotonic_ns();

	while (count < PENDING_ENTRIES && !bpf_map_get_next_key(pendings_fd, previous, &next)) {
		key = next;
		previous = &key;
		if (!bpf_map_lookup_elem(pendings_fd, &key, &value) &&
		    value.h.ktime_ns && now > value.h.ktime_ns &&
		    now - value.h.ktime_ns >= older_than_ns)
			doomed[count++] = key;
	}
	for (unsigned i = 0; i < count; i++)
		if (!bpf_map_delete_elem(pendings_fd, &doomed[i]))
			stale_pending++;
}

static uint64_t map_memory(void)
{
	struct bpf_map *map;
	uint64_t total = 0;

	bpf_object__for_each_map(map, object) {
		char path[64], line[128];
		FILE *f;

		snprintf(path, sizeof(path), "/proc/self/fdinfo/%d", bpf_map__fd(map));
		f = fopen(path, "re");
		if (!f)
			continue;
		while (fgets(line, sizeof(line), f)) {
			unsigned long long n;

			if (sscanf(line, "memlock: %llu", &n) == 1)
				total += n;
		}
		fclose(f);
	}
	return total;
}

static void print_stats(int final)
{
	struct control c;
	uint64_t misses = 0, run_time = 0, runs = 0;

	for (unsigned i = 0; i < PROGRAMS; i++) {
		struct bpf_prog_info info = {};
		__u32 len = sizeof(info);

		if (bpf_obj_get_info_by_fd(bpf_program__fd(program(program_names[i])),
					   &info, &len))
			fail("program_statistics_unavailable");
		misses += info.recursion_misses;
		run_time += info.run_time_ns;
		runs += info.run_cnt;
	}
	read_control(&c);
	printf("{\"v\":1,\"type\":\"stats\",\"final\":%s,\"seen\":%llu,\"canary_seen\":%llu,"
	       "\"ring_drops\":%llu,\"pending_failures\":%llu,\"unconfirmed\":%" PRIu64 ","
	       "\"recursion_misses\":%" PRIu64 ",\"bpf_run_time_ns\":%" PRIu64 ","
	       "\"bpf_run_count\":%" PRIu64 ",\"bpf_map_bytes\":%" PRIu64 "}\n",
	       final ? "true" : "false", (unsigned long long)c.seen,
	       (unsigned long long)c.canary_seen, (unsigned long long)c.ring_drops,
	       (unsigned long long)c.pending_failures, stale_pending, misses, run_time,
	       runs, map_memory());
}

static void flush_output(void)
{
	if (fflush(stdout) || ferror(stdout)) {
		cleanup_canary();
		exit(1);
	}
}

static void poll_ring(int timeout_ms)
{
	int result = ring_buffer__poll(ring, timeout_ms);

	if (result < 0 && result != -EINTR)
		fail("ring_buffer_failed");
	flush_output();
}

int main(int argc, char **argv)
{
	const char *vault = NULL, *canary_parent = "/tmp", *probe = "auto";
	struct bpf_link *identify_link;
	struct sigaction action = { .sa_handler = on_signal };
	double next_canary, next_stats, next_identity, deadline;
	char real[PATH_MAX], *slash;
	int bpf_stats = 0;
	ssize_t n;

	setvbuf(stdout, NULL, _IOFBF, 1 << 16);
	for (int i = 1; i < argc; i++) {
		if (!strcmp(argv[i], "--vault") && i + 1 < argc)
			vault = argv[++i];
		else if (!strcmp(argv[i], "--canary-dir") && i + 1 < argc)
			canary_parent = argv[++i];
		else if (!strcmp(argv[i], "--probe") && i + 1 < argc)
			probe = argv[++i];
		else if (!strcmp(argv[i], "--bpf-stats"))
			bpf_stats = 1;
		else
			fail("usage");
	}
	if (!vault || vault[0] != '/' || canary_parent[0] != '/' || strlen(vault) >= PATH_MAX ||
	    (strcmp(probe, "auto") && strcmp(probe, "fentry") && strcmp(probe, "kprobe")))
		fail("usage");
	if (geteuid() != 0)
		fail("requires_root");
	if (access("/sys/kernel/btf/vmlinux", R_OK))
		fail("kernel_btf_missing");

	sigemptyset(&action.sa_mask);
	sigaction(SIGINT, &action, NULL);
	sigaction(SIGTERM, &action, NULL);
	signal(SIGPIPE, SIG_IGN);
	prctl(PR_SET_PDEATHSIG, SIGTERM);
	umask(077);

	n = readlink("/proc/self/exe", self_exe, sizeof(self_exe) - 1);
	if (n <= 0)
		fail("self_identity_unavailable");
	self_exe[n] = 0;
	if (n > 10 && !strcmp(self_exe + n - 10, " (deleted)"))
		self_exe[n - 10] = 0;

	if (!realpath(vault, real) || !strcmp(real, "/"))
		fail("vault_unavailable");
	strcpy(given_vault, vault);
	if (stat(given_vault, &given_stat))
		fail("vault_unavailable");

	libbpf_set_print(quiet);
	if (bpf_stats && bpf_enable_stats(BPF_STATS_RUN_TIME) < 0)
		fail("bpf_statistics_unavailable");	/* fd held until exit */
	identify_link = NULL;
	if (strcmp(probe, "kprobe"))
		identify_link = load_probes('f', !strcmp(probe, "auto"));
	if (!identify_link)
		identify_link = load_probes('k', 0);
	control_fd = bpf_object__find_map_fd_by_name(object, "control_map");
	watches_fd = bpf_object__find_map_fd_by_name(object, "watches");
	pendings_fd = bpf_object__find_map_fd_by_name(object, "pendings");
	if (control_fd < 0 || watches_fd < 0 || pendings_fd < 0)
		fail("bpf_object_invalid");


	/* Index 0 is the vault; later entries are its ancestors below "/". */
	for (;;) {
		if (watched_count >= MAX_WATCHED)
			fail("vault_path_too_deep");
		strcpy(watched_paths[watched_count].path, real);
		watch_path(real, watched_count ? WATCH_ANCESTOR : WATCH_ROOT, watched_count);
		watched_count++;
		slash = strrchr(real, '/');
		if (slash == real)
			break;
		*slash = 0;
	}
	if (snprintf(canary_dir, sizeof(canary_dir), "%s/sudo-secretspec-fsobserve.XXXXXX",
		     canary_parent) >= (int)sizeof(canary_dir) || !mkdtemp(canary_dir)) {
		canary_dir[0] = 0;
		fail("canary_directory_unavailable");
	}
	watch_path(canary_dir, WATCH_CANARY, CANARY_INDEX);
	bpf_link__destroy(identify_link);

	ring = ring_buffer__new(bpf_object__find_map_fd_by_name(object, "events"),
				on_event, NULL, NULL);
	if (!ring)
		fail("ring_buffer_failed");
	for (unsigned i = 0; i < PROGRAMS; i++)
		links[i] = attach(program_names[i]);

	canary_round();
	deadline = monotonic() + CANARY_DEADLINE;
	while (canary_outstanding && !stopping) {
		if (monotonic() > deadline)
			fail("canary_missing");
		poll_ring(50);
	}
	check_identity();
	if (!stopping) {
		fputs("{\"v\":1,\"type\":\"ready\",\"vault\":", stdout);
		json_string(watched_paths[0].path);
		printf(",\"probe\":\"%s\"}\n", probe_kind == 'f' ? "fentry" : "kprobe");
		print_stats(0);
		flush_output();
	}

	next_canary = monotonic() + CANARY_INTERVAL;
	next_stats = monotonic() + STATS_INTERVAL;
	next_identity = monotonic() + IDENTITY_INTERVAL;
	deadline = 0;
	while (!stopping) {
		double now;

		poll_ring(250);
		now = monotonic();
		if (canary_outstanding && deadline && now > deadline) {
			ring_buffer__consume(ring);
			if (canary_outstanding)
				fail("canary_missing");
		}
		if (now >= next_identity) {
			/* Publish anything that explains a change before failing. */
			ring_buffer__consume(ring);
			flush_output();
			check_identity();
			next_identity = now + IDENTITY_INTERVAL;
		}
		if (now >= next_canary) {
			canary_round();
			deadline = monotonic() + CANARY_DEADLINE;
			next_canary = now + CANARY_INTERVAL;
		}
		if (now >= next_stats) {
			reap_pending(STALE_PENDING_NS);
			print_stats(0);
			flush_output();
			next_stats = now + STATS_INTERVAL;
		}
	}

	/* Stop taking new snapshots, let operations in flight finish, drain. */
	for (unsigned i = PROGRAMS; i-- > FIRST_ENTRY;) {
		bpf_link__destroy(links[i]);
		links[i] = NULL;
	}
	usleep(200 * 1000);
	ring_buffer__consume(ring);
	reap_pending(100ULL * 1000000ULL);
	print_stats(1);
	flush_output();
	for (unsigned i = 0; i < PROGRAMS; i++)
		bpf_link__destroy(links[i]);
	ring_buffer__free(ring);
	bpf_object__close(object);
	cleanup_canary();
	return 0;
}
