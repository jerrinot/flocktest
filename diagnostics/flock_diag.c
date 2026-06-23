/*
 * flock_diag.c - Instrumented diagnostic for docker/for-mac#7004
 *
 * Goal: discriminate between the competing root-cause hypotheses for
 * "multiple threads acquire an exclusive flock() over VirtioFS" by capturing,
 * for every lock attempt:
 *   - the fd and its st_dev/st_ino (detects INODE ALIASING)
 *   - the lock result and errno (a real conflict must be EWOULDBLOCK/EAGAIN)
 *
 * It also offers controls that the original two-thread reproducer lacked:
 *   - single-threaded sequential mode (removes thread scheduling from the picture)
 *   - file-state control: fresh (created this run) vs pre-created vs pre-existing
 *   - lock type: flock(2) (BSD) vs fcntl(F_SETLK) (POSIX) — is the bug flock-specific?
 *   - blocking mode (LOCK_EX without LOCK_NB) with a timeout, to prove whether
 *     real mutual exclusion is enforced anywhere (it should DEADLOCK->timeout).
 *
 * Correct Linux behaviour (what overlay2 shows): two SEPARATE open() calls
 * produce two separate open file descriptions; the 2nd LOCK_EX must fail with
 * EWOULDBLOCK. Exactly one "res=0".  See HANDOVER.md for the full analysis.
 *
 * Build:  gcc -O0 -g -pthread -std=gnu11 -o flock_diag flock_diag.c
 */

#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <unistd.h>
#include <pthread.h>
#include <fcntl.h>
#include <sys/file.h>   /* flock(), LOCK_* */
#include <sys/stat.h>
#include <signal.h>

/* ---- configuration parsed from argv ---- */
static const char *g_path   = "/var/shared/file";
static int   g_threaded     = 1;     /* 1 = two threads, 0 = single thread, two opens */
static int   g_blocking     = 0;     /* 1 = LOCK_EX (blocking) + alarm, 0 = LOCK_EX|LOCK_NB */
static int   g_posix        = 0;     /* 1 = fcntl(F_SETLK), 0 = flock() */
static int   g_iters        = 1;
/* file state: "fresh" (unlink, let test create via O_CREAT), "precreate"
 * (create+close before the test, then test opens the existing file),
 * "existing" (do nothing; rely on a previous run having created it). */
static const char *g_state  = "fresh";

static pthread_barrier_t g_barrier;  /* tighten the race: both threads lock together */

static int do_lock(int fd)
{
    if (g_posix) {
        struct flock fl;
        memset(&fl, 0, sizeof fl);
        fl.l_type   = F_WRLCK;   /* exclusive */
        fl.l_whence = SEEK_SET;
        fl.l_start  = 0;
        fl.l_len    = 0;         /* whole file */
        return fcntl(fd, g_blocking ? F_SETLKW : F_SETLK, &fl);
    }
    return flock(fd, LOCK_EX | (g_blocking ? 0 : LOCK_NB));
}

static void attempt(const char *who)
{
    int open_flags = O_RDWR;
    if (strcmp(g_state, "fresh") == 0)
        open_flags |= O_CREAT;          /* the bug condition: created this run */

    int fd = open(g_path, open_flags, 0644);
    if (fd < 0) {
        printf("%-10s: open() FAILED errno=%d (%s)\n", who, errno, strerror(errno));
        return;
    }

    struct stat st;
    unsigned long long dev = 0, ino = 0;
    if (fstat(fd, &st) == 0) { dev = (unsigned long long)st.st_dev; ino = (unsigned long long)st.st_ino; }

    if (g_threaded) pthread_barrier_wait(&g_barrier);

    errno = 0;
    int res = do_lock(fd);
    int e = errno;

    printf("%-10s: fd=%-2d dev=%llu ino=%llu  %s res=%d%s%s\n",
           who, fd, dev, ino,
           g_posix ? "fcntl(F_WRLCK)" : "flock(LOCK_EX)",
           res,
           res != 0 ? " errno=" : "",
           res != 0 ? strerror(e) : "");
    fflush(stdout);
    /* hold the lock briefly so a concurrent attempt genuinely contends */
    usleep(200 * 1000);
    /* keep fd open until process exit so the lock is held for the whole test */
}

static void *thread_fn(void *arg) { attempt((const char *)arg); return NULL; }

static void on_alarm(int sig) {
    (void)sig;
    printf("*** TIMEOUT: a blocking lock did not return -> the other holder still\n"
           "*** owns the exclusive lock => mutual exclusion IS being enforced.\n");
    fflush(stdout);
    _exit(42);
}

static void prepare_state(void)
{
    if (strcmp(g_state, "fresh") == 0) {
        unlink(g_path);                 /* ensure the test exercises the create path */
    } else if (strcmp(g_state, "precreate") == 0) {
        unlink(g_path);
        int fd = open(g_path, O_CREAT | O_RDWR, 0644);
        if (fd >= 0) close(fd);         /* node exists & settled before any locking */
    } /* "existing": leave as-is */
}

int main(int argc, char **argv)
{
    for (int i = 1; i < argc; i++) {
        if      (!strcmp(argv[i], "--path")  && i+1 < argc) g_path = argv[++i];
        else if (!strcmp(argv[i], "--mode")  && i+1 < argc) g_threaded = !strcmp(argv[++i], "threaded");
        else if (!strcmp(argv[i], "--state") && i+1 < argc) g_state = argv[++i];
        else if (!strcmp(argv[i], "--lock")  && i+1 < argc) g_posix = !strcmp(argv[++i], "posix");
        else if (!strcmp(argv[i], "--blocking")) g_blocking = 1;
        else if (!strcmp(argv[i], "--iters") && i+1 < argc) g_iters = atoi(argv[++i]);
        else { fprintf(stderr, "unknown/short arg: %s\n", argv[i]); return 2; }
    }

    printf("== flock_diag: path=%s mode=%s state=%s lock=%s blocking=%d iters=%d ==\n",
           g_path, g_threaded ? "threaded" : "sequential", g_state,
           g_posix ? "posix" : "flock", g_blocking, g_iters);

    if (g_blocking) { signal(SIGALRM, on_alarm); }

    for (int it = 0; it < g_iters; it++) {
        if (g_iters > 1) printf("-- iteration %d --\n", it + 1);
        prepare_state();
        if (g_blocking) alarm(3);

        if (g_threaded) {
            pthread_t t1, t2;
            pthread_barrier_init(&g_barrier, NULL, 2);
            pthread_create(&t1, NULL, thread_fn, "Thread 1");
            pthread_create(&t2, NULL, thread_fn, "Thread 2");
            pthread_join(t1, NULL);
            pthread_join(t2, NULL);
            pthread_barrier_destroy(&g_barrier);
        } else {
            /* single thread, two independent open()s => two OFDs, no scheduling race */
            attempt("Open A");
            attempt("Open B");
        }
        if (g_blocking) alarm(0);
    }
    return 0;
}
