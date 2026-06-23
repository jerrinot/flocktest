/*
 * locktest.c - reproduce docker/for-mac#7004 for POSIX (fcntl) and OFD locks.
 *
 * POSIX F_SETLK locks are owned by the PROCESS, so two threads/opens in one
 * process never conflict -> must use two separate PROCESSES.
 * OFD F_OFD_SETLK locks are owned by the open file description (like flock).
 *
 * Two child processes each open(O_CREAT) the same fresh path, then -- released
 * together by a barrier -- take an exclusive write lock. Correct result: exactly
 * one succeeds, the other gets EAGAIN/EWOULDBLOCK. Bug: both succeed.
 */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <sys/wait.h>

static const char *g_path = "/var/shared/file";
static int   g_ofd   = 0;          /* 0=POSIX F_SETLK, 1=OFD F_OFD_SETLK */
static const char *g_state = "fresh";
static int   g_iters = 1;

static int do_lock(int fd)
{
    struct flock fl;
    memset(&fl, 0, sizeof fl);
    fl.l_type = F_WRLCK; fl.l_whence = SEEK_SET; fl.l_start = 0; fl.l_len = 0;
    if (g_ofd) fl.l_pid = 0;
    return fcntl(fd, g_ofd ? F_OFD_SETLK : F_SETLK, &fl);
}

static void child(const char *who, int ready_w, int go_r)
{
    int flags = O_RDWR | (strcmp(g_state, "fresh") == 0 ? O_CREAT : 0);
    int fd = open(g_path, flags, 0644);
    if (fd < 0) { printf("%-8s: open FAILED errno=%d (%s)\n", who, errno, strerror(errno)); _exit(1); }

    struct stat st; fstat(fd, &st);
    char c = 'r'; if (write(ready_w, &c, 1) != 1) {}        /* signal ready */
    if (read(go_r, &c, 1) != 1) {}                           /* wait for go */

    errno = 0; int res = do_lock(fd); int e = errno;
    printf("%-8s pid=%-6d dev=%llu ino=%llu  %s res=%d%s%s\n",
           who, (int)getpid(),
           (unsigned long long)st.st_dev, (unsigned long long)st.st_ino,
           g_ofd ? "F_OFD_SETLK(WR)" : "F_SETLK(WR)",
           res, res ? " errno=" : "", res ? strerror(e) : "");
    fflush(stdout);
    usleep(300 * 1000);                                      /* hold so the peer genuinely contends */
    _exit(res == 0 ? 0 : 0);
}

int main(int argc, char **argv)
{
    for (int i = 1; i < argc; i++) {
        if      (!strcmp(argv[i], "--path")  && i+1 < argc) g_path = argv[++i];
        else if (!strcmp(argv[i], "--lock")  && i+1 < argc) g_ofd  = !strcmp(argv[++i], "ofd");
        else if (!strcmp(argv[i], "--state") && i+1 < argc) g_state = argv[++i];
        else if (!strcmp(argv[i], "--iters") && i+1 < argc) g_iters = atoi(argv[++i]);
    }
    setvbuf(stdout, NULL, _IONBF, 0);
    printf("== locktest: path=%s lock=%s state=%s iters=%d (two processes) ==\n",
           g_path, g_ofd ? "ofd" : "posix", g_state, g_iters);

    for (int it = 0; it < g_iters; it++) {
        if (g_iters > 1) printf("-- iteration %d --\n", it + 1);
        if (strcmp(g_state, "fresh") == 0) unlink(g_path);
        else if (strcmp(g_state, "precreate") == 0) { unlink(g_path); int f = open(g_path, O_CREAT|O_RDWR, 0644); if (f>=0) close(f); }

        int ready[2], goA[2], goB[2];
        if (pipe(ready) || pipe(goA) || pipe(goB)) { perror("pipe"); return 1; }

        pid_t a = fork();
        if (a == 0) { close(goB[0]); child("Proc A", ready[1], goA[0]); }
        pid_t b = fork();
        if (b == 0) { close(goA[0]); child("Proc B", ready[1], goB[0]); }

        char c;
        if (read(ready[0], &c, 1) != 1) {}          /* both children ready */
        if (read(ready[0], &c, 1) != 1) {}
        c = 'g'; if (write(goA[1], &c, 1) != 1) {}   /* release both together */
        if (write(goB[1], &c, 1) != 1) {}

        waitpid(a, NULL, 0); waitpid(b, NULL, 0);
        close(ready[0]); close(ready[1]); close(goA[1]); close(goB[1]);
    }
    return 0;
}
