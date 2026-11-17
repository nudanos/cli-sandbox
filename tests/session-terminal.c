/* SPDX-License-Identifier: GPL-2.0-only */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <pty.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <sys/wait.h>
#include <unistd.h>

/* Include the production helper to exercise its source-path validation too. */
#include "../src/pam_sandbox/session_terminal.c"

/* The checks below do their work inside the condition (calls, forks,
 * mounts), so they must run however the test is compiled: CHECK() compiles
 * to nothing under NDEBUG and the test would then pass without testing.
 */
#define CHECK(cond) \
    do { \
        if (!(cond)) { \
            fprintf(stderr, "%s:%d: check failed: %s\n", __FILE__, __LINE__, #cond); \
            abort(); \
        } \
    } while (0)

static void capture_checks(void)
{
    struct sandbox_terminal tty;
    int nullfd = open("/dev/null", O_RDWR);
    int zerofd = open("/dev/zero", O_RDWR);
    CHECK(nullfd >= 0 && zerofd >= 0);
    CHECK(sandbox_terminal_capture(&tty, nullfd) == 0 && !tty.name[0]);
    CHECK(capture_device(&tty, nullfd, "/dev/null") == 0);
    CHECK(!strcmp(tty.name, "null"));
    CHECK(capture_device(&tty, zerofd, "/dev/null") == -1);
    CHECK(capture_device(&tty, nullfd, "/dev/stdin") == -1);
    CHECK(capture_device(&tty, nullfd, "/tmp/null") == -1);
    CHECK(capture_device(&tty, nullfd, "/dev/../null") == -1);
    close(nullfd); close(zerofd);

    pid_t pid = fork();
    CHECK(pid >= 0);
    if (!pid) {
        int master, slave;
        CHECK(setsid() >= 0);
        CHECK(openpty(&master, &slave, NULL, NULL, NULL) == 0);
        CHECK(ioctl(slave, TIOCSCTTY, 0) == 0);
        CHECK(tcgetsid(slave) == getsid(0));
        CHECK(sandbox_terminal_capture(&tty, slave) == 0 && !tty.name[0]);
        _exit(0);
    }
    int status;
    CHECK(waitpid(pid, &status, 0) == pid);
    CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 0);
}

static void alias_checks(void)
{
    char dir[] = "/dev/.sandbox-terminal-test-XXXXXX";
    char path[512], link[512];
    struct stat st;
    struct sandbox_terminal tty = { .name = "ttyS0", .device = makedev(1, 3) };
    CHECK(mkdtemp(dir));
    CHECK(chmod(dir, 0755) == 0);
    snprintf(path, sizeof(path), "%s/ttyS0", dir);
    snprintf(link, sizeof(link), "%s-link", dir);

    CHECK(sandbox_terminal_install(&tty, dir) == 0);
    CHECK(lstat(path, &st) == 0); /* RED: baseline leaves the terminal absent. */
    CHECK(S_ISCHR(st.st_mode) && st.st_rdev == tty.device);
    CHECK(st.st_uid == 0 && st.st_gid == 0 && (st.st_mode & 07777) == 0);
    int fd = open(path, O_RDWR);
    CHECK(fd >= 0); close(fd);
    CHECK(sandbox_terminal_install(&tty, dir) == 0);

    pid_t child = fork();
    CHECK(child >= 0);
    if (!child) {
        CHECK(setgroups(0, NULL) == 0);
        CHECK(setgid(65534) == 0 && setuid(65534) == 0);
        errno = 0;
        CHECK(open(path, O_RDWR) == -1 && errno == EACCES);
        _exit(0);
    }
    int status;
    CHECK(waitpid(child, &status, 0) == child);
    CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 0);

    CHECK(chmod(path, 0600) == 0);
    CHECK(sandbox_terminal_install(&tty, dir) == -1);
    CHECK(chmod(path, 0) == 0 && chown(path, 65534, 0) == 0);
    CHECK(sandbox_terminal_install(&tty, dir) == -1);
    CHECK(unlink(path) == 0);
    CHECK(symlink("/dev/null", path) == 0);
    CHECK(sandbox_terminal_install(&tty, dir) == -1);
    CHECK(unlink(path) == 0);
    CHECK(mknod(path, S_IFCHR, makedev(1, 5)) == 0);
    CHECK(sandbox_terminal_install(&tty, dir) == -1);
    CHECK(unlink(path) == 0);
    CHECK(chmod(dir, 0777) == 0);
    CHECK(sandbox_terminal_install(&tty, dir) == -1);
    CHECK(chmod(dir, 0755) == 0 && chown(dir, 65534, 0) == 0);
    CHECK(sandbox_terminal_install(&tty, dir) == -1);
    CHECK(chown(dir, 0, 0) == 0);
    CHECK(symlink(dir, link) == 0);
    CHECK(sandbox_terminal_install(&tty, link) == -1);
    CHECK(unlink(link) == 0);
    strcpy(tty.name, "../escape");
    CHECK(sandbox_terminal_install(&tty, dir) == -1);
    strcpy(tty.name, ".");
    CHECK(sandbox_terminal_install(&tty, dir) == -1);
    CHECK(rmdir(dir) == 0);
}

int main(void)
{
    capture_checks();
    /* A private /dev also disappears if a failed check aborts the test. Root
     * cases require a disposable Linux VM with mount/mknod capabilities.
     */
    if (geteuid() == 0 && !getenv("FAKEROOTKEY")) {
        CHECK(unshare(CLONE_NEWNS) == 0);
        CHECK(mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL) == 0);
        CHECK(mount("tmpfs", "/dev", "tmpfs", MS_NOSUID, "mode=0755") == 0);
        alias_checks();
    } else
        puts("SKIP root-only device and ownership checks");
    puts("session terminal checks passed");
    return 0;
}
