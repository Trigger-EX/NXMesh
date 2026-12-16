/*
 * Minimal sd_notify(3) without libsystemd: send "STATUS=..." (or any other
 * notify line) to systemd so `systemctl status` shows it. Does nothing when
 * NOTIFY_SOCKET is unset (not under systemd, or the unit has no
 * NotifyAccess=). Also a journal writer, below. Linux only.
 */
#ifndef NXM_SD_NOTIFY_H
#define NXM_SD_NOTIFY_H

#include <stddef.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

/* Send one datagram to a unix socket path ('@' = abstract). 0 on success. */
static inline int nxm_sd_send(const char *path, const char *msg, size_t len) {
    if (!path || (path[0] != '/' && path[0] != '@')) return -1;
    size_t plen = strlen(path);
    struct sockaddr_un sa;
    if (plen >= sizeof(sa.sun_path)) return -1;
    memset(&sa, 0, sizeof(sa));
    sa.sun_family = AF_UNIX;
    memcpy(sa.sun_path, path, plen);
    if (sa.sun_path[0] == '@') sa.sun_path[0] = 0; /* abstract namespace */
    int fd = socket(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (fd < 0) return -1;
    ssize_t n = sendto(fd, msg, len, MSG_NOSIGNAL, (struct sockaddr *)&sa,
                       (socklen_t)(offsetof(struct sockaddr_un, sun_path) + plen));
    close(fd);
    return n == (ssize_t)len ? 0 : -1;
}

static inline void nxm_sd_notify(const char *msg) { nxm_sd_send(getenv("NOTIFY_SOCKET"), msg, strlen(msg)); }

/*
 * Write one line straight into the systemd journal (its native protocol, what
 * sd_journal_print uses), so it shows in `journalctl -u UNIT` whatever the
 * unit's StandardOutput= says. journald tags it with the unit from our cgroup.
 * Returns 0 if journald took it; -1 means use stdout instead.
 * priority: 3 err, 4 warning, 6 info.
 */
static inline int nxm_sd_journal(const char *ident, int priority, const char *msg) {
    char buf[512];
    int n = snprintf(buf, sizeof(buf), "SYSLOG_IDENTIFIER=%s\nPRIORITY=%d\nMESSAGE=%s\n", ident, priority, msg);
    if (n < 0 || (size_t)n >= sizeof(buf)) return -1;
    /* a newline inside the message (say, in a lobby name a client sent) would
     * start a new field; keep MESSAGE= one line */
    for (char *p = strstr(buf, "MESSAGE=") + 8; p < buf + n - 1; p++)
        if ((unsigned char)*p < 0x20) *p = '?';
    return nxm_sd_send("/run/systemd/journal/socket", buf, (size_t)n);
}

#endif
