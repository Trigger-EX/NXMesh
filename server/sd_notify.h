/*
 * Minimal sd_notify(3) without libsystemd: send "STATUS=..." (or any other
 * notify line) to systemd so `systemctl status` shows it. Does nothing when
 * NOTIFY_SOCKET is unset (not under systemd, or the unit has no
 * NotifyAccess=). Linux only.
 */
#ifndef NXM_SD_NOTIFY_H
#define NXM_SD_NOTIFY_H

#include <stddef.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

static inline void nxm_sd_notify(const char *msg) {
    const char *path = getenv("NOTIFY_SOCKET");
    if (!path || (path[0] != '/' && path[0] != '@')) return;
    size_t plen = strlen(path);
    struct sockaddr_un sa;
    if (plen >= sizeof(sa.sun_path)) return;
    memset(&sa, 0, sizeof(sa));
    sa.sun_family = AF_UNIX;
    memcpy(sa.sun_path, path, plen);
    if (sa.sun_path[0] == '@') sa.sun_path[0] = 0; /* abstract namespace */
    int fd = socket(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (fd < 0) return;
    sendto(fd, msg, strlen(msg), MSG_NOSIGNAL, (struct sockaddr *)&sa,
           (socklen_t)(offsetof(struct sockaddr_un, sun_path) + plen));
    close(fd);
}

#endif
