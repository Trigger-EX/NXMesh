/*
 * Live operator log for nxmesh-server: timestamped, tail -f friendly event
 * lines, rate-limited so a scanner cannot flood it, plus a periodic summary of
 * clients and rooms (in the log and in a status file for `watch`).
 */
#ifndef NXM_LIVELOG_H
#define NXM_LIVELOG_H

#include "nxm/server.h"

typedef struct {
    int port;
    const char *status_path; /* rewritten every second; NULL = off */
    int summary_secs;        /* summary block in the log; 0 = off */
} livelog_cfg;

void livelog_init(nxm_server *srv, const livelog_cfg *cfg, uint64_t now_us);
/* One timestamped line: "<time> <TAG> <text>". */
void livelog_line(const char *tag, const char *fmt, ...)
#if defined(__GNUC__)
    __attribute__((format(printf, 2, 3)))
#endif
    ;
/* Matches nxm_srv_log_fn. */
void livelog_text(void *user, const char *msg);
/* Every datagram, before the server core sees it. */
void livelog_packet(nxm_addr from, const uint8_t *data, size_t len, uint64_t now_us);
/* Matches nxm_srv_event_fn. */
void livelog_event(void *user, const nxm_srv_event *ev);
/* Call often (every loop iteration is fine). */
void livelog_tick(uint64_t now_us);

#endif
