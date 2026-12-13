/*
 * The server's admin socket: a Unix socket next to server.key that
 * tools/nxmesh-admin talks to. It lists the consoles that have their remote
 * admin link up and passes requests to them, retransmitting until each one is
 * answered (see core/include/nxm/admin.h).
 *
 * Only local users who can open the socket file get in; it is created 0600,
 * so that means the account the server runs as (and root). Remote operators
 * come in over SSH like for everything else on the server.
 *
 * Framing, both ways: u32 length (little-endian), then the body.
 *   tool -> server: u32 tag, u8 cmd, ...
 *       cmd 1 LIST                 -> text, one console per line
 *       cmd 2 RPC  u32 console id, u8 op, op arguments
 *   server -> tool: u32 tag, u8 status, payload (the console's answer)
 */
#ifndef NXM_ADMIN_SOCK_H
#define NXM_ADMIN_SOCK_H

#include <poll.h>

#include "nxm/server.h"

#define ADM_SOCK_MAX_FDS 9

/* 0 on success; logs and returns -1 on failure. */
int adm_sock_open(const char *path);
void adm_sock_close(void);
/* Fill pollfds for the socket and its connections; returns how many. */
int adm_sock_pollfds(struct pollfd *fds);
void adm_sock_handle(nxm_server *srv, const struct pollfd *fds, int n, uint64_t now_us);
/* Is any request waiting for a console's answer? Then adm_sock_tick needs
 * its 20 ms cadence for retransmits, even with only admin links connected. */
bool adm_sock_busy(void);
/* Retransmits and timeouts; call every ~20 ms while adm_sock_busy(). */
void adm_sock_tick(nxm_server *srv, uint64_t now_us);
/* nxm_srv_cfg.adm_resp */
void adm_sock_on_resp(void *user, uint32_t client_id, uint32_t req_id, uint8_t status, const uint8_t *data, size_t len);

#endif
