/* User configuration (sdmc:/config/nxmesh/config.ini on the console). */
#ifndef NXM_CONFIG_H
#define NXM_CONFIG_H

#include "nxm_node.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
    bool internet; /* false: behave exactly like stock ldn_mitm (LAN play) */
    /* mode = observe: leave local wireless to the real radio, but record what
     * the game asks of ldn:u and does with its sockets (debugging). */
    bool observe;
    bool log;
    bool trace; /* record game socket calls to sdmc:/nxmesh-trace.log (debugging) */
    /* remote_admin = yes: keep a link to the server so its operator can pull
     * logs and push updates (nxm/admin.h). Off unless the owner turns it on. */
    bool remote_admin;
    char name[32]; /* how this console shows up for the operator */
    nxm_node_cfg node;
} nxm_user_cfg;

void nxm_config_defaults(nxm_user_cfg *cfg);
/* Parse INI text. Unknown keys and malformed lines are ignored. */
void nxm_config_parse(nxm_user_cfg *cfg, const char *text, size_t len);

#ifdef __cplusplus
}
#endif
#endif
