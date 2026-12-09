/* User configuration (sdmc:/config/nxmesh/config.ini on the console). */
#ifndef NXM_CONFIG_H
#define NXM_CONFIG_H

#include "nxm_node.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
    bool internet; /* false: behave exactly like stock ldn_mitm (LAN play) */
    bool log;
    bool trace; /* record game socket calls to sdmc:/nxmesh-trace.log (debugging) */
    nxm_node_cfg node;
} nxm_user_cfg;

void nxm_config_defaults(nxm_user_cfg *cfg);
/* Parse INI text. Unknown keys and malformed lines are ignored. */
void nxm_config_parse(nxm_user_cfg *cfg, const char *text, size_t len);

#ifdef __cplusplus
}
#endif
#endif
