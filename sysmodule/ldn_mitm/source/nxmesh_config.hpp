#pragma once
#include <stratosphere.hpp>
#include "nxm_config.h"

namespace ams::mitm::ldn {

    /* sdmc:/config/nxmesh/config.ini, read once at boot. Without the file (or
     * with mode=lan) the sysmodule behaves exactly like stock ldn_mitm. */
    class NxMeshConfig {
        public:
            static constexpr const char ConfigPath[] = "sdmc:/config/nxmesh/config.ini";
            static void Load();
            static bool InternetEnabled();
            static const nxm_user_cfg &Get();
    };

}
