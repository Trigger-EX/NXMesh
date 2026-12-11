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
            /* mode = observe: real radio, every call recorded (needs trace = yes to be useful). */
            static bool ObserveEnabled();
            /* The bsd:u mitm runs for internet mode, and for observe mode with trace on. */
            static bool BsdMitmEnabled();
            static const nxm_user_cfg &Get();
    };

}
