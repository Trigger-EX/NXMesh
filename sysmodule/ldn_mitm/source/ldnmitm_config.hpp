#pragma once

#include <switch.h>
#include <stratosphere.hpp>
#include "interfaces/iconfig.hpp"

namespace ams::mitm::ldn {

    class LdnConfig {
        public:
            /* Present while nxmesh is switched off, so the choice outlives a
             * reboot. Can also be created or deleted by hand. */
            static constexpr const char OffFilePath[] = "sdmc:/config/nxmesh/off";
            /* Reads the saved choice; call once at boot, after the SD mount. */
            static void Load();
            static bool getEnabled() {
                return LdnEnabled;
            }
        protected:
            static std::atomic_bool LdnEnabled;
        public:

            Result GetVersion(sf::Out<LdnMitmVersion> version);
            Result GetLogging(sf::Out<u32> enabled);
            Result SetLogging(u32 enabled);
            Result GetEnabled(sf::Out<u32> enabled);
            Result SetEnabled(u32 enabled);
    };
    static_assert(ams::mitm::ldn::IsILdnConfig<LdnConfig>);

}
