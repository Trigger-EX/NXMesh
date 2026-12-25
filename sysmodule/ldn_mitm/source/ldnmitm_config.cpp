#include <cstring>
#include "ldnmitm_config.hpp"
#include "debug.hpp"

namespace ams::mitm::ldn {
    std::atomic_bool LdnConfig::LdnEnabled = true;

    namespace {
        constinit os::SdkMutex g_off_file_lock;

        Result SaveEnabled(bool enabled) {
            bool off = false;
            R_TRY(fs::HasFile(std::addressof(off), LdnConfig::OffFilePath));
            if (enabled && off) {
                R_TRY(fs::DeleteFile(LdnConfig::OffFilePath));
            } else if (!enabled && !off) {
                /* Without a config.ini the directory may not exist yet;
                 * CreateFile reports it if this did not help. */
                static_cast<void>(fs::CreateDirectory("sdmc:/config"));
                static_cast<void>(fs::CreateDirectory("sdmc:/config/nxmesh"));
                R_TRY(fs::CreateFile(LdnConfig::OffFilePath, 0));
            }
            R_SUCCEED();
        }
    }

    void LdnConfig::Load() {
        bool off = false;
        if (R_SUCCEEDED(fs::HasFile(std::addressof(off), OffFilePath))) {
            LdnEnabled = !off;
        }
    }

    Result LdnConfig::GetVersion(sf::Out<LdnMitmVersion> version) {
        std::strcpy(version.GetPointer()->raw, GITDESCVER);
        
        R_SUCCEED();
    }
    Result LdnConfig::GetLogging(sf::Out<u32> enabled) {
        return ::GetLogging(enabled.GetPointer());
    }
    Result LdnConfig::SetLogging(u32 enabled) {
        return ::SetLogging(enabled);
    }
    Result LdnConfig::GetEnabled(sf::Out<u32> enabled) {
        enabled.SetValue(LdnEnabled);
        
        R_SUCCEED();
    }
    Result LdnConfig::SetEnabled(u32 enabled) {
        std::scoped_lock lk(g_off_file_lock);
        LdnEnabled = enabled != 0;

        /* The switch works for this boot even if the card can't be written.
         * The file calls do IPC of their own, so keep the request we are
         * answering intact, as the log does. */
        u8 tls[0x100];
        std::memcpy(tls, armGetTls(), sizeof(tls));
        const Result rc = SaveEnabled(enabled != 0);
        std::memcpy(armGetTls(), tls, sizeof(tls));
        LogFormat("SetEnabled %u, saved: %x", enabled, rc.GetValue());

        R_SUCCEED();
    }
}
