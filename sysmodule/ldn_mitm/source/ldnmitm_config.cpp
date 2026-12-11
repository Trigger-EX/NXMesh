#include <cstring>
#include "ldnmitm_config.hpp"
#include "debug.hpp"
#include "nxmesh_status.h"
#include "wan_discovery.hpp"

namespace ams::mitm::ldn {
    std::atomic_bool LdnConfig::LdnEnabled = true;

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
        LdnEnabled = enabled;
        
        R_SUCCEED();
    }
    Result LdnConfig::GetNxMeshStatus(const sf::OutBuffer &out) {
        R_UNLESS(out.GetSize() >= sizeof(NxMeshStatus), MAKERESULT(0xCB, 32));
        NxMeshStatus st;
        FillNxMeshStatus(std::addressof(st));
        st.enabled = LdnEnabled ? 1 : 0;
        std::memcpy(out.GetPointer(), std::addressof(st), sizeof(st));
        R_SUCCEED();
    }
}
