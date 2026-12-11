#include "nxmesh_config.hpp"
#include "debug.hpp"

namespace ams::mitm::ldn {

    namespace {
        constinit nxm_user_cfg g_cfg = {};
        constinit bool g_loaded = false;
        constinit char g_text[2048];
    }

    void NxMeshConfig::Load() {
        nxm_config_defaults(std::addressof(g_cfg));
        g_loaded = true;

        fs::FileHandle file;
        if (R_FAILED(fs::OpenFile(std::addressof(file), ConfigPath, fs::OpenMode_Read))) {
            return;
        }
        ON_SCOPE_EXIT { fs::CloseFile(file); };

        s64 size = 0;
        if (R_FAILED(fs::GetFileSize(std::addressof(size), file)) || size <= 0) {
            return;
        }
        const size_t to_read = std::min<size_t>(static_cast<size_t>(size), sizeof(g_text));
        size_t read = 0;
        if (R_FAILED(fs::ReadFile(std::addressof(read), file, 0, g_text, to_read))) {
            return;
        }
        nxm_config_parse(std::addressof(g_cfg), g_text, read);
    }

    bool NxMeshConfig::InternetEnabled() {
        return g_loaded && g_cfg.internet;
    }

    bool NxMeshConfig::ObserveEnabled() {
        return g_loaded && g_cfg.observe;
    }

    bool NxMeshConfig::BsdMitmEnabled() {
        return InternetEnabled() || (ObserveEnabled() && g_cfg.trace);
    }

    const nxm_user_cfg &NxMeshConfig::Get() {
        return g_cfg;
    }

}
