#include "ldn_trace.hpp"
#include "nxmesh_config.hpp"

namespace ams::mitm::ldn::trace {

    namespace {

        constexpr const char LogPath[] = "sdmc:/nxmesh-ldn.log";
        constexpr s64 MaxLogBytes = 4 * 1024 * 1024;
        /* Large enough for a NetworkInfo (0x480), the largest thing recorded. */
        constexpr size_t MaxData = 0x480;
        constexpr size_t RingSize = 32;

        struct Rec {
            u64 ms;
            const char *call;
            const char *tag;
            u32 rc;
            u64 a, b;
            u16 size;
            u8 data[MaxData];
        };

        constinit bool g_enabled = false;
        constinit os::SdkMutex g_lock;
        constinit Rec g_ring[RingSize] = {};
        constinit size_t g_head = 0;
        constinit size_t g_count = 0;
        constinit u64 g_dropped = 0;

        /* Writer-thread state. */
        constinit s64 g_offset = 0;
        constinit bool g_file_ready = false;
        constinit bool g_full_noted = false;
        constinit Rec g_out = {};
        /* One record: header + 2 hex chars per data byte + newline. */
        constinit char g_line[0x100 + 2 * MaxData + 2] = {};

        void Append(const char *buf, size_t len) {
            fs::FileHandle f;
            if (R_FAILED(fs::OpenFile(std::addressof(f), LogPath, fs::OpenMode_Write | fs::OpenMode_AllowAppend))) {
                /* deleted under us (nxmesh-admin logs --delete): start a new one */
                if (R_FAILED(fs::CreateFile(LogPath, 0)) ||
                    R_FAILED(fs::OpenFile(std::addressof(f), LogPath, fs::OpenMode_Write | fs::OpenMode_AllowAppend))) {
                    return;
                }
                g_offset = 0;
            }
            if (R_SUCCEEDED(fs::WriteFile(f, g_offset, buf, len, fs::WriteOption::Flush))) {
                g_offset += len;
            }
            fs::CloseFile(f);
        }

        void PrepareFile() {
            /* A fresh log each boot. */
            bool has = false;
            if (R_SUCCEEDED(fs::HasFile(std::addressof(has), LogPath)) && has) {
                static_cast<void>(fs::DeleteFile(LogPath));
            }
            static_cast<void>(fs::CreateFile(LogPath, 0));
            const char *mode = NxMeshConfig::ObserveEnabled() ? "observe (real radio)" : (NxMeshConfig::InternetEnabled() ? "internet (nxmesh)" : "lan (ldn_mitm)");
            const size_t n = util::TSNPrintf(g_line, sizeof(g_line), "# nxmesh ldn:u trace, mode %s: ms call rc a b [tag=hex]\n", mode);
            Append(g_line, n);
            g_file_ready = true;
        }

        size_t Format(const Rec &r) {
            size_t n = util::TSNPrintf(g_line, sizeof(g_line), "%lu %s rc=0x%x a=%lu b=%lu", r.ms, r.call, r.rc, r.a, r.b);
            if (r.tag != nullptr) {
                static constexpr char Hex[] = "0123456789abcdef";
                n += util::TSNPrintf(g_line + n, sizeof(g_line) - n, " %s=", r.tag);
                for (size_t i = 0; i < r.size && n + 3 < sizeof(g_line); i++) {
                    g_line[n++] = Hex[r.data[i] >> 4];
                    g_line[n++] = Hex[r.data[i] & 0xF];
                }
            }
            g_line[n++] = '\n';
            return n;
        }

        u32 Fnv1a(const void *data, size_t size) {
            const u8 *p = static_cast<const u8 *>(data);
            u32 h = 2166136261u;
            for (size_t i = 0; i < size; i++) {
                h = (h ^ p[i]) * 16777619u;
            }
            return h;
        }

    }

    bool Enabled() {
        return g_enabled;
    }

    void Start() {
        g_enabled = NxMeshConfig::Get().trace;
    }

    void Record(const char *call, Result rc, u64 a, u64 b, const char *tag, const void *data, size_t size) {
        if (!g_enabled) {
            return;
        }
        const u64 ms = os::GetSystemTick().ToTimeSpan().GetMilliSeconds();
        std::scoped_lock lk(g_lock);
        if (g_count == RingSize) {
            g_dropped++;
            return;
        }
        Rec &r = g_ring[g_head];
        r.ms = ms;
        r.call = call;
        r.rc = rc.GetValue();
        r.a = a;
        r.b = b;
        r.tag = (data != nullptr && size > 0) ? tag : nullptr;
        r.size = static_cast<u16>(std::min(size, MaxData));
        if (r.tag != nullptr) {
            std::memcpy(r.data, data, r.size);
        }
        g_head = (g_head + 1) % RingSize;
        g_count++;
    }

    void Flush() {
        if (!g_enabled) {
            return;
        }
        if (!g_file_ready) {
            PrepareFile();
        }
        for (;;) {
            u64 dropped = 0;
            {
                std::scoped_lock lk(g_lock);
                if (g_count == 0) {
                    break;
                }
                g_out = g_ring[(g_head + RingSize - g_count) % RingSize];
                g_count--;
                dropped = g_dropped;
                g_dropped = 0;
            }
            if (g_offset >= MaxLogBytes) {
                if (!g_full_noted) {
                    const char note[] = "# ldn trace file full\n";
                    Append(note, sizeof(note) - 1);
                    g_full_noted = true;
                }
                continue;
            }
            if (dropped != 0) {
                const size_t n = util::TSNPrintf(g_line, sizeof(g_line), "# %lu records dropped (ring full)\n", dropped);
                Append(g_line, n);
            }
            Append(g_line, Format(g_out));
        }
    }

    bool Dedup::Changed(int slot, const void *data, size_t size) {
        if (slot < 0 || slot >= Slots) {
            return true;
        }
        const u32 h = Fnv1a(data, size);
        if (m_seen[slot] && m_hash[slot] == h) {
            return false;
        }
        m_seen[slot] = true;
        m_hash[slot] = h;
        return true;
    }

}
