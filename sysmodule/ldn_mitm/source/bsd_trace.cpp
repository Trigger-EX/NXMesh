#include "bsd_trace.hpp"
#include <arpa/inet.h>
#include "nxmesh_config.hpp"
#include "wan_discovery.hpp"
#include "ldn_trace.hpp"

namespace ams::mitm::bsd::trace {

    namespace {

        constexpr const char TracePath[] = "sdmc:/nxmesh-trace.log";
        constexpr const char StatsPath[] = "sdmc:/nxmesh-stats.txt";
        constexpr size_t RingSize = 512;
        constexpr s64 MaxTraceBytes = 8 * 1024 * 1024;
        constexpr size_t MaxCmd = 32;

        struct Stamped {
            u64 ms;
            Event ev;
        };

        constinit bool g_enabled = false;
        constinit os::SdkMutex g_lock;
        constinit Stamped g_ring[RingSize] = {};
        constinit size_t g_head = 0;  /* next slot to write */
        constinit size_t g_count = 0; /* records not yet written out */
        constinit u64 g_dropped = 0;
        constinit u64 g_calls[MaxCmd] = {};
        constinit u64 g_translated[MaxCmd] = {};

        constexpr size_t WriterStackSize = 0x4000;
        alignas(os::ThreadStackAlignment) constinit u8 g_writer_stack[WriterStackSize];
        constinit os::ThreadType g_writer;

        const char *CmdName(u16 cmd) {
            switch (cmd) {
                case 2:  return "socket";
                case 3:  return "socket_exempt";
                case 8:  return "recv";
                case 9:  return "recvfrom";
                case 10: return "send";
                case 11: return "sendto";
                case 13: return "bind";
                case 14: return "connect";
                case 15: return "getpeername";
                case 21: return "setsockopt";
                case 26: return "close";
                default: return "cmd";
            }
        }

        const char *KindName(Kind k) {
            switch (k) {
                case Kind_Observed:    return "seen";
                case Kind_Passthrough: return "pass";
                case Kind_Translated:  return "XLAT";
                case Kind_Forwarded:   return "fwd";
                default:               return "?";
            }
        }

        size_t FormatAddr(char *out, size_t size, u32 ip, u16 port) {
            return util::TSNPrintf(out, size, "%u.%u.%u.%u:%u", (ip >> 24) & 0xFF, (ip >> 16) & 0xFF, (ip >> 8) & 0xFF, ip & 0xFF, port);
        }

        size_t FormatEvent(char *out, size_t size, const Stamped &s) {
            const Event &e = s.ev;
            size_t n = util::TSNPrintf(out, size, "%9lu %-4s %-13s fd=%d", s.ms, KindName(e.kind), CmdName(e.cmd), e.fd);
            if (e.cmd == 8 || e.cmd == 9 || e.cmd == 10 || e.cmd == 11) {
                n += util::TSNPrintf(out + n, size - n, " len=%u flags=0x%x", e.size, e.arg);
            }
            if (e.cmd == 2 || e.cmd == 3) {
                n += util::TSNPrintf(out + n, size - n, " type=%d", e.arg);
            }
            if (e.ip != 0 || e.port != 0) {
                n += util::TSNPrintf(out + n, size - n, " addr=");
                n += FormatAddr(out + n, size - n, e.ip, e.port);
            }
            if (e.kind == Kind_Translated) {
                n += util::TSNPrintf(out + n, size - n, " as=");
                n += FormatAddr(out + n, size - n, e.ip2, e.port2);
            }
            if (e.cmd == 21) {
                n += util::TSNPrintf(out + n, size - n, " level=%d opt=%d val=%d", e.arg, e.opt, e.optval);
            }
            if (e.head_len > 0) {
                n += util::TSNPrintf(out + n, size - n, " head=");
                for (size_t i = 0; i < e.head_len && n + 3 < size; i++) {
                    n += util::TSNPrintf(out + n, size - n, "%02x", e.head[i]);
                }
            }
            if (e.kind == Kind_Translated || e.kind == Kind_Forwarded) {
                n += util::TSNPrintf(out + n, size - n, " ret=%d errno=%d", e.ret, e.err);
            }
            n += util::TSNPrintf(out + n, size - n, "\n");
            return std::min(n, size);
        }

        /* Write `len` bytes at the end of `path`, creating it if needed. */
        void Append(const char *path, const char *buf, size_t len, s64 *offset) {
            fs::FileHandle f;
            if (R_FAILED(fs::OpenFile(std::addressof(f), path, fs::OpenMode_Write | fs::OpenMode_AllowAppend))) {
                /* deleted under us (nxmesh-admin logs --delete): start a new one */
                if (R_FAILED(fs::CreateFile(path, 0)) ||
                    R_FAILED(fs::OpenFile(std::addressof(f), path, fs::OpenMode_Write | fs::OpenMode_AllowAppend))) {
                    return;
                }
                *offset = 0;
            }
            if (R_SUCCEEDED(fs::WriteFile(f, *offset, buf, len, fs::WriteOption::Flush))) {
                *offset += len;
            }
            fs::CloseFile(f);
        }

        void Replace(const char *path, const char *buf, size_t len) {
            bool has = false;
            if (R_FAILED(fs::HasFile(std::addressof(has), path))) {
                return;
            }
            if (!has && R_FAILED(fs::CreateFile(path, 0))) {
                return;
            }
            fs::FileHandle f;
            if (R_FAILED(fs::OpenFile(std::addressof(f), path, fs::OpenMode_Write | fs::OpenMode_AllowAppend))) {
                return;
            }
            if (R_SUCCEEDED(fs::SetFileSize(f, len))) {
                static_cast<void>(fs::WriteFile(f, 0, buf, len, fs::WriteOption::Flush));
            }
            fs::CloseFile(f);
        }

        void WriteStats(char *buf, size_t size) {
            u64 calls[MaxCmd], translated[MaxCmd], dropped;
            {
                std::scoped_lock lk(g_lock);
                std::memcpy(calls, g_calls, sizeof(calls));
                std::memcpy(translated, g_translated, sizeof(translated));
                dropped = g_dropped;
            }
            size_t n = util::TSNPrintf(buf, size, "uptime_ms %lu\ntrace_dropped %lu\n",
                                       os::GetSystemTick().ToTimeSpan().GetMilliSeconds(), dropped);
            for (size_t i = 0; i < MaxCmd && n < size; i++) {
                if (calls[i] != 0) {
                    n += util::TSNPrintf(buf + n, size - n, "bsd %s(%zu) calls %lu translated %lu\n", CmdName(i), i, calls[i], translated[i]);
                }
            }
            if (n < size) {
                n += ldn::FormatNodeStats(buf + n, size - n);
            }
            Replace(StatsPath, buf, std::min(n, size));
        }

        void WriterThread(void *) {
            static char buf[0x2000];
            s64 offset = 0;
            {
                /* Start a fresh trace each boot. */
                bool has = false;
                if (R_SUCCEEDED(fs::HasFile(std::addressof(has), TracePath)) && has) {
                    static_cast<void>(fs::DeleteFile(TracePath));
                }
                static_cast<void>(fs::CreateFile(TracePath, 0));
                const char head[] = "# nxmesh socket trace: ms kind call fd ...  (XLAT = address rewritten by nxmesh)\n";
                Append(TracePath, head, sizeof(head) - 1, std::addressof(offset));
            }
            u64 last_stats = 0;
            bool full_noted = false;
            for (;;) {
                os::SleepThread(TimeSpan::FromMilliSeconds(250));
                ldn::trace::Flush();

                size_t used = 0;
                {
                    std::scoped_lock lk(g_lock);
                    while (g_count > 0 && used + 256 < sizeof(buf)) {
                        const size_t idx = (g_head + RingSize - g_count) % RingSize;
                        used += FormatEvent(buf + used, sizeof(buf) - used, g_ring[idx]);
                        g_count--;
                    }
                }
                if (used > 0) {
                    if (offset < MaxTraceBytes) {
                        Append(TracePath, buf, used, std::addressof(offset));
                    } else if (!full_noted) {
                        const char note[] = "# trace file full; counts continue in nxmesh-stats.txt\n";
                        Append(TracePath, note, sizeof(note) - 1, std::addressof(offset));
                        full_noted = true;
                    }
                }

                const u64 now = os::GetSystemTick().ToTimeSpan().GetMilliSeconds();
                if (now - last_stats >= 1000) {
                    last_stats = now;
                    WriteStats(buf, sizeof(buf));
                }
            }
        }

    }

    bool Enabled() {
        return g_enabled;
    }

    void Start() {
        if (!ldn::NxMeshConfig::Get().trace) {
            return;
        }
        if (R_FAILED(os::CreateThread(std::addressof(g_writer), WriterThread, nullptr, g_writer_stack, WriterStackSize, 20))) {
            return;
        }
        os::SetThreadNamePointer(std::addressof(g_writer), "nxmesh::Trace");
        g_enabled = true;
        os::StartThread(std::addressof(g_writer));
    }

    void Record(const Event &ev) {
        if (!g_enabled) {
            return;
        }
        const u64 ms = os::GetSystemTick().ToTimeSpan().GetMilliSeconds();
        std::scoped_lock lk(g_lock);
        if (ev.cmd < MaxCmd) {
            g_calls[ev.cmd]++;
            if (ev.kind == Kind_Translated) {
                g_translated[ev.cmd]++;
            }
        }
        if (g_count == RingSize) {
            g_dropped++;
            return;
        }
        g_ring[g_head] = { ms, ev };
        g_head = (g_head + 1) % RingSize;
        g_count++;
    }

}
