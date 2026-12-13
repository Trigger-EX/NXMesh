#include "nxmesh_admin.hpp"

#include <arpa/inet.h>
#include <netdb.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>
#include <fcntl.h>
#include <errno.h>

#include "debug.hpp"
#include "nxmesh_config.hpp"
#include "wan_discovery.hpp"
#include "nxm/admin.h"

namespace ams::mitm::ldn::admin {

    namespace {

        constexpr size_t ThreadStackSize = 0x10000;
        /* The lowest of our threads (HOS priority 48, under the main thread's
         * 42 and the game pump's 32): it only moves files and keepalives. */
        constexpr s32 ThreadPriority = 20;

        constinit nxm_admin g_admin = {};
        alignas(os::ThreadStackAlignment) constinit u8 g_stack[ThreadStackSize];
        constinit os::ThreadType g_thread;
        constinit int g_fd = -1;

        /* ---- the SD card for the admin core: paths relative to its root ---- */

        constexpr size_t PathMax = 0x320;

        bool Full(char *out, const char *path) {
            const int n = util::TSNPrintf(out, PathMax, "sdmc:/%s", path);
            return n > 0 && static_cast<size_t>(n) < PathMax;
        }

        int Status(Result rc) {
            if (R_SUCCEEDED(rc)) {
                return NXM_ADM_OK;
            }
            return fs::ResultPathNotFound::Includes(rc) ? NXM_ADM_E_NOENT : NXM_ADM_E_IO;
        }

        int FsStat(void *, const char *path, bool *is_dir, uint64_t *size) {
            char p[PathMax];
            if (!Full(p, path)) return NXM_ADM_E_BADREQ;
            fs::DirectoryEntryType type;
            if (const auto rc = fs::GetEntryType(std::addressof(type), p); R_FAILED(rc)) return Status(rc);
            *is_dir = type == fs::DirectoryEntryType_Directory;
            *size = 0;
            if (*is_dir) return NXM_ADM_OK;
            fs::FileHandle f;
            if (const auto rc = fs::OpenFile(std::addressof(f), p, fs::OpenMode_Read); R_FAILED(rc)) return Status(rc);
            s64 sz = 0;
            const auto rc = fs::GetFileSize(std::addressof(sz), f);
            fs::CloseFile(f);
            *size = static_cast<uint64_t>(sz);
            return Status(rc);
        }

        int FsRead(void *, const char *path, uint64_t offset, uint8_t *buf, size_t len, size_t *got) {
            char p[PathMax];
            if (!Full(p, path)) return NXM_ADM_E_BADREQ;
            fs::FileHandle f;
            if (const auto rc = fs::OpenFile(std::addressof(f), p, fs::OpenMode_Read); R_FAILED(rc)) return Status(rc);
            const auto rc = fs::ReadFile(got, f, static_cast<s64>(offset), buf, len);
            fs::CloseFile(f);
            return Status(rc);
        }

        int FsWrite(void *, const char *path, uint64_t offset, const uint8_t *buf, size_t len) {
            char p[PathMax];
            if (!Full(p, path)) return NXM_ADM_E_BADREQ;
            fs::FileHandle f;
            if (const auto rc = fs::OpenFile(std::addressof(f), p, fs::OpenMode_Write | fs::OpenMode_AllowAppend); R_FAILED(rc)) return Status(rc);
            /* ams::fs aborts on closing a file with unflushed writes: flush every write */
            const auto rc = fs::WriteFile(f, static_cast<s64>(offset), buf, len, fs::WriteOption::Flush);
            fs::CloseFile(f);
            return Status(rc);
        }

        int FsCreate(void *, const char *path) {
            char p[PathMax];
            if (!Full(p, path)) return NXM_ADM_E_BADREQ;
            if (const auto rc = fs::EnsureParentDirectory(p); R_FAILED(rc)) return Status(rc);
            bool has = false;
            if (R_SUCCEEDED(fs::HasFile(std::addressof(has), p)) && has) {
                if (const auto rc = fs::DeleteFile(p); R_FAILED(rc)) return Status(rc);
            }
            return Status(fs::CreateFile(p, 0));
        }

        int FsRemove(void *, const char *path) {
            char p[PathMax];
            if (!Full(p, path)) return NXM_ADM_E_BADREQ;
            return Status(fs::DeleteFile(p));
        }

        int FsRename(void *, const char *from, const char *to) {
            char a[PathMax], b[PathMax];
            if (!Full(a, from) || !Full(b, to)) return NXM_ADM_E_BADREQ;
            if (const auto rc = fs::EnsureParentDirectory(b); R_FAILED(rc)) return Status(rc);
            return Status(fs::RenameFile(a, b));
        }

        constinit fs::DirectoryEntry g_entries[8] = {};

        int FsList(void *, const char *path, uint32_t index, char *name, size_t name_cap, bool *is_dir, uint64_t *size) {
            char p[PathMax];
            if (!Full(p, path)) return NXM_ADM_E_BADREQ;
            fs::DirectoryHandle d;
            if (const auto rc = fs::OpenDirectory(std::addressof(d), p, fs::OpenDirectoryMode_All); R_FAILED(rc)) return Status(rc);
            ON_SCOPE_EXIT { fs::CloseDirectory(d); };
            uint32_t seen = 0;
            for (;;) {
                s64 count = 0;
                if (const auto rc = fs::ReadDirectory(std::addressof(count), g_entries, d, util::size(g_entries)); R_FAILED(rc)) return Status(rc);
                if (count <= 0) return NXM_ADM_E_NOENT;
                for (s64 i = 0; i < count; i++, seen++) {
                    if (seen != index) continue;
                    util::Strlcpy(name, g_entries[i].name, name_cap);
                    *is_dir = g_entries[i].type == fs::DirectoryEntryType_Directory;
                    *size = *is_dir ? 0 : static_cast<uint64_t>(g_entries[i].file_size);
                    return NXM_ADM_OK;
                }
            }
        }

        constexpr nxm_adm_fs SdCard = {nullptr, FsStat, FsRead, FsWrite, FsCreate, FsRemove, FsRename, FsList};

        void Log(void *, const char *msg) {
            LogFormat("admin: %s", msg);
        }

        /* ---- restarting the console ----
         * Atmosphere only turns a reboot into "reboot into Atmosphere" for the
         * HOME menu's power button and homebrew apps, not for a sysmodule. A
         * plain reboot of an unpatched (Erista) console would come back in
         * stock firmware or RCM, out of reach. So do what Atmosphere does
         * there: put reboot_payload.bin in IRAM and reboot into it. Mariko
         * consoles have a modchip that brings Atmosphere back by itself. */

        constexpr uintptr_t IramBase = 0x40000000ul;
        constexpr uintptr_t IramPayloadBase = 0x40010000ul;
        constexpr size_t IramSize = 0x40000;
        constexpr size_t IramPayloadMaxSize = 0x24000;
        constexpr const char RebootPayloadPath[] = "sdmc:/atmosphere/reboot_payload.bin";

        alignas(os::MemoryPageSize) constinit u8 g_work_page[os::MemoryPageSize];
        alignas(os::MemoryPageSize) constinit u8 g_payload[IramPayloadMaxSize];

        bool IsErista() {
            u64 hw = 0;
            if (R_FAILED(splInitialize())) return false;
            const bool ok = R_SUCCEEDED(splGetConfig(SplConfigItem_HardwareType, std::addressof(hw)));
            splExit();
            /* 0 Icosa, 1 Copper: the original Tegra X1 */
            return ok && (hw == 0 || hw == 1);
        }

        bool LoadRebootPayload(size_t *out) {
            fs::FileHandle f;
            if (R_FAILED(fs::OpenFile(std::addressof(f), RebootPayloadPath, fs::OpenMode_Read))) return false;
            ON_SCOPE_EXIT { fs::CloseFile(f); };
            s64 size = 0;
            if (R_FAILED(fs::GetFileSize(std::addressof(size), f)) || size <= 0 || static_cast<size_t>(size) > sizeof(g_payload)) return false;
            std::memset(g_payload, 0xFF, sizeof(g_payload));
            size_t got = 0;
            if (R_FAILED(fs::ReadFile(std::addressof(got), f, 0, g_payload, static_cast<size_t>(size))) || got != static_cast<size_t>(size)) return false;
            *out = got;
            return true;
        }

        void RebootToPayload(size_t size) {
            std::memset(g_work_page, 0xFF, sizeof(g_work_page));
            for (size_t ofs = 0; ofs < IramSize; ofs += sizeof(g_work_page)) {
                exosphere::CopyToIram(IramBase + ofs, g_work_page, sizeof(g_work_page));
            }
            for (size_t ofs = 0; ofs < size; ofs += sizeof(g_work_page)) {
                std::memcpy(g_work_page, g_payload + ofs, sizeof(g_work_page));
                exosphere::CopyToIram(IramPayloadBase + ofs, g_work_page, sizeof(g_work_page));
            }
            if (R_SUCCEEDED(splInitialize())) {
                exosphere::ForceRebootToIramPayload();
            }
        }

        void Reboot(void *) {
            size_t size = 0;
            if (IsErista()) {
                if (LoadRebootPayload(std::addressof(size))) {
                    LogFormat("admin: restarting through atmosphere/reboot_payload.bin");
                    RebootToPayload(size);
                } else {
                    /* would come back without Atmosphere: refuse */
                    LogFormat("admin: no atmosphere/reboot_payload.bin, not restarting (it would boot stock firmware)");
                    return;
                }
            }
            LogFormat("admin: restarting");
            if (R_SUCCEEDED(spsmInitialize())) {
                spsmShutdown(true);
                spsmExit();
            }
            if (R_SUCCEEDED(bpcInitialize())) {
                bpcRebootSystem();
                bpcExit();
            }
            LogFormat("admin: restart failed");
        }

        /* "In a game" means an nxmesh room is open. */
        bool InGame(void *) {
            NodeRef ref;
            return ref && nxm_node_room(ref.get(), nullptr, nullptr);
        }

        /* ---- the link ---- */

        void Send(void *, nxm_addr to, const uint8_t *data, size_t len) {
            if (g_fd < 0) return;
            struct sockaddr_in sa = {};
            sa.sin_family = AF_INET;
            sa.sin_addr.s_addr = htonl(to.ip);
            sa.sin_port = htons(to.port);
            ::sendto(g_fd, data, len, 0, reinterpret_cast<struct sockaddr *>(std::addressof(sa)), sizeof(sa));
        }

        void Random(void *, uint8_t *out, size_t len) {
            randomGet(out, len);
        }

        /* Our key is new every boot, so a monotonic clock is enough. */
        void Tai64n(void *, uint8_t out[12]) {
            const u64 ns = armTicksToNs(armGetSystemTick());
            const u64 sec = ns / 1000000000ull + 0x400000000000000aull;
            const u32 nsec = static_cast<u32>(ns % 1000000000ull);
            for (int i = 0; i < 8; i++) out[i] = static_cast<u8>(sec >> (56 - 8 * i));
            for (int i = 0; i < 4; i++) out[8 + i] = static_cast<u8>(nsec >> (24 - 8 * i));
        }

        int OpenSocket() {
            const int fd = ::socket(AF_INET, SOCK_DGRAM, 0);
            if (fd < 0) return -1;
            struct sockaddr_in sa = {};
            sa.sin_family = AF_INET;
            if (::bind(fd, reinterpret_cast<struct sockaddr *>(std::addressof(sa)), sizeof(sa)) != 0) {
                ::close(fd);
                return -1;
            }
            ::fcntl(fd, F_SETFL, ::fcntl(fd, F_GETFL, 0) | O_NONBLOCK);
            return fd;
        }

        void CloseSocket() {
            if (g_fd >= 0) {
                ::close(g_fd);
                g_fd = -1;
            }
        }

        bool Resolve(const nxm_node_cfg &cfg, nxm_addr *out) {
            struct in_addr ia;
            u32 ip = 0;
            if (::inet_aton(cfg.server_host, std::addressof(ia))) {
                ip = ntohl(ia.s_addr);
            } else {
                struct addrinfo hints = {}, *res = nullptr;
                hints.ai_family = AF_INET;
                hints.ai_socktype = SOCK_DGRAM;
                if (::getaddrinfo(cfg.server_host, nullptr, std::addressof(hints), std::addressof(res)) != 0 || res == nullptr) {
                    if (res) ::freeaddrinfo(res);
                    return false;
                }
                ip = ntohl(reinterpret_cast<struct sockaddr_in *>(res->ai_addr)->sin_addr.s_addr);
                ::freeaddrinfo(res);
            }
            out->ip = ip;
            out->port = cfg.server_port;
            return ip != 0;
        }

        /* Is the console on a network with an address? Asked of nifm without
         * submitting a request: a request would make nifm bring up or hold a
         * connection for us, and the only request this sysmodule ever holds is
         * the game's local-network one while LDN is open (WanDiscovery). */
        bool NetworkUp(u32 *ip) {
            NifmInternetConnectionType type;
            u32 strength = 0;
            NifmInternetConnectionStatus status;
            if (R_FAILED(nifmGetInternetConnectionStatus(std::addressof(type), std::addressof(strength), std::addressof(status)))) {
                return false;
            }
            u32 addr = 0;
            if (R_FAILED(nifmGetCurrentIpAddress(std::addressof(addr))) || addr == 0) {
                return false;
            }
            *ip = addr;
            return true;
        }

        /* ---- the link's life: boot, network, sleep ---- */

        /* how often nifm is asked about the network */
        constexpr u64 NetCheckDownUs = 2'000'000ull;
        constexpr u64 NetCheckUpUs = 5'000'000ull;
        /* retries of DNS / socket setup: from Min, doubling up to Max */
        constexpr u64 RetryMinUs = 2'000'000ull;
        constexpr u64 RetryMaxUs = 60'000'000ull;
        /* the server's name is looked up again this often (dynamic DNS) */
        constexpr u64 ReresolveUs = 600'000'000ull;
        /* the loop never sleeps longer than this... */
        constexpr u64 MaxWaitUs = 2'000'000ull;
        /* ...so a longer gap between two turns means the console was asleep */
        constexpr u64 SleepGapUs = 10'000'000ull;

        alignas(8) constinit u8 g_rx[NXM_NS_MAX_WIRE + 64];

        u64 Backoff(u64 *cur) {
            const u64 v = *cur;
            *cur = std::min(*cur * 2, RetryMaxUs);
            return v;
        }

        /* Drain the socket into the admin core. False when the socket broke. */
        bool Receive() {
            for (int burst = 0; burst < 64; burst++) {
                struct sockaddr_in sa;
                socklen_t sl = sizeof(sa);
                const ssize_t len = ::recvfrom(g_fd, g_rx, sizeof(g_rx), 0, reinterpret_cast<struct sockaddr *>(std::addressof(sa)), std::addressof(sl));
                if (len < 0) {
                    return errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR || errno == ECONNREFUSED;
                }
                const nxm_addr from = {ntohl(sa.sin_addr.s_addr), ntohs(sa.sin_port)};
                nxm_admin_on_packet(std::addressof(g_admin), from, g_rx, static_cast<size_t>(len), nxm_now_us());
            }
            return true;
        }

        /*
         * One low-priority thread from boot, whatever the console is doing:
         *   - waits for the network by asking nifm every 2 s (no request);
         *   - resolves the server and opens its own UDP socket, retrying with
         *     backoff; the admin core does the same for the server's answers;
         *   - otherwise sleeps in poll() until a datagram or the next timer
         *     (at most 2 s), so a request from the operator is answered at once
         *     and an idle console costs one short wakeup a second or two;
         *   - notices the console slept (a gap in the clock: no thread runs
         *     during sleep) and starts over: new socket, new session. It takes
         *     no part in sleep itself, so it can never hold sleep up, which a
         *     psc module that is slow to answer can.
         * The game session (WanDiscovery) is separate and unchanged: its own
         * socket, key and nifm request, only while a game has LDN open.
         */
        void Thread(void *) {
            const auto &uc = NxMeshConfig::Get();
            bool net_up = false;
            u32 net_ip = 0;
            u64 next_net_check = 0;
            bool resolved = false;
            nxm_addr server = {};
            u64 next_setup = 0, setup_retry = RetryMinUs, last_resolve = 0;
            u64 last_turn = nxm_now_us();

            for (;;) {
                u64 now = nxm_now_us();

                if (now - last_turn > SleepGapUs) {
                    LogFormat("admin: console woke up after %" PRIu64 " s, reconnecting", (now - last_turn) / 1'000'000ull);
                    CloseSocket();
                    nxm_admin_pause(std::addressof(g_admin), now);
                    net_up = false;
                    next_net_check = 0;
                }
                last_turn = now;

                if (now >= next_net_check) {
                    u32 ip = 0;
                    const bool up = NetworkUp(std::addressof(ip));
                    if (up && !net_up) {
                        LogFormat("admin: network up (%u.%u.%u.%u)", ip & 0xFF, (ip >> 8) & 0xFF, (ip >> 16) & 0xFF, ip >> 24);
                        next_setup = now;
                        setup_retry = RetryMinUs;
                    } else if (!up && net_up) {
                        LogFormat("admin: network down, link paused");
                        CloseSocket();
                        nxm_admin_pause(std::addressof(g_admin), now);
                    } else if (up && ip != net_ip) {
                        /* a new address (another Wi-Fi, DHCP): the session
                         * follows by itself, a fresh socket avoids a stale
                         * binding */
                        CloseSocket();
                        next_setup = now;
                    }
                    net_up = up;
                    net_ip = up ? ip : 0;
                    next_net_check = now + (up ? NetCheckUpUs : NetCheckDownUs);
                }

                if (net_up && (g_fd < 0 || !resolved || now - last_resolve >= ReresolveUs) && now >= next_setup) {
                    bool ok = true;
                    if (g_fd < 0) {
                        g_fd = OpenSocket();
                        ok = g_fd >= 0;
                        if (!ok) LogFormat("admin: no socket yet (%d)", errno);
                    }
                    if (ok && (!resolved || now - last_resolve >= ReresolveUs)) {
                        nxm_addr a;
                        if (Resolve(uc.node, std::addressof(a))) {
                            if (!resolved || !nxm_addr_eq(a, server)) {
                                LogFormat("admin: server %s is %u.%u.%u.%u:%u", uc.node.server_host, a.ip >> 24, (a.ip >> 16) & 0xFF, (a.ip >> 8) & 0xFF, a.ip & 0xFF, a.port);
                            }
                            server = a;
                            resolved = true;
                            last_resolve = now;
                        } else if (!resolved) {
                            LogFormat("admin: cannot resolve '%s' yet", uc.node.server_host);
                            ok = false;
                        } else {
                            /* keep the address we have */
                            last_resolve = now;
                        }
                    }
                    if (ok) {
                        setup_retry = RetryMinUs;
                        /* (re)starts the link if it was paused or never ran */
                        if (g_admin.paused || !g_admin.started || !nxm_addr_eq(g_admin.cfg.server, server)) {
                            nxm_admin_start(std::addressof(g_admin), server, now);
                        }
                    } else {
                        next_setup = now + Backoff(std::addressof(setup_retry));
                    }
                }

                const bool linked = net_up && g_fd >= 0 && resolved && !g_admin.paused;
                u64 wait = nxm_admin_next_us(std::addressof(g_admin), now, MaxWaitUs);
                if (next_net_check > now) wait = std::min(wait, next_net_check - now);
                if (net_up && (g_fd < 0 || !resolved) && next_setup > now) wait = std::min(wait, next_setup - now);
                const int wait_ms = static_cast<int>((wait + 999) / 1000);

                if (linked) {
                    struct pollfd pfd = {g_fd, POLLIN, 0};
                    const int rc = ::poll(std::addressof(pfd), 1, wait_ms);
                    bool broken = rc < 0 && errno != EINTR;
                    if (rc > 0 && (pfd.revents & (POLLHUP | POLLNVAL))) broken = true;
                    if (rc > 0 && (pfd.revents & POLLERR)) {
                        int err = 0;
                        socklen_t el = sizeof(err);
                        ::getsockopt(g_fd, SOL_SOCKET, SO_ERROR, std::addressof(err), std::addressof(el));
                        if (err != 0 && err != ECONNREFUSED) broken = true;
                    }
                    if (rc > 0 && (pfd.revents & POLLIN) && !Receive()) broken = true;
                    if (broken) {
                        /* the network went away under the socket (Wi-Fi change,
                         * sleep): a new one after a short wait, and a fresh
                         * look at the network */
                        LogFormat("admin: socket error %d, reopening", errno);
                        CloseSocket();
                        next_setup = nxm_now_us() + Backoff(std::addressof(setup_retry));
                        next_net_check = 0;
                    }
                    /* never spin, whatever poll() does */
                    if (rc != 0 && !(pfd.revents & POLLIN)) {
                        os::SleepThread(TimeSpan::FromMilliSeconds(100));
                    }
                } else if (wait_ms > 0) {
                    os::SleepThread(TimeSpan::FromMilliSeconds(wait_ms));
                }

                nxm_admin_tick(std::addressof(g_admin), nxm_now_us());
            }
        }

    }

    void BootCheck() {
        if (nxm_admin_boot_check(std::addressof(SdCard), Log, nullptr)) {
            LogFormat("admin: previous version restored, restarting to run it");
            Reboot(nullptr);
        }
    }

    void Start() {
        const auto &uc = NxMeshConfig::Get();
        /* Every console in internet mode keeps the link, so the server's
         * operator sees it at the HOME menu; remote_admin = yes additionally
         * lets the operator read logs, push updates and restart it. */
        if (!NxMeshConfig::InternetEnabled()) {
            if (uc.remote_admin) LogFormat("admin: remote_admin needs mode = internet");
            return;
        }
        if (uc.node.server_host[0] == 0) {
            LogFormat("admin: no server in the config, no link");
            return;
        }
        bool has_key = false;
        for (size_t i = 0; i < sizeof(uc.node.server_key); i++) has_key |= uc.node.server_key[i] != 0;
        if (!has_key) {
            LogFormat("admin: no server_key in the config, no link");
            return;
        }
        nxm_adm_cfg cfg = {};
        std::memcpy(cfg.server_key, uc.node.server_key, sizeof(cfg.server_key));
        util::Strlcpy(cfg.name, uc.name, sizeof(cfg.name));
        util::Strlcpy(cfg.version, GITDESCVER, sizeof(cfg.version));
        cfg.seed = armGetSystemTick();
        cfg.allow_ops = uc.remote_admin;
        nxm_adm_cbs cb = {};
        cb.send = Send;
        cb.random = Random;
        cb.tai64n = Tai64n;
        cb.in_game = InGame;
        cb.reboot = Reboot;
        cb.log = Log;
        cb.fs = SdCard;
        nxm_admin_init(std::addressof(g_admin), std::addressof(cfg), std::addressof(cb));

        if (R_FAILED(os::CreateThread(std::addressof(g_thread), Thread, nullptr, g_stack, sizeof(g_stack), ThreadPriority))) {
            LogFormat("admin: could not start the link thread");
            return;
        }
        os::SetThreadNamePointer(std::addressof(g_thread), "nxmesh::Link");
        os::StartThread(std::addressof(g_thread));
        LogFormat("admin: link from boot as '%s' to %s:%u, remote admin %s", cfg.name, uc.node.server_host, uc.node.server_port,
                  cfg.allow_ops ? "on" : "off (info only)");
    }

}
