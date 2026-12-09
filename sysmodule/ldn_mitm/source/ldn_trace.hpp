/*
 * ldn:u call trace. With `trace = yes`, every call a game makes on its local
 * wireless service is recorded with its arguments, its result and the
 * structures that went in and out (network config, advertise data, scan
 * filter, NetworkInfo ...). The bsd trace's writer thread appends them to
 * sdmc:/nxmesh-ldn.log, one line per record:
 *
 *   <ms> <call> rc=0x<result> a=<arg> b=<arg> [<tag>=<hex>]
 *
 * tools/nxdbg (nxdbg ldn) decodes the hex into fields. In `mode = observe`
 * the calls go to the real wireless service, so the log shows exactly what
 * the console's own LDN stack asks for and answers; in lan/internet mode it
 * shows what nxmesh answered instead.
 *
 * Calls a game polls (GetState, GetNetworkInfo ...) are only recorded when
 * their answer differs from the previous one on that session.
 */
#pragma once
#include <stratosphere.hpp>

namespace ams::mitm::ldn::trace {

    bool Enabled();
    /* Enables recording when `trace = yes`. Call once, before any session. */
    void Start();
    /* Append what was recorded since the last call to the log file. Called
     * from the trace writer thread only. */
    void Flush();

    void Record(const char *call, Result rc, u64 a = 0, u64 b = 0, const char *tag = nullptr, const void *data = nullptr, size_t size = 0);

    /* Remembers the last answer to a polled call, per session. */
    class Dedup {
        public:
            /* True if `data` differs from what was seen last under `slot`. */
            bool Changed(int slot, const void *data, size_t size);
            static constexpr int Slots = 8;
        private:
            u32 m_hash[Slots] = {};
            bool m_seen[Slots] = {};
    };

}
