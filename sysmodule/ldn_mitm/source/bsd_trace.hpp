/*
 * Socket-call trace for bring-up. With `trace = yes` in config.ini, every
 * bsd:u call the game makes that this mitm sees is recorded in memory and a
 * background thread appends it to sdmc:/nxmesh-trace.log; it also rewrites
 * sdmc:/nxmesh-stats.txt once a second with per-command counts and the
 * node's per-peer path, RTT and loss. Read both over USB with tools/nxdbg.
 *
 * Recording is a mutex and a memcpy, never file I/O, so it is safe on the
 * IPC threads. Without `trace` it costs nothing but one branch.
 */
#pragma once
#include <stratosphere.hpp>
#include <netinet/in.h>
#include <arpa/inet.h>

namespace ams::mitm::bsd::trace {

    bool Enabled();
    /* Starts the writer thread when tracing is configured. Call once. */
    void Start();

    enum Kind : u8 {
        Kind_Observed = 0,   /* seen, forwarded untouched; no result */
        Kind_Passthrough,    /* not a virtual address, forwarded untouched */
        Kind_Translated,     /* address rewritten by us; has a result */
        Kind_Forwarded,      /* forwarded by us, address unchanged; has a result */
    };

    /* Payload bytes kept from each packet the game sends. */
    constexpr size_t HeadSize = 16;

    struct Event {
        u16 cmd;
        Kind kind;
        s32 fd = -1;
        s32 arg = 0;          /* flags, or socket type for Socket */
        u32 size = 0;         /* data buffer size */
        s32 ret = 0;
        s32 err = 0;
        u32 ip = 0, ip2 = 0;  /* host order: address seen, address sent on */
        u16 port = 0, port2 = 0;
        s32 opt = 0, optval = 0;  /* setsockopt: option name and first 4 bytes of the value */
        u8 head_len = 0;          /* sends: first bytes of the payload */
        u8 head[HeadSize] = {};
    };

    void Record(const Event &ev);

    inline void SetHead(Event &ev, const void *data, size_t size) {
        if (data == nullptr) {
            return;
        }
        ev.head_len = static_cast<u8>(std::min(size, HeadSize));
        std::memcpy(ev.head, data, ev.head_len);
    }

    /* Fill an event's address fields from a sockaddr_in (host order). */
    inline void SetAddr(Event &ev, const struct sockaddr_in &sa) {
        ev.ip = ntohl(sa.sin_addr.s_addr);
        ev.port = ntohs(sa.sin_port);
    }
    inline void SetAddr2(Event &ev, const struct sockaddr_in &sa) {
        ev.ip2 = ntohl(sa.sin_addr.s_addr);
        ev.port2 = ntohs(sa.sin_port);
    }

}
