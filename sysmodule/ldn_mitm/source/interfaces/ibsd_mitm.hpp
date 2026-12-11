#pragma once
#include <stratosphere.hpp>

/*
 * The handful of nn::socket::sf::IClient ("bsd:u") commands that carry a peer
 * address, plus Socket/Recv/Send/SetSockOpt/Close, which are only looked at when the
 * socket trace is on (bsd_trace.hpp) and otherwise forwarded at once. Every
 * other command is forwarded to the real service untouched.
 * Layouts match libnx's bsd.c: raw output is always {s32 ret; s32 errno} and,
 * for commands that return an address, a trailing u32 address length.
 */
#define AMS_BSD_MITM_INTERFACE_INFO(C, H)                                                                                                                                                                                                                          \
    AMS_SF_METHOD_INFO(C, H,  2, Result, Socket,       (ams::sf::Out<s32> out_ret, ams::sf::Out<s32> out_errno, s32 domain, s32 type, s32 protocol),                                                                                                     (out_ret, out_errno, domain, type, protocol))              \
    AMS_SF_METHOD_INFO(C, H,  3, Result, SocketExempt, (ams::sf::Out<s32> out_ret, ams::sf::Out<s32> out_errno, s32 domain, s32 type, s32 protocol),                                                                                                     (out_ret, out_errno, domain, type, protocol))              \
    AMS_SF_METHOD_INFO(C, H,  8, Result, Recv,         (ams::sf::Out<s32> out_ret, ams::sf::Out<s32> out_errno, s32 fd, s32 flags, const ams::sf::OutAutoSelectBuffer &data),                                                                          (out_ret, out_errno, fd, flags, data))                     \
    AMS_SF_METHOD_INFO(C, H,  9, Result, RecvFrom,    (ams::sf::Out<s32> out_ret, ams::sf::Out<s32> out_errno, ams::sf::Out<u32> out_addrlen, s32 fd, s32 flags, const ams::sf::OutAutoSelectBuffer &data, const ams::sf::OutAutoSelectBuffer &addr), (out_ret, out_errno, out_addrlen, fd, flags, data, addr)) \
    AMS_SF_METHOD_INFO(C, H, 10, Result, Send,        (ams::sf::Out<s32> out_ret, ams::sf::Out<s32> out_errno, s32 fd, s32 flags, const ams::sf::InAutoSelectBuffer &data),                                                                             (out_ret, out_errno, fd, flags, data))                    \
    AMS_SF_METHOD_INFO(C, H, 11, Result, SendTo,      (ams::sf::Out<s32> out_ret, ams::sf::Out<s32> out_errno, s32 fd, s32 flags, const ams::sf::InAutoSelectBuffer &data, const ams::sf::InAutoSelectBuffer &addr),                                   (out_ret, out_errno, fd, flags, data, addr))              \
    AMS_SF_METHOD_INFO(C, H, 13, Result, Bind,        (ams::sf::Out<s32> out_ret, ams::sf::Out<s32> out_errno, s32 fd, const ams::sf::InAutoSelectBuffer &addr),                                                                                         (out_ret, out_errno, fd, addr))                           \
    AMS_SF_METHOD_INFO(C, H, 14, Result, Connect,     (ams::sf::Out<s32> out_ret, ams::sf::Out<s32> out_errno, s32 fd, const ams::sf::InAutoSelectBuffer &addr),                                                                                         (out_ret, out_errno, fd, addr))                           \
    AMS_SF_METHOD_INFO(C, H, 15, Result, GetPeerName, (ams::sf::Out<s32> out_ret, ams::sf::Out<s32> out_errno, ams::sf::Out<u32> out_addrlen, s32 fd, const ams::sf::OutAutoSelectBuffer &addr),                                                         (out_ret, out_errno, out_addrlen, fd, addr))   \
    AMS_SF_METHOD_INFO(C, H, 21, Result, SetSockOpt,  (ams::sf::Out<s32> out_ret, ams::sf::Out<s32> out_errno, s32 fd, s32 level, s32 optname, const ams::sf::InAutoSelectBuffer &optval),                                                         (out_ret, out_errno, fd, level, optname, optval)) \
    AMS_SF_METHOD_INFO(C, H, 26, Result, Close,       (ams::sf::Out<s32> out_ret, ams::sf::Out<s32> out_errno, s32 fd),                                                                                                                                  (out_ret, out_errno, fd))

AMS_SF_DEFINE_MITM_INTERFACE(ams::mitm::bsd, IBsdMitmInterface, AMS_BSD_MITM_INTERFACE_INFO, 0x6E584D42)
