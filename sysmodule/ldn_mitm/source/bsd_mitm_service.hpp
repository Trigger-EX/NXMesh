/*
 * bsd:u mitm - the socket half of nxmesh.
 *
 * A game in "local wireless" mode sends UDP straight to the addresses it found
 * in the LDN NetworkInfo. With nxmesh those are virtual (10.13.0.x) and exist
 * on no real network, so this service rewrites them on the way through:
 *
 *   sendto/connect to 10.13.0.N:port  ->  127.0.0.1:<proxy socket for that peer>
 *   recvfrom/getpeername from a proxy ->  10.13.0.N:port
 *   bind to our own virtual address   ->  INADDR_ANY
 *
 * It keeps no per-socket state: translation depends only on the address, so a
 * missed close() or a crashed game cannot leave anything stale behind.
 * Anything that is not a virtual address is forwarded untouched, and the
 * service is only installed at all when internet mode is configured.
 */
#pragma once
#include <stratosphere.hpp>
#include "interfaces/ibsd_mitm.hpp"
#include "nxmesh_config.hpp"

namespace ams::mitm::bsd {

    class BsdMitmService : public sf::MitmServiceImplBase {
        public:
            using MitmServiceImplBase::MitmServiceImplBase;
            ~BsdMitmService();

            static bool ShouldMitm(const sm::MitmProcessInfo &client_info) {
                /* Games only. System modules and applets keep a direct line. */
                return ldn::NxMeshConfig::BsdMitmEnabled() && ncm::IsApplicationId(client_info.program_id);
            }
        public:
            /* Trace-only: observed and forwarded untouched. */
            Result Socket(sf::Out<s32> out_ret, sf::Out<s32> out_errno, s32 domain, s32 type, s32 protocol);
            Result SocketExempt(sf::Out<s32> out_ret, sf::Out<s32> out_errno, s32 domain, s32 type, s32 protocol);
            Result Recv(sf::Out<s32> out_ret, sf::Out<s32> out_errno, s32 fd, s32 flags, const sf::OutAutoSelectBuffer &data);
            Result Send(sf::Out<s32> out_ret, sf::Out<s32> out_errno, s32 fd, s32 flags, const sf::InAutoSelectBuffer &data);
            Result Close(sf::Out<s32> out_ret, sf::Out<s32> out_errno, s32 fd);
            Result SetSockOpt(sf::Out<s32> out_ret, sf::Out<s32> out_errno, s32 fd, s32 level, s32 optname, const sf::InAutoSelectBuffer &optval);

            Result RecvFrom(sf::Out<s32> out_ret, sf::Out<s32> out_errno, sf::Out<u32> out_addrlen, s32 fd, s32 flags, const sf::OutAutoSelectBuffer &data, const sf::OutAutoSelectBuffer &addr);
            Result SendTo(sf::Out<s32> out_ret, sf::Out<s32> out_errno, s32 fd, s32 flags, const sf::InAutoSelectBuffer &data, const sf::InAutoSelectBuffer &addr);
            Result Bind(sf::Out<s32> out_ret, sf::Out<s32> out_errno, s32 fd, const sf::InAutoSelectBuffer &addr);
            Result Connect(sf::Out<s32> out_ret, sf::Out<s32> out_errno, s32 fd, const sf::InAutoSelectBuffer &addr);
            Result GetPeerName(sf::Out<s32> out_ret, sf::Out<s32> out_errno, sf::Out<u32> out_addrlen, s32 fd, const sf::OutAutoSelectBuffer &addr);
        private:
            /* A game clones its bsd:u session once per concurrent socket call,
             * and every clone lands on this one object. Calls we forward by
             * hand therefore each borrow their own session to the real
             * service, or a blocking recvfrom would hold up every sendto. */
            static constexpr size_t ForwardPoolSize = 12;
            class Forward {
                NON_COPYABLE(Forward);
                NON_MOVEABLE(Forward);
                public:
                    explicit Forward(BsdMitmService *owner);
                    ~Forward();
                    ::Service *get() const { return m_srv; }
                private:
                    BsdMitmService *m_owner;
                    ::Service *m_srv;
                    int m_index;
            };
            os::SdkMutex m_pool_lock;
            ::Service m_pool[ForwardPoolSize] = {};
            bool m_pool_open[ForwardPoolSize] = {};
            bool m_pool_busy[ForwardPoolSize] = {};
            bool m_pool_clone_failed = false;

            Result TraceSocket(u32 cmd_id, sf::Out<s32> out_ret, sf::Out<s32> out_errno, s32 domain, s32 type, s32 protocol);
            Result ForwardWithAddress(u32 cmd_id, sf::Out<s32> out_ret, sf::Out<s32> out_errno, s32 fd, const struct sockaddr_in &orig, const struct sockaddr_in &sa, size_t addr_size);
    };
    static_assert(ams::mitm::bsd::IsIBsdMitmInterface<BsdMitmService>);

}
