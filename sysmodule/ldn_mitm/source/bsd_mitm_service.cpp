#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <switch.h>
#include "bsd_mitm_service.hpp"
#include "wan_discovery.hpp"
#include "debug.hpp"

namespace ams::mitm::bsd {

    namespace {

        struct BsdResult {
            s32 ret;
            s32 bsd_errno;
        };

        struct BsdAddrResult {
            s32 ret;
            s32 bsd_errno;
            u32 addrlen;
        };

        /* An IPv4 sockaddr the client handed us, if that is what it is. */
        bool ReadAddress(struct sockaddr_in *out, const void *ptr, size_t size) {
            if (ptr == nullptr || size < sizeof(struct sockaddr_in)) {
                return false;
            }
            std::memcpy(out, ptr, sizeof(*out));
            return out->sin_family == AF_INET;
        }

        /* Rewrite the source address the real service reported. */
        /* Point a virtual destination at the node's proxy socket for it. */
        bool TranslateOutbound(struct sockaddr_in *sa) {
            ldn::NodeRef node;
            if (!node) {
                return false;
            }
            u32 ip = ntohl(sa->sin_addr.s_addr);
            u16 port = ntohs(sa->sin_port);
            if (!nxm_node_nat_out(node.get(), std::addressof(ip), std::addressof(port))) {
                return false;
            }
            sa->sin_addr.s_addr = htonl(ip);
            sa->sin_port = htons(port);
            return true;
        }

        void TranslateInbound(void *ptr, size_t size, s32 ret, u32 addrlen) {
            ldn::NodeRef node;
            struct sockaddr_in sa;
            if (!node || ret < 0 || addrlen < sizeof(sa) || !ReadAddress(std::addressof(sa), ptr, size)) {
                return;
            }
            u32 ip = ntohl(sa.sin_addr.s_addr);
            u16 port = ntohs(sa.sin_port);
            if (nxm_node_nat_in(node.get(), std::addressof(ip), std::addressof(port))) {
                sa.sin_addr.s_addr = htonl(ip);
                sa.sin_port = htons(port);
                std::memcpy(ptr, std::addressof(sa), sizeof(sa));
            }
        }

    }

    BsdMitmService::~BsdMitmService() {
        for (size_t i = 0; i < ForwardPoolSize; i++) {
            if (m_pool_open[i]) {
                serviceClose(std::addressof(m_pool[i]));
            }
        }
    }

    BsdMitmService::Forward::Forward(BsdMitmService *owner) : m_owner(owner), m_srv(owner->m_forward_service.get()), m_index(-1) {
        std::scoped_lock lk(owner->m_pool_lock);
        for (size_t i = 0; i < ForwardPoolSize; i++) {
            if (owner->m_pool_busy[i]) {
                continue;
            }
            if (!owner->m_pool_open[i]) {
                if (owner->m_pool_clone_failed) {
                    break;
                }
                if (R_FAILED(serviceClone(owner->m_forward_service.get(), std::addressof(owner->m_pool[i])))) {
                    /* The real service is out of sessions; share the main one. */
                    owner->m_pool_clone_failed = true;
                    break;
                }
                owner->m_pool_open[i] = true;
            }
            owner->m_pool_busy[i] = true;
            m_index = static_cast<int>(i);
            m_srv = std::addressof(owner->m_pool[i]);
            break;
        }
    }

    BsdMitmService::Forward::~Forward() {
        if (m_index >= 0) {
            std::scoped_lock lk(m_owner->m_pool_lock);
            m_owner->m_pool_busy[m_index] = false;
        }
    }

    Result BsdMitmService::ForwardWithAddress(u32 cmd_id, sf::Out<s32> out_ret, sf::Out<s32> out_errno, s32 fd, const struct sockaddr_in &sa, size_t addr_size) {
        BsdResult out = {};
        Forward fwd(this);
        R_TRY(serviceDispatchInOut(fwd.get(), cmd_id, fd, out,
            .buffer_attrs = { SfBufferAttr_HipcAutoSelect | SfBufferAttr_In },
            .buffers      = { { std::addressof(sa), std::min(addr_size, sizeof(sa)) } },
        ));
        out_ret.SetValue(out.ret);
        out_errno.SetValue(out.bsd_errno);
        R_SUCCEED();
    }

    Result BsdMitmService::SendTo(sf::Out<s32> out_ret, sf::Out<s32> out_errno, s32 fd, s32 flags, const sf::InAutoSelectBuffer &data, const sf::InAutoSelectBuffer &addr) {
        struct sockaddr_in sa;
        R_UNLESS(ReadAddress(std::addressof(sa), addr.GetPointer(), addr.GetSize()), sm::mitm::ResultShouldForwardToSession());
        R_UNLESS(TranslateOutbound(std::addressof(sa)), sm::mitm::ResultShouldForwardToSession());

        const struct {
            s32 fd;
            s32 flags;
        } in = { fd, flags };
        BsdResult out = {};
        Forward fwd(this);
        R_TRY(serviceDispatchInOut(fwd.get(), 11, in, out,
            .buffer_attrs = {
                SfBufferAttr_HipcAutoSelect | SfBufferAttr_In,
                SfBufferAttr_HipcAutoSelect | SfBufferAttr_In,
            },
            .buffers = {
                { data.GetPointer(), data.GetSize() },
                { std::addressof(sa), sizeof(sa) },
            },
        ));
        out_ret.SetValue(out.ret);
        out_errno.SetValue(out.bsd_errno);
        R_SUCCEED();
    }

    Result BsdMitmService::RecvFrom(sf::Out<s32> out_ret, sf::Out<s32> out_errno, sf::Out<u32> out_addrlen, s32 fd, s32 flags, const sf::OutAutoSelectBuffer &data, const sf::OutAutoSelectBuffer &addr) {
        /* Nothing to translate unless the caller wants the source address. */
        R_UNLESS(ldn::NodeRef() && addr.GetPointer() != nullptr && addr.GetSize() >= sizeof(struct sockaddr_in), sm::mitm::ResultShouldForwardToSession());

        const struct {
            s32 fd;
            s32 flags;
        } in = { fd, flags };
        BsdAddrResult out = {};
        Forward fwd(this);
        R_TRY(serviceDispatchInOut(fwd.get(), 9, in, out,
            .buffer_attrs = {
                SfBufferAttr_HipcAutoSelect | SfBufferAttr_Out,
                SfBufferAttr_HipcAutoSelect | SfBufferAttr_Out,
            },
            .buffers = {
                { data.GetPointer(), data.GetSize() },
                { addr.GetPointer(), addr.GetSize() },
            },
        ));
        TranslateInbound(addr.GetPointer(), addr.GetSize(), out.ret, out.addrlen);
        out_ret.SetValue(out.ret);
        out_errno.SetValue(out.bsd_errno);
        out_addrlen.SetValue(out.addrlen);
        R_SUCCEED();
    }

    Result BsdMitmService::Bind(sf::Out<s32> out_ret, sf::Out<s32> out_errno, s32 fd, const sf::InAutoSelectBuffer &addr) {
        struct sockaddr_in sa;
        R_UNLESS(ldn::NodeRef() && ReadAddress(std::addressof(sa), addr.GetPointer(), addr.GetSize()), sm::mitm::ResultShouldForwardToSession());
        /* The console does not really own its virtual address, so a bind to it
         * (or to the virtual broadcast address) becomes a wildcard bind. */
        R_UNLESS(nxm_ip_is_virtual(ntohl(sa.sin_addr.s_addr)), sm::mitm::ResultShouldForwardToSession());
        sa.sin_addr.s_addr = htonl(INADDR_ANY);
        R_RETURN(this->ForwardWithAddress(13, out_ret, out_errno, fd, sa, addr.GetSize()));
    }

    Result BsdMitmService::Connect(sf::Out<s32> out_ret, sf::Out<s32> out_errno, s32 fd, const sf::InAutoSelectBuffer &addr) {
        struct sockaddr_in sa;
        R_UNLESS(ReadAddress(std::addressof(sa), addr.GetPointer(), addr.GetSize()), sm::mitm::ResultShouldForwardToSession());
        R_UNLESS(TranslateOutbound(std::addressof(sa)), sm::mitm::ResultShouldForwardToSession());
        R_RETURN(this->ForwardWithAddress(14, out_ret, out_errno, fd, sa, addr.GetSize()));
    }

    Result BsdMitmService::GetPeerName(sf::Out<s32> out_ret, sf::Out<s32> out_errno, sf::Out<u32> out_addrlen, s32 fd, const sf::OutAutoSelectBuffer &addr) {
        R_UNLESS(ldn::NodeRef() && addr.GetPointer() != nullptr && addr.GetSize() >= sizeof(struct sockaddr_in), sm::mitm::ResultShouldForwardToSession());

        BsdAddrResult out = {};
        Forward fwd(this);
        R_TRY(serviceDispatchInOut(fwd.get(), 15, fd, out,
            .buffer_attrs = { SfBufferAttr_HipcAutoSelect | SfBufferAttr_Out },
            .buffers      = { { addr.GetPointer(), addr.GetSize() } },
        ));
        TranslateInbound(addr.GetPointer(), addr.GetSize(), out.ret, out.addrlen);
        out_ret.SetValue(out.ret);
        out_errno.SetValue(out.bsd_errno);
        out_addrlen.SetValue(out.addrlen);
        R_SUCCEED();
    }

}
