#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <switch.h>
#include "bsd_mitm_service.hpp"
#include "wan_discovery.hpp"
#include "debug.hpp"
#include "bsd_trace.hpp"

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

        /* Trace a call we hand back to the real service untouched. */
        void TracePass(u16 cmd, s32 fd, s32 flags, size_t size, const void *addr, size_t addr_size, const void *data = nullptr) {
            if (!trace::Enabled()) {
                return;
            }
            trace::Event ev = { .cmd = cmd, .kind = trace::Kind_Passthrough, .fd = fd, .arg = flags, .size = static_cast<u32>(size) };
            trace::SetHead(ev, data, size);
            struct sockaddr_in sa;
            if (ReadAddress(std::addressof(sa), addr, addr_size)) {
                trace::SetAddr(ev, sa);
            }
            trace::Record(ev);
        }

        void TraceObserved(u16 cmd, s32 fd, s32 flags, size_t size, const void *data = nullptr) {
            if (trace::Enabled()) {
                trace::Event ev = { .cmd = cmd, .kind = trace::Kind_Observed, .fd = fd, .arg = flags, .size = static_cast<u32>(size) };
                trace::SetHead(ev, data, size);
                trace::Record(ev);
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

    Result BsdMitmService::ForwardWithAddress(u32 cmd_id, sf::Out<s32> out_ret, sf::Out<s32> out_errno, s32 fd, const struct sockaddr_in &orig, const struct sockaddr_in &sa, size_t addr_size) {
        BsdResult out = {};
        Forward fwd(this);
        R_TRY(serviceDispatchInOut(fwd.get(), cmd_id, fd, out,
            .buffer_attrs = { SfBufferAttr_HipcAutoSelect | SfBufferAttr_In },
            .buffers      = { { std::addressof(sa), std::min(addr_size, sizeof(sa)) } },
        ));
        if (trace::Enabled()) {
            trace::Event ev = { .cmd = static_cast<u16>(cmd_id), .kind = trace::Kind_Translated, .fd = fd, .ret = out.ret, .err = out.bsd_errno };
            trace::SetAddr(ev, orig);
            trace::SetAddr2(ev, sa);
            trace::Record(ev);
        }
        out_ret.SetValue(out.ret);
        out_errno.SetValue(out.bsd_errno);
        R_SUCCEED();
    }

    Result BsdMitmService::SendTo(sf::Out<s32> out_ret, sf::Out<s32> out_errno, s32 fd, s32 flags, const sf::InAutoSelectBuffer &data, const sf::InAutoSelectBuffer &addr) {
        struct sockaddr_in sa;
        if (!ReadAddress(std::addressof(sa), addr.GetPointer(), addr.GetSize())) {
            TracePass(11, fd, flags, data.GetSize(), nullptr, 0, data.GetPointer());
            R_THROW(sm::mitm::ResultShouldForwardToSession());
        }
        const struct sockaddr_in orig = sa;
        if (!TranslateOutbound(std::addressof(sa))) {
            TracePass(11, fd, flags, data.GetSize(), std::addressof(orig), sizeof(orig), data.GetPointer());
            R_THROW(sm::mitm::ResultShouldForwardToSession());
        }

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
        if (trace::Enabled()) {
            trace::Event ev = { .cmd = 11, .kind = trace::Kind_Translated, .fd = fd, .arg = flags, .size = static_cast<u32>(data.GetSize()), .ret = out.ret, .err = out.bsd_errno };
            trace::SetHead(ev, data.GetPointer(), data.GetSize());
            trace::SetAddr(ev, orig);
            trace::SetAddr2(ev, sa);
            trace::Record(ev);
        }
        out_ret.SetValue(out.ret);
        out_errno.SetValue(out.bsd_errno);
        R_SUCCEED();
    }

    Result BsdMitmService::RecvFrom(sf::Out<s32> out_ret, sf::Out<s32> out_errno, sf::Out<u32> out_addrlen, s32 fd, s32 flags, const sf::OutAutoSelectBuffer &data, const sf::OutAutoSelectBuffer &addr) {
        /* Nothing to translate unless the caller wants the source address. In
         * observe mode we still forward it ourselves when tracing, to record
         * who the real packets come from and how long they are. */
        const bool wants_addr = addr.GetPointer() != nullptr && addr.GetSize() >= sizeof(struct sockaddr_in);
        const bool observing = trace::Enabled() && ldn::NxMeshConfig::ObserveEnabled();
        if (!((ldn::NodeRef() || observing) && wants_addr)) {
            TracePass(9, fd, flags, data.GetSize(), nullptr, 0);
            R_THROW(sm::mitm::ResultShouldForwardToSession());
        }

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
        struct sockaddr_in before = {};
        const bool traced = trace::Enabled() && ReadAddress(std::addressof(before), addr.GetPointer(), addr.GetSize());
        TranslateInbound(addr.GetPointer(), addr.GetSize(), out.ret, out.addrlen);
        if (trace::Enabled()) {
            struct sockaddr_in after = before;
            ReadAddress(std::addressof(after), addr.GetPointer(), addr.GetSize());
            const bool changed = traced && (after.sin_addr.s_addr != before.sin_addr.s_addr || after.sin_port != before.sin_port);
            trace::Event ev = { .cmd = 9, .kind = changed ? trace::Kind_Translated : trace::Kind_Forwarded, .fd = fd, .arg = flags, .size = static_cast<u32>(data.GetSize()), .ret = out.ret, .err = out.bsd_errno };
            if (out.ret > 0) {
                trace::SetHead(ev, data.GetPointer(), static_cast<size_t>(out.ret));
            }
            /* For a receive, "addr" is what the game is shown and "as" the real source. */
            trace::SetAddr(ev, after);
            trace::SetAddr2(ev, before);
            trace::Record(ev);
        }
        out_ret.SetValue(out.ret);
        out_errno.SetValue(out.bsd_errno);
        out_addrlen.SetValue(out.addrlen);
        R_SUCCEED();
    }

    Result BsdMitmService::Bind(sf::Out<s32> out_ret, sf::Out<s32> out_errno, s32 fd, const sf::InAutoSelectBuffer &addr) {
        struct sockaddr_in sa;
        /* The console does not really own its virtual address, so a bind to it
         * (or to the virtual broadcast address) becomes a wildcard bind. */
        bool ours = false;
        {
            ldn::NodeRef node;
            ours = node && ReadAddress(std::addressof(sa), addr.GetPointer(), addr.GetSize()) && nxm_node_ip_is_virtual(node.get(), ntohl(sa.sin_addr.s_addr));
        }
        if (!ours) {
            TracePass(13, fd, 0, 0, addr.GetPointer(), addr.GetSize());
            R_THROW(sm::mitm::ResultShouldForwardToSession());
        }
        const struct sockaddr_in orig = sa;
        sa.sin_addr.s_addr = htonl(INADDR_ANY);
        R_RETURN(this->ForwardWithAddress(13, out_ret, out_errno, fd, orig, sa, addr.GetSize()));
    }

    Result BsdMitmService::Connect(sf::Out<s32> out_ret, sf::Out<s32> out_errno, s32 fd, const sf::InAutoSelectBuffer &addr) {
        struct sockaddr_in sa;
        if (!ReadAddress(std::addressof(sa), addr.GetPointer(), addr.GetSize())) {
            TracePass(14, fd, 0, 0, nullptr, 0);
            R_THROW(sm::mitm::ResultShouldForwardToSession());
        }
        const struct sockaddr_in orig = sa;
        if (!TranslateOutbound(std::addressof(sa))) {
            TracePass(14, fd, 0, 0, std::addressof(orig), sizeof(orig));
            R_THROW(sm::mitm::ResultShouldForwardToSession());
        }
        R_RETURN(this->ForwardWithAddress(14, out_ret, out_errno, fd, orig, sa, addr.GetSize()));
    }

    Result BsdMitmService::GetPeerName(sf::Out<s32> out_ret, sf::Out<s32> out_errno, sf::Out<u32> out_addrlen, s32 fd, const sf::OutAutoSelectBuffer &addr) {
        if (!(ldn::NodeRef() && addr.GetPointer() != nullptr && addr.GetSize() >= sizeof(struct sockaddr_in))) {
            TracePass(15, fd, 0, 0, nullptr, 0);
            R_THROW(sm::mitm::ResultShouldForwardToSession());
        }

        BsdAddrResult out = {};
        Forward fwd(this);
        R_TRY(serviceDispatchInOut(fwd.get(), 15, fd, out,
            .buffer_attrs = { SfBufferAttr_HipcAutoSelect | SfBufferAttr_Out },
            .buffers      = { { addr.GetPointer(), addr.GetSize() } },
        ));
        TranslateInbound(addr.GetPointer(), addr.GetSize(), out.ret, out.addrlen);
        if (trace::Enabled()) {
            trace::Event ev = { .cmd = 15, .kind = trace::Kind_Forwarded, .fd = fd, .ret = out.ret, .err = out.bsd_errno };
            struct sockaddr_in shown;
            if (ReadAddress(std::addressof(shown), addr.GetPointer(), addr.GetSize())) {
                trace::SetAddr(ev, shown);
            }
            trace::Record(ev);
        }
        out_ret.SetValue(out.ret);
        out_errno.SetValue(out.bsd_errno);
        out_addrlen.SetValue(out.addrlen);
        R_SUCCEED();
    }

    Result BsdMitmService::TraceSocket(u32 cmd_id, sf::Out<s32> out_ret, sf::Out<s32> out_errno, s32 domain, s32 type, s32 protocol) {
        /* Only when tracing do we forward this ourselves, to learn the new fd. */
        R_UNLESS(trace::Enabled(), sm::mitm::ResultShouldForwardToSession());
        const struct {
            s32 domain;
            s32 type;
            s32 protocol;
        } in = { domain, type, protocol };
        BsdResult out = {};
        {
            Forward fwd(this);
            R_TRY(serviceDispatchInOut(fwd.get(), cmd_id, in, out));
        }
        trace::Record({ .cmd = static_cast<u16>(cmd_id), .kind = trace::Kind_Forwarded, .fd = out.ret, .arg = type, .ret = out.ret, .err = out.bsd_errno });
        out_ret.SetValue(out.ret);
        out_errno.SetValue(out.bsd_errno);
        R_SUCCEED();
    }

    Result BsdMitmService::Socket(sf::Out<s32> out_ret, sf::Out<s32> out_errno, s32 domain, s32 type, s32 protocol) {
        R_RETURN(this->TraceSocket(2, out_ret, out_errno, domain, type, protocol));
    }

    Result BsdMitmService::SocketExempt(sf::Out<s32> out_ret, sf::Out<s32> out_errno, s32 domain, s32 type, s32 protocol) {
        R_RETURN(this->TraceSocket(3, out_ret, out_errno, domain, type, protocol));
    }

    Result BsdMitmService::SetSockOpt(sf::Out<s32> out_ret, sf::Out<s32> out_errno, s32 fd, s32 level, s32 optname, const sf::InAutoSelectBuffer &optval) {
        AMS_UNUSED(out_ret, out_errno);
        if (trace::Enabled()) {
            trace::Event ev = { .cmd = 21, .kind = trace::Kind_Observed, .fd = fd, .arg = level, .size = static_cast<u32>(optval.GetSize()), .opt = optname };
            if (optval.GetPointer() != nullptr && optval.GetSize() >= sizeof(s32)) {
                std::memcpy(std::addressof(ev.optval), optval.GetPointer(), sizeof(s32));
            }
            trace::Record(ev);
        }
        R_THROW(sm::mitm::ResultShouldForwardToSession());
    }

    Result BsdMitmService::Recv(sf::Out<s32> out_ret, sf::Out<s32> out_errno, s32 fd, s32 flags, const sf::OutAutoSelectBuffer &data) {
        AMS_UNUSED(out_ret, out_errno);
        TraceObserved(8, fd, flags, data.GetSize());
        R_THROW(sm::mitm::ResultShouldForwardToSession());
    }

    Result BsdMitmService::Send(sf::Out<s32> out_ret, sf::Out<s32> out_errno, s32 fd, s32 flags, const sf::InAutoSelectBuffer &data) {
        AMS_UNUSED(out_ret, out_errno);
        TraceObserved(10, fd, flags, data.GetSize(), data.GetPointer());
        R_THROW(sm::mitm::ResultShouldForwardToSession());
    }

    Result BsdMitmService::Close(sf::Out<s32> out_ret, sf::Out<s32> out_errno, s32 fd) {
        AMS_UNUSED(out_ret, out_errno);
        TraceObserved(26, fd, 0, 0);
        R_THROW(sm::mitm::ResultShouldForwardToSession());
    }

}
