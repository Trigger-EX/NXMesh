#include "ldn_icommunication.hpp"
#include <arpa/inet.h>
#include "wan_discovery.hpp"
#include "nxmesh_config.hpp"

namespace ams::mitm::ldn {
    static_assert(sizeof(NetworkInfo) == 0x480, "sizeof(NetworkInfo) should be 0x480");
    static_assert(sizeof(ConnectNetworkData) == 0x7C, "sizeof(ConnectNetworkData) should be 0x7C");
    static_assert(sizeof(ScanFilter) == 0x60, "sizeof(ScanFilter) should be 0x60");
    static_assert(sizeof(CreateNetworkConfig) == 0x98, "sizeof(CreateNetworkConfig) should be 0x98");
    static_assert(sizeof(SecurityParameter) == 0x20, "sizeof(SecurityParameter) should be 0x20");
    static_assert(sizeof(NetworkConfig) == 0x20, "sizeof(NetworkConfig) should be 0x20");

    // https://switchbrew.org/wiki/LDN_services#IUserLocalCommunicationService
    // Request layouts for the observe-mode forwards follow libnx's ldn.c.

    namespace {

        /* Slots for trace::Dedup, one per polled call. */
        enum PollSlot {
            Poll_State,
            Poll_NetworkInfo,
            Poll_Ipv4,
            Poll_DisconnectReason,
            Poll_SecurityParameter,
            Poll_NetworkConfig,
            Poll_LatestUpdate,
        };

        void TraceInfo(const char *call, Result rc, const NetworkInfo *info, u64 a = 0) {
            trace::Record(call, rc, a, 0, "info", info, sizeof(*info));
        }

    }

    ICommunicationService::ICommunicationService() : state_event(nullptr), error_state(0) {
        /* The backend is fixed for the life of the session: internet play when
         * nxmesh is configured, plain LAN play (stock ldn_mitm) otherwise. */
        if (NxMeshConfig::InternetEnabled()) {
            LogFormat("ICommunicationService: nxmesh internet backend");
            this->backend = std::make_unique<WanDiscovery>();
        } else {
            LogFormat("ICommunicationService: LAN backend");
            this->backend = std::make_unique<LANDiscovery>();
        }
        trace::Record("session.open", ResultSuccess(), NxMeshConfig::InternetEnabled() ? 1 : 0);
    }

    ICommunicationService::ICommunicationService(std::shared_ptr<::Service> forward, const ::Service &real_session, u64 pid)
        : state_event(nullptr), error_state(0), forward_owner(std::move(forward)), real(real_session), has_real(true), client_pid(pid) {
        LogFormat("ICommunicationService: observe mode, forwarding to the real ldn:u for pid %" PRIu64, pid);
        trace::Record("session.open", ResultSuccess(), 2, pid);
    }

    ICommunicationService::~ICommunicationService() {
        LogFormat("~ICommunicationService");
        trace::Record("session.close", ResultSuccess());
        if (this->has_real) {
            serviceClose(std::addressof(this->real));
            this->has_real = false;
        }
        /* The backend's worker may still signal the event: stop it first. */
        this->backend.reset();
        if (this->state_event != nullptr) {
            delete this->state_event;
            this->state_event = nullptr;
        }
    }

    Result ICommunicationService::ForwardNoArgs(u32 cmd) {
        return serviceDispatch(std::addressof(this->real), cmd);
    }

    Result ICommunicationService::ForwardInitialize(u32 cmd, u64 unk) {
        /* The real service learns the game's process id from the request, so
         * send the game's, not ours (Atmosphère mitm pid override). */
        if (cmd == 400) {
            const u64 reserved = 0;
            return serviceMitmDispatchIn(std::addressof(this->real), cmd, reserved, .in_send_pid = true, .override_pid = this->client_pid);
        }
        const struct {
            u64 unk;
            u64 reserved;
        } in = { unk, 0 };
        return serviceMitmDispatchIn(std::addressof(this->real), cmd, in, .in_send_pid = true, .override_pid = this->client_pid);
    }

    Result ICommunicationService::Initialize(const sf::ClientProcessId &client_process_id) {
        LogFormat("ICommunicationService::Initialize pid: %" PRIu64, client_process_id.GetValue().value);

        Result rc;
        if (this->has_real) {
            rc = this->ForwardInitialize(400, 0);
        } else {
            if (this->state_event == nullptr) {
                // ClearMode, inter_process
                this->state_event = new os::SystemEvent(::ams::os::EventClearMode_AutoClear, true);
            }

            rc = this->backend->initialize([&](){
                this->onEventFired();
            });
        }
        trace::Record("Initialize", rc, client_process_id.GetValue().value);
        return rc;
    }

    Result ICommunicationService::InitializeSystem2(u64 unk, const sf::ClientProcessId &client_process_id) {
        LogFormat("ICommunicationService::InitializeSystem2 unk: %" PRIu64, unk);
        if (this->has_real) {
            const Result rc = this->ForwardInitialize(402, unk);
            trace::Record("Initialize2", rc, unk, client_process_id.GetValue().value);
            return rc;
        }
        this->error_state = unk;
        trace::Record("Initialize2", ResultSuccess(), unk, client_process_id.GetValue().value);
        return this->Initialize(client_process_id);
    }

    Result ICommunicationService::Finalize() {
        Result rc;
        if (this->has_real) {
            rc = this->ForwardNoArgs(401);
        } else {
            rc = this->backend->finalize();
            if (this->state_event) {
                delete this->state_event;
                this->state_event = nullptr;
            }
        }
        trace::Record("Finalize", rc);
        return rc;
    }

    Result ICommunicationService::OpenAccessPoint() {
        const Result rc = this->has_real ? this->ForwardNoArgs(200) : this->backend->openAccessPoint();
        trace::Record("OpenAccessPoint", rc);
        return rc;
    }

    Result ICommunicationService::CloseAccessPoint() {
        const Result rc = this->has_real ? this->ForwardNoArgs(201) : this->backend->closeAccessPoint();
        trace::Record("CloseAccessPoint", rc);
        return rc;
    }

    Result ICommunicationService::DestroyNetwork() {
        const Result rc = this->has_real ? this->ForwardNoArgs(204) : this->backend->destroyNetwork();
        trace::Record("DestroyNetwork", rc);
        return rc;
    }

    Result ICommunicationService::OpenStation() {
        const Result rc = this->has_real ? this->ForwardNoArgs(300) : this->backend->openStation();
        trace::Record("OpenStation", rc);
        return rc;
    }

    Result ICommunicationService::CloseStation() {
        const Result rc = this->has_real ? this->ForwardNoArgs(301) : this->backend->closeStation();
        trace::Record("CloseStation", rc);
        return rc;
    }

    Result ICommunicationService::Disconnect() {
        const Result rc = this->has_real ? this->ForwardNoArgs(304) : this->backend->disconnect();
        trace::Record("Disconnect", rc);
        return rc;
    }

    Result ICommunicationService::CreateNetwork(CreateNetworkConfig data) {
        Result rc;
        if (this->has_real) {
            rc = serviceDispatchIn(std::addressof(this->real), 202, data);
        } else {
            rc = this->backend->createNetwork(&data.securityConfig, &data.userConfig, &data.networkConfig);
        }
        trace::Record("CreateNetwork", rc, 0, 0, "config", std::addressof(data), sizeof(data));
        return rc;
    }

    Result ICommunicationService::SetAdvertiseData(sf::InAutoSelectBuffer data) {
        Result rc;
        if (this->has_real) {
            rc = serviceDispatch(std::addressof(this->real), 206,
                .buffer_attrs = { SfBufferAttr_HipcAutoSelect | SfBufferAttr_In },
                .buffers      = { { data.GetPointer(), data.GetSize() } },
            );
        } else {
            rc = this->backend->setAdvertiseData(data.GetPointer(), data.GetSize());
        }
        trace::Record("SetAdvertiseData", rc, data.GetSize(), 0, "data", data.GetPointer(), data.GetSize());
        return rc;
    }

    Result ICommunicationService::GetState(sf::Out<u32> state) {
        Result rc = ResultSuccess();
        u32 value = 0;
        if (this->has_real) {
            rc = serviceDispatchOut(std::addressof(this->real), 0, value);
        } else {
            value = static_cast<u32>(this->backend->getState());
            if (this->error_state && this->backend->disconnect_reason != DisconnectReason::None) {
                rc = MAKERESULT(0x10, static_cast<u32>(this->backend->disconnect_reason));
            }
        }
        state.SetValue(value);

        const u64 seen[2] = { value, rc.GetValue() };
        if (trace::Enabled() && this->dedup.Changed(Poll_State, seen, sizeof(seen))) {
            trace::Record("GetState", rc, value);
        }
        return rc;
    }

    Result ICommunicationService::GetIpv4Address(sf::Out<u32> address, sf::Out<u32> netmask) {
        Result rc;
        if (this->has_real) {
            struct {
                u32 address;
                u32 netmask;
            } out = {};
            rc = serviceDispatchOut(std::addressof(this->real), 2, out);
            address.SetValue(out.address);
            netmask.SetValue(out.netmask);
        } else {
            rc = this->backend->getIpv4Address(address.GetPointer(), netmask.GetPointer());
        }
        LogFormat("get_ipv4_address %x %x", address.GetValue(), netmask.GetValue());
        const u64 seen[3] = { address.GetValue(), netmask.GetValue(), rc.GetValue() };
        if (trace::Enabled() && this->dedup.Changed(Poll_Ipv4, seen, sizeof(seen))) {
            trace::Record("GetIpv4Address", rc, address.GetValue(), netmask.GetValue());
        }
        return rc;
    }

    Result ICommunicationService::GetNetworkInfo(sf::Out<NetworkInfo> buffer) {
        LogFormat("get_network_info %p", buffer.GetPointer());

        Result rc;
        if (this->has_real) {
            rc = serviceDispatch(std::addressof(this->real), 1,
                .buffer_attrs = { SfBufferAttr_FixedSize | SfBufferAttr_HipcPointer | SfBufferAttr_Out },
                .buffers      = { { buffer.GetPointer(), sizeof(NetworkInfo) } },
            );
        } else {
            rc = this->backend->getNetworkInfo(buffer.GetPointer());
        }
        if (trace::Enabled() && this->dedup.Changed(Poll_NetworkInfo, buffer.GetPointer(), sizeof(NetworkInfo))) {
            TraceInfo("GetNetworkInfo", rc, buffer.GetPointer());
        }
        return rc;
    }

    Result ICommunicationService::GetDisconnectReason(sf::Out<u32> reason) {
        Result rc = ResultSuccess();
        if (this->has_real) {
            u16 value = 0;
            rc = serviceDispatchOut(std::addressof(this->real), 3, value);
            reason.SetValue(value);
        } else {
            auto dr = static_cast<u32>(this->backend->disconnect_reason);
            LogFormat("GetDisconnectReason %p state: %d reason: %u", reason.GetPointer(), static_cast<u32>(this->backend->getState()), dr);
            reason.SetValue(dr);
        }
        const u64 seen[2] = { reason.GetValue(), rc.GetValue() };
        if (trace::Enabled() && this->dedup.Changed(Poll_DisconnectReason, seen, sizeof(seen))) {
            trace::Record("GetDisconnectReason", rc, reason.GetValue());
        }
        return rc;
    }

    Result ICommunicationService::GetNetworkInfoLatestUpdate(sf::Out<NetworkInfo> buffer, sf::OutArray<NodeLatestUpdate> pUpdates) {
        LogFormat("get_network_info_latest buffer %p updates %p %" PRIu64, buffer.GetPointer(), pUpdates.GetPointer(), pUpdates.GetSize());

        Result rc;
        if (this->has_real) {
            rc = serviceDispatch(std::addressof(this->real), 101,
                .buffer_attrs = {
                    SfBufferAttr_FixedSize | SfBufferAttr_HipcPointer | SfBufferAttr_Out,
                    SfBufferAttr_HipcPointer | SfBufferAttr_Out,
                },
                .buffers = {
                    { buffer.GetPointer(), sizeof(NetworkInfo) },
                    { pUpdates.GetPointer(), pUpdates.GetSize() * sizeof(NodeLatestUpdate) },
                },
            );
        } else {
            rc = this->backend->getNetworkInfo(buffer.GetPointer(), pUpdates.GetPointer(), pUpdates.GetSize());
        }
        if (trace::Enabled()) {
            /* The update flags reset on every read, so a non-zero one is news. */
            bool any_update = false;
            for (size_t i = 0; i < pUpdates.GetSize(); i++) {
                any_update |= pUpdates.GetPointer()[i].stateChange != 0;
            }
            if (this->dedup.Changed(Poll_LatestUpdate, buffer.GetPointer(), sizeof(NetworkInfo)) || any_update) {
                TraceInfo("GetNetworkInfoLatestUpdate", rc, buffer.GetPointer());
                trace::Record("GetNetworkInfoLatestUpdate.updates", rc, pUpdates.GetSize(), 0, "updates", pUpdates.GetPointer(), pUpdates.GetSize() * sizeof(NodeLatestUpdate));
            }
        }
        return rc;
    }

    Result ICommunicationService::GetSecurityParameter(sf::Out<SecurityParameter> out) {
        Result rc = 0;
        SecurityParameter data = {};
        if (this->has_real) {
            rc = serviceDispatchOut(std::addressof(this->real), 4, data);
        } else {
            NetworkInfo info;
            rc = this->backend->getNetworkInfo(&info);
            if (R_SUCCEEDED(rc)) {
                NetworkInfo2SecurityParameter(&info, &data);
            }
        }
        if (R_SUCCEEDED(rc)) {
            out.SetValue(data);
        }
        if (trace::Enabled() && this->dedup.Changed(Poll_SecurityParameter, std::addressof(data), sizeof(data))) {
            trace::Record("GetSecurityParameter", rc, 0, 0, "param", std::addressof(data), sizeof(data));
        }
        return rc;
    }

    Result ICommunicationService::GetNetworkConfig(sf::Out<NetworkConfig> out) {
        Result rc = 0;
        NetworkConfig data = {};
        if (this->has_real) {
            rc = serviceDispatchOut(std::addressof(this->real), 5, data);
        } else {
            NetworkInfo info;
            rc = this->backend->getNetworkInfo(&info);
            if (R_SUCCEEDED(rc)) {
                NetworkInfo2NetworkConfig(&info, &data);
            }
        }
        if (R_SUCCEEDED(rc)) {
            out.SetValue(data);
        }
        if (trace::Enabled() && this->dedup.Changed(Poll_NetworkConfig, std::addressof(data), sizeof(data))) {
            trace::Record("GetNetworkConfig", rc, 0, 0, "config", std::addressof(data), sizeof(data));
        }
        return rc;
    }

    Result ICommunicationService::AttachStateChangeEvent(sf::Out<sf::CopyHandle> handle) {
        if (this->has_real) {
            Handle h = INVALID_HANDLE;
            const Result rc = serviceDispatch(std::addressof(this->real), 100,
                .out_handle_attrs = { SfOutHandleAttr_HipcCopy },
                .out_handles      = std::addressof(h),
            );
            if (R_SUCCEEDED(rc)) {
                /* Ours to close once it has been copied to the game. */
                handle.SetValue(h, true);
            }
            trace::Record("AttachStateChangeEvent", rc);
            return rc;
        }
        if (this->state_event == nullptr) {
            trace::Record("AttachStateChangeEvent", ResultSuccess(), 1);
            return MAKERESULT(0x10, 32); /* not initialized */
        }
        handle.SetValue(this->state_event->GetReadableHandle(), false);
        trace::Record("AttachStateChangeEvent", ResultSuccess());
        return ResultSuccess();
    }

    Result ICommunicationService::Scan(sf::Out<u32> outCount, sf::OutAutoSelectArray<NetworkInfo> buffer, u16 channel, ScanFilter filter) {
        Result rc = 0;
        u16 count = buffer.GetSize();

        if (this->has_real) {
            const struct {
                u16 channel;
                u8 pad[6];
                ScanFilter filter;
            } in = { channel, {}, filter };
            u16 total = 0;
            rc = serviceDispatchInOut(std::addressof(this->real), 102, in, total,
                .buffer_attrs = { SfBufferAttr_HipcAutoSelect | SfBufferAttr_Out },
                .buffers      = { { buffer.GetPointer(), buffer.GetSize() * sizeof(NetworkInfo) } },
            );
            count = total;
        } else {
            rc = this->backend->scan(buffer.GetPointer(), &count, filter);
        }
        outCount.SetValue(count);

        LogFormat("scan %d %d", count, rc);
        trace::Record("Scan", rc, count, channel, "filter", std::addressof(filter), sizeof(filter));
        for (size_t i = 0; R_SUCCEEDED(rc) && i < count && i < buffer.GetSize(); i++) {
            TraceInfo("Scan.result", rc, buffer.GetPointer() + i, i);
        }

        return rc;
    }

    Result ICommunicationService::Connect(ConnectNetworkData param, const NetworkInfo &data) {
        LogFormat("ICommunicationService::connect");
        LogHex(&data, sizeof(NetworkInfo));
        LogHex(&param, sizeof(param));

        Result rc;
        if (this->has_real) {
            rc = serviceDispatchIn(std::addressof(this->real), 302, param,
                .buffer_attrs = { SfBufferAttr_FixedSize | SfBufferAttr_HipcPointer | SfBufferAttr_In },
                .buffers      = { { std::addressof(data), sizeof(NetworkInfo) } },
            );
        } else {
            rc = this->backend->connect(&data, &param.userConfig, param.localCommunicationVersion, &param.securityConfig);
        }
        trace::Record("Connect", rc, param.localCommunicationVersion, param.option, "param", std::addressof(param), sizeof(param));
        TraceInfo("Connect.target", rc, std::addressof(data));
        return rc;
    }

    void ICommunicationService::onEventFired() {
        if (this->state_event) {
            LogFormat("onEventFired signal_event");
            this->state_event->Signal();
        }
    }

    Result ICommunicationService::SetStationAcceptPolicy(u8 policy) {
        const Result rc = this->has_real ? Result(serviceDispatchIn(std::addressof(this->real), 207, policy)) : this->backend->setStationAcceptPolicy(policy);
        trace::Record("SetStationAcceptPolicy", rc, policy);
        return rc;
    }

    Result ICommunicationService::SetWirelessControllerRestriction(u32 restriction) {
        const Result rc = this->has_real ? Result(serviceDispatchIn(std::addressof(this->real), 104, restriction)) : Result(ResultSuccess());
        trace::Record("SetWirelessControllerRestriction", rc, restriction);
        return rc;
    }

    Result ICommunicationService::Reject(u32 address) {
        const Result rc = this->has_real ? Result(serviceDispatchIn(std::addressof(this->real), 205, address)) : Result(ResultSuccess());
        trace::Record("Reject", rc, address);
        return rc;
    }

    Result ICommunicationService::AddAcceptFilterEntry(MacAddress mac) {
        const Result rc = this->has_real ? Result(serviceDispatchIn(std::addressof(this->real), 208, mac)) : Result(ResultSuccess());
        trace::Record("AddAcceptFilterEntry", rc, 0, 0, "mac", std::addressof(mac), sizeof(mac));
        return rc;
    }

    Result ICommunicationService::ClearAcceptFilter() {
        const Result rc = this->has_real ? this->ForwardNoArgs(209) : Result(ResultSuccess());
        trace::Record("ClearAcceptFilter", rc);
        return rc;
    }

    /* System-only calls (ldn:s), never made by games. Not forwarded: their
     * arguments are not declared here, so the request could not be rebuilt. */
    Result ICommunicationService::ScanPrivate() {
        trace::Record("ScanPrivate", ResultSuccess());
        return 0;
    }

    Result ICommunicationService::CreateNetworkPrivate() {
        trace::Record("CreateNetworkPrivate", ResultSuccess());
        return 0;
    }

    Result ICommunicationService::ConnectPrivate() {
        trace::Record("ConnectPrivate", ResultSuccess());
        return 0;
    }
}
