#include "ldn_icommunication.hpp"
#include <arpa/inet.h>
#include "wan_discovery.hpp"
#include "nxmesh_config.hpp"

namespace ams::mitm::ldn {
    static_assert(sizeof(NetworkInfo) == 0x480, "sizeof(NetworkInfo) should be 0x480");
    static_assert(sizeof(ConnectNetworkData) == 0x7C, "sizeof(ConnectNetworkData) should be 0x7C");
    static_assert(sizeof(ScanFilter) == 0x60, "sizeof(ScanFilter) should be 0x60");

    // https://reswitched.github.io/SwIPC/ifaces.html#nn::ldn::detail::IUserLocalCommunicationService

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
    }

    ICommunicationService::~ICommunicationService() {
        LogFormat("~ICommunicationService");
        /* The backend's worker may still signal the event: stop it first. */
        this->backend.reset();
        if (this->state_event != nullptr) {
            delete this->state_event;
            this->state_event = nullptr;
        }
    }


    Result ICommunicationService::Initialize(const sf::ClientProcessId &client_process_id) {
        LogFormat("ICommunicationService::Initialize pid: %" PRIu64, client_process_id);

        if (this->state_event == nullptr) {
            // ClearMode, inter_process
            this->state_event = new os::SystemEvent(::ams::os::EventClearMode_AutoClear, true);
        }

        R_TRY(this->backend->initialize([&](){
            this->onEventFired();
        }));

        return ResultSuccess();
    }

    Result ICommunicationService::InitializeSystem2(u64 unk, const sf::ClientProcessId &client_process_id) {
        LogFormat("ICommunicationService::InitializeSystem2 unk: %" PRIu64, unk);
        this->error_state = unk;
        return this->Initialize(client_process_id);
    }

    Result ICommunicationService::Finalize() {
        Result rc = this->backend->finalize();
        if (this->state_event) {
            delete this->state_event;
            this->state_event = nullptr;
        }
        return rc;
    }

    Result ICommunicationService::OpenAccessPoint() {
        return this->backend->openAccessPoint();
    }

    Result ICommunicationService::CloseAccessPoint() {
        return this->backend->closeAccessPoint();
    }

    Result ICommunicationService::DestroyNetwork() {
        return this->backend->destroyNetwork();
    }

    Result ICommunicationService::OpenStation() {
        return this->backend->openStation();
    }

    Result ICommunicationService::CloseStation() {
        return this->backend->closeStation();
    }

    Result ICommunicationService::Disconnect() {
        return this->backend->disconnect();
    }

    Result ICommunicationService::CreateNetwork(CreateNetworkConfig data) {
        return this->backend->createNetwork(&data.securityConfig, &data.userConfig, &data.networkConfig);;
    }

    Result ICommunicationService::SetAdvertiseData(sf::InAutoSelectBuffer data) {
        return this->backend->setAdvertiseData(data.GetPointer(), data.GetSize());
    }

    Result ICommunicationService::GetState(sf::Out<u32> state) {
        state.SetValue(static_cast<u32>(this->backend->getState()));

        if (this->error_state) {
            if (this->backend->disconnect_reason != DisconnectReason::None) {
                return MAKERESULT(0x10, static_cast<u32>(this->backend->disconnect_reason));
            }
        }

        return 0;
    }

    Result ICommunicationService::GetIpv4Address(sf::Out<u32> address, sf::Out<u32> netmask) {
        Result rc = this->backend->getIpv4Address(address.GetPointer(), netmask.GetPointer());
        LogFormat("get_ipv4_address %x %x", address.GetValue(), netmask.GetValue());
        return rc;
    }
    Result ICommunicationService::GetNetworkInfo(sf::Out<NetworkInfo> buffer) {
        LogFormat("get_network_info %p state: %d", buffer.GetPointer(), static_cast<u32>(this->backend->getState()));

        return this->backend->getNetworkInfo(buffer.GetPointer());
    }

    Result ICommunicationService::GetDisconnectReason(sf::Out<u32> reason) {
        auto dr = static_cast<u32>(this->backend->disconnect_reason);
        LogFormat("GetDisconnectReason %p state: %d reason: %u", reason.GetPointer(), static_cast<u32>(this->backend->getState()), dr);
        reason.SetValue(dr);

        return 0;
    }

    Result ICommunicationService::GetNetworkInfoLatestUpdate(sf::Out<NetworkInfo> buffer, sf::OutArray<NodeLatestUpdate> pUpdates) {
        LogFormat("get_network_info_latest buffer %p", buffer.GetPointer());
        LogFormat("get_network_info_latest pUpdates %p %" PRIu64, pUpdates.GetPointer(), pUpdates.GetSize());

        return this->backend->getNetworkInfo(buffer.GetPointer(), pUpdates.GetPointer(), pUpdates.GetSize());
    }

    Result ICommunicationService::GetSecurityParameter(sf::Out<SecurityParameter> out) {
        Result rc = 0;

        SecurityParameter data;
        NetworkInfo info;
        rc = this->backend->getNetworkInfo(&info);
        if (R_SUCCEEDED(rc)) {
            NetworkInfo2SecurityParameter(&info, &data);
            out.SetValue(data);
        }

        return rc;
    }

    Result ICommunicationService::GetNetworkConfig(sf::Out<NetworkConfig> out) {
        Result rc = 0;

        NetworkConfig data;
        NetworkInfo info;
        rc = this->backend->getNetworkInfo(&info);
        if (R_SUCCEEDED(rc)) {
            NetworkInfo2NetworkConfig(&info, &data);
            out.SetValue(data);
        }

        return rc;
    }

    Result ICommunicationService::AttachStateChangeEvent(sf::Out<sf::CopyHandle> handle) {
        handle.SetValue(this->state_event->GetReadableHandle(), false);
        return ResultSuccess();
    }

    Result ICommunicationService::Scan(sf::Out<u32> outCount, sf::OutAutoSelectArray<NetworkInfo> buffer, u16 channel, ScanFilter filter) {
		AMS_UNUSED(channel);
        Result rc = 0;
        u16 count = buffer.GetSize();

        rc = this->backend->scan(buffer.GetPointer(), &count, filter);
        outCount.SetValue(count);

        LogFormat("scan %d %d", count, rc);

        return rc;
    }

    Result ICommunicationService::Connect(ConnectNetworkData param, const NetworkInfo &data) {
        LogFormat("ICommunicationService::connect");
        LogHex(&data, sizeof(NetworkInfo));
        LogHex(&param, sizeof(param));

        return this->backend->connect(&data, &param.userConfig, param.localCommunicationVersion);
    }

    void ICommunicationService::onEventFired() {
        if (this->state_event) {
            LogFormat("onEventFired signal_event");
            this->state_event->Signal();
        }
    }

    /*nyi*/
    Result ICommunicationService::SetStationAcceptPolicy(u8 policy) {
        return this->backend->setStationAcceptPolicy(policy);
    }

    Result ICommunicationService::SetWirelessControllerRestriction() {
        return 0;
    }

    Result ICommunicationService::ScanPrivate() {
        return 0;
    }

    Result ICommunicationService::CreateNetworkPrivate() {
        return 0;
    }

    Result ICommunicationService::Reject() {
        return 0;
    }

    Result ICommunicationService::AddAcceptFilterEntry() {
        return 0;
    }

    Result ICommunicationService::ClearAcceptFilter() {
        return 0;
    }

    Result ICommunicationService::ConnectPrivate() {
        return 0;
    }
}
