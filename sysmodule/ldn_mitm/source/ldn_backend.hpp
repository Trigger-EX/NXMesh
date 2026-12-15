/*
 * What ICommunicationService needs from a network backend. Two exist:
 *   LANDiscovery - stock ldn_mitm behaviour, peers on the same LAN
 *   WanDiscovery - nxmesh, peers anywhere, met through a room server
 */
#pragma once
#include <stratosphere.hpp>
#include <functional>
#include "ldn_types.hpp"

namespace ams::mitm::ldn {

    enum class DisconnectReason {
        None,
        DisconnectedByUser,
        DisconnectedBySystem,
        DestroyedByUser,
        DestroyedBySystem,
        Rejected,
        SignalLost
    };

    class ILdnBackend {
        public:
            typedef std::function<void()> LanEventFunc;
            DisconnectReason disconnect_reason = DisconnectReason::None;
        public:
            virtual ~ILdnBackend() { /* ... */ }
            virtual Result initialize(LanEventFunc lanEvent) = 0;
            virtual Result finalize() = 0;
            virtual Result scan(NetworkInfo *networkInfo, u16 *count, ScanFilter filter) = 0;
            virtual Result setAdvertiseData(const u8 *data, uint16_t size) = 0;
            virtual Result createNetwork(const SecurityConfig *securityConfig, const UserConfig *userConfig, const NetworkConfig *networkConfig) = 0;
            virtual Result destroyNetwork() = 0;
            virtual Result connect(const NetworkInfo *networkInfo, UserConfig *userConfig, u16 localCommunicationVersion, const SecurityConfig *securityConfig) = 0;
            virtual Result disconnect() = 0;
            virtual Result getNetworkInfo(NetworkInfo *pOutNetwork) = 0;
            virtual Result getNetworkInfo(NetworkInfo *pOutNetwork, NodeLatestUpdate *pOutUpdates, int bufferCount) = 0;
            virtual Result openAccessPoint() = 0;
            virtual Result closeAccessPoint() = 0;
            virtual Result openStation() = 0;
            virtual Result closeStation() = 0;
            virtual CommState getState() const = 0;
            virtual Result getIpv4Address(u32 *address, u32 *netmask) = 0;
            virtual Result setStationAcceptPolicy(u8 policy) { AMS_UNUSED(policy); return 0; }
    };

}
