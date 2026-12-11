/*
 * nxmesh backend: local-wireless play across the internet.
 *
 * Rooms are created/found on a room server instead of over the air, every
 * node gets an address on a virtual LAN (10.13.0.0/24), and the game's
 * datagrams travel peer-to-peer over UDP (see node/nxm_node.h). The game's own
 * sockets are steered onto that path by the bsd:u mitm (bsd_mitm_service.cpp).
 */
#pragma once
#include <stratosphere.hpp>
#include <array>
#include "debug.hpp"
#include "ldn_backend.hpp"
#include "nxm_node.h"
#include "nxmesh_status.h"

namespace ams::mitm::ldn {

    class WanDiscovery : public ILdnBackend {
        private:
            mutable os::SdkMutex m_lock;
            CommState m_state;
            LanEventFunc m_event;
            bool m_initialized;
            bool m_request_valid;
            NifmRequest m_request;
            u8 m_accept_policy;
            u16 m_adv_size;
            u8 m_adv_data[AdvertiseDataSizeMax];
            std::array<NodeLatestUpdate, NodeCountMax> m_node_changes;
            std::array<u8, NodeCountMax> m_node_last;
        private:
            void setState(CommState v);
            void resetNodeChanges();
            bool trackNodeChanges(const NetworkInfo &info);
            void leaveRoom();
        public:
            WanDiscovery();
            ~WanDiscovery();

            /* Called by the pump thread. */
            void onRoomUpdated();
            void onRoomClosed(int reason);

            Result initialize(LanEventFunc lanEvent) override;
            Result finalize() override;
            Result scan(NetworkInfo *networkInfo, u16 *count, ScanFilter filter) override;
            Result setAdvertiseData(const u8 *data, uint16_t size) override;
            Result createNetwork(const SecurityConfig *securityConfig, const UserConfig *userConfig, const NetworkConfig *networkConfig) override;
            Result destroyNetwork() override;
            Result connect(const NetworkInfo *networkInfo, UserConfig *userConfig, u16 localCommunicationVersion) override;
            Result disconnect() override;
            Result getNetworkInfo(NetworkInfo *pOutNetwork) override;
            Result getNetworkInfo(NetworkInfo *pOutNetwork, NodeLatestUpdate *pOutUpdates, int bufferCount) override;
            Result openAccessPoint() override;
            Result closeAccessPoint() override;
            Result openStation() override;
            Result closeStation() override;
            CommState getState() const override;
            Result getIpv4Address(u32 *address, u32 *netmask) override;
            Result setStationAcceptPolicy(u8 policy) override;
    };

    /* The running node, or nullptr when no game has internet-mode LDN open.
     * This is what the bsd:u mitm consults on every socket call. */
    /* The running node, or null outside an internet LDN session. The node
     * stays valid for as long as the reference lives, so keep it short: never
     * hold one across a blocking call. */
    class NodeRef {
        NON_COPYABLE(NodeRef);
        NON_MOVEABLE(NodeRef);
        public:
            NodeRef();
            ~NodeRef();
            nxm_node *get() const { return m_node; }
            explicit operator bool() const { return m_node != nullptr; }
        private:
            nxm_node *m_node;
    };

    /* Append a text snapshot of the node (server link, per-peer path, RTT,
     * loss) to buf; returns the length written. For the bsd trace's stats file. */
    size_t FormatNodeStats(char *buf, size_t size);

    /* Snapshot for the overlay (ILdnConfig::GetNxMeshStatus). Cheap; safe
     * from any thread. */
    void FillNxMeshStatus(NxMeshStatus *out);

}
