#include "wan_discovery.hpp"
#include <atomic>
#include <arpa/inet.h>
#include "lan_discovery.hpp"
#include "nxmesh_config.hpp"
#include "ipinfo.hpp"
#include "nxmesh_status.h"

namespace ams::mitm::ldn {

    /* The portable code addresses NetworkInfo/ScanFilter by byte offset; make
     * sure those offsets really are this firmware's structs. */
    static_assert(sizeof(NetworkInfo) == NXM_NETINFO_SIZE);
    static_assert(sizeof(ScanFilter) == NXM_SCANFILTER_SIZE);
    static_assert(sizeof(NodeInfo) == NXM_NODE_SIZE);
    static_assert(offsetof(NetworkInfo, networkId.intentId.localCommunicationId) == NXM_NI_LCID);
    static_assert(offsetof(NetworkInfo, networkId.intentId.sceneId) == NXM_NI_SCENE_ID);
    static_assert(offsetof(NetworkInfo, networkId.sessionId) == NXM_NI_SESSION_ID);
    static_assert(offsetof(NetworkInfo, common.bssid) == NXM_NI_BSSID);
    static_assert(offsetof(NetworkInfo, common.ssid) == NXM_NI_SSID);
    static_assert(sizeof(Ssid) == NXM_NI_SSID_SIZE);
    static_assert(offsetof(NetworkInfo, common.networkType) == NXM_NI_NETWORK_TYPE);
    static_assert(offsetof(NetworkInfo, ldn.stationAcceptPolicy) == NXM_NI_ACCEPT_POLICY);
    static_assert(offsetof(NetworkInfo, ldn.nodeCountMax) == NXM_NI_NODE_COUNT_MAX);
    static_assert(offsetof(NetworkInfo, ldn.nodeCount) == NXM_NI_NODE_COUNT);
    static_assert(offsetof(NetworkInfo, ldn.nodes) == NXM_NI_NODES);
    static_assert(offsetof(NetworkInfo, ldn.advertiseDataSize) == NXM_NI_ADV_SIZE);
    static_assert(offsetof(NetworkInfo, ldn.advertiseData) == NXM_NI_ADV_DATA);
    static_assert(offsetof(NodeInfo, ipv4Address) == NXM_NODE_IP);
    static_assert(offsetof(NodeInfo, macAddress) == NXM_NODE_MAC);
    static_assert(offsetof(NodeInfo, nodeId) == NXM_NODE_ID);
    static_assert(offsetof(NodeInfo, isConnected) == NXM_NODE_CONNECTED);
    static_assert(offsetof(NodeInfo, userName) == NXM_NODE_USERNAME);
    static_assert(offsetof(NodeInfo, localCommunicationVersion) == NXM_NODE_LCV);
    static_assert(offsetof(ScanFilter, networkId.intentId.sceneId) == NXM_SF_SCENE_ID);
    static_assert(offsetof(ScanFilter, networkId.sessionId) == NXM_SF_SESSION_ID);
    static_assert(offsetof(ScanFilter, networkType) == NXM_SF_NETWORK_TYPE);
    static_assert(offsetof(ScanFilter, ssid) == NXM_SF_SSID);
    static_assert(offsetof(ScanFilter, flag) == NXM_SF_FLAG);
    static_assert(AdvertiseDataSizeMax == NXM_ADV_MAX);
    static_assert(NodeCountMax == NXM_MAX_NODES);
    static_assert(UserNameBytesMax + 1 == NXM_USERNAME_SIZE);

    namespace {

        constexpr int ModuleID = 0xFD;
        constexpr int LdnModuleId = 0xCB;
        /* nn::ldn results a game already knows how to show the player */
        constexpr Result ResultDeviceNotAvailable = MAKERESULT(LdnModuleId, 16);
        constexpr Result ResultInvalidState       = MAKERESULT(LdnModuleId, 32);
        constexpr Result ResultConnectFailure     = MAKERESULT(LdnModuleId, 64);
        constexpr Result ResultConnectNotFound    = MAKERESULT(LdnModuleId, 65);
        constexpr Result ResultConnectTimeout     = MAKERESULT(LdnModuleId, 66);
        constexpr Result ResultConnectRejected    = MAKERESULT(LdnModuleId, 67);

        constexpr size_t PumpStackSize = 0x8000;
        /* Above the game's own threads: a datagram should never wait behind
         * rendering to be forwarded. */
        constexpr s32 PumpPriority = 4;
        constexpr int PumpPollMs = 4;

        /* The node is ~100 KB; keep it out of the small object heap. Only one
         * LDN session can own it at a time. */
        constinit nxm_node g_node = {};
        constinit std::atomic<nxm_node *> g_active = nullptr;
        /* bsd:u threads inside a translation; finalize() waits for them. */
        constinit std::atomic<int> g_node_users = 0;
        constinit std::atomic<WanDiscovery *> g_owner = nullptr;
        constinit std::atomic<bool> g_pump_stop = false;
        constinit std::atomic<bool> g_pending_update = false;
        constinit std::atomic<int> g_pending_closed = -1;
        /* For the overlay's status page (GetNxMeshStatus). */
        constinit std::atomic<u32> g_sessions = 0;
        constinit std::atomic<u64> g_session_start_us = 0;
        constinit std::atomic<u64> g_online_since_us = 0;
        constinit std::atomic<u16> g_last_offline = 0;
        constinit std::atomic<u32> g_last_closed = 0;
        alignas(os::ThreadStackAlignment) constinit u8 g_pump_stack[PumpStackSize];
        constinit os::ThreadType g_pump_thread;

        void NodeLog(void *, const char *msg) {
            LogFormat("nxmesh: %s", msg);
        }

        /* Runs on the pump thread with the node locked: only leave a note. */
        void NodeEvent(void *, int ev, int arg) {
            if (ev == NXM_EV_ROOM_UPDATED) {
                g_pending_update = true;
            } else if (ev == NXM_EV_ROOM_CLOSED) {
                g_pending_closed = arg;
                g_last_closed = static_cast<u32>(arg) + 1;
            } else if (ev == NXM_EV_ONLINE) {
                g_online_since_us = std::max<u64>(nxm_now_us(), 1);
                LogFormat("nxmesh: room server online");
            } else if (ev == NXM_EV_OFFLINE) {
                g_online_since_us = 0;
                g_last_offline = static_cast<u16>(arg + 1);
                LogFormat("nxmesh: room server unreachable (%d)", arg);
            }
        }

        void LogStats() {
            nxm_stats st;
            nxm_node_stats(std::addressof(g_node), std::addressof(st));
            if (!st.in_room) {
                return;
            }
            for (int i = 0; i < NXM_MAX_NODES; i++) {
                const auto &p = st.peers[i];
                if (!p.present) {
                    continue;
                }
                LogFormat("nxmesh: node %d %s rtt %u.%u ms loss %u.%u%% (after recovery %u.%u%%) redundancy %u tx %" PRIu64 " rx %" PRIu64 " recovered %" PRIu64 " relayed %" PRIu64,
                          i, p.path == NXM_PATH_DIRECT ? (p.cand == NXM_CAND_LAN ? "direct(lan)" : "direct") : (p.path == NXM_PATH_RELAY ? "RELAY" : "NO PATH"),
                          p.rtt_us / 1000, (p.rtt_us % 1000) / 100, p.loss_permille / 10, p.loss_permille % 10,
                          p.residual_permille / 10, p.residual_permille % 10, p.redundancy,
                          p.tx_frames, p.rx_frames, p.rx_recovered, p.tx_relayed);
            }
        }

        void PumpThread(void *) {
            u64 last_stats = nxm_now_us();
            while (!g_pump_stop) {
                nxm_node_poll(std::addressof(g_node), PumpPollMs);

                const int closed = g_pending_closed.exchange(-1);
                const bool updated = g_pending_update.exchange(false);
                if (WanDiscovery *owner = g_owner.load(); owner != nullptr) {
                    if (closed >= 0) {
                        owner->onRoomClosed(closed);
                    } else if (updated) {
                        owner->onRoomUpdated();
                    }
                }

                if (const u64 now = nxm_now_us(); now - last_stats >= 5'000'000ul) {
                    last_stats = now;
                    LogStats();
                }
            }
        }

    }

    NodeRef::NodeRef() {
        g_node_users.fetch_add(1, std::memory_order_acq_rel);
        m_node = g_active.load(std::memory_order_acquire);
        if (m_node == nullptr) {
            g_node_users.fetch_sub(1, std::memory_order_acq_rel);
        }
    }

    NodeRef::~NodeRef() {
        if (m_node != nullptr) {
            g_node_users.fetch_sub(1, std::memory_order_acq_rel);
        }
    }

    WanDiscovery::WanDiscovery() : m_state(CommState::None), m_initialized(false), m_request_valid(false), m_request{}, m_accept_policy(0), m_adv_size(0), m_adv_data{} {
        this->resetNodeChanges();
    }

    WanDiscovery::~WanDiscovery() {
        if (m_initialized) {
            this->finalize();
        }
    }

    void WanDiscovery::setState(CommState v) {
        {
            std::scoped_lock lk(m_lock);
            m_state = v;
        }
        if (m_event) {
            m_event();
        }
    }

    CommState WanDiscovery::getState() const {
        std::scoped_lock lk(m_lock);
        return m_state;
    }

    void WanDiscovery::resetNodeChanges() {
        for (auto &i : m_node_changes) {
            i.stateChange = NodeStateChange_None;
        }
        for (auto &i : m_node_last) {
            i = 0;
        }
    }

    /* Same bookkeeping as LANDiscovery::isNodeStateChanged. Lock held. */
    bool WanDiscovery::trackNodeChanges(const NetworkInfo &info) {
        bool changed = false;
        for (int i = 0; i < NodeCountMax; i++) {
            const u8 connected = info.ldn.nodes[i].isConnected ? 1 : 0;
            if (connected != m_node_last[i]) {
                m_node_changes[i].stateChange |= connected ? NodeStateChange_Connect : NodeStateChange_Disconnect;
                m_node_last[i] = connected;
                changed = true;
            }
        }
        return changed;
    }

    void WanDiscovery::onRoomUpdated() {
        NetworkInfo info;
        if (!nxm_node_room(std::addressof(g_node), reinterpret_cast<u8 *>(std::addressof(info)), nullptr)) {
            return;
        }
        bool changed;
        {
            std::scoped_lock lk(m_lock);
            if (m_state != CommState::AccessPointCreated && m_state != CommState::StationConnected) {
                return;
            }
            changed = this->trackNodeChanges(info);
        }
        if (changed && m_event) {
            m_event();
        }
    }

    void WanDiscovery::onRoomClosed(int reason) {
        CommState next;
        {
            std::scoped_lock lk(m_lock);
            if (m_state == CommState::StationConnected) {
                next = CommState::Station;
            } else if (m_state == CommState::AccessPointCreated) {
                next = CommState::AccessPoint;
            } else {
                return;
            }
            this->disconnect_reason = static_cast<DisconnectReason>(reason);
        }
        LogFormat("nxmesh: room closed, reason %d", reason);
        this->setState(next);
    }

    Result WanDiscovery::initialize(LanEventFunc lanEvent) {
        if (m_initialized) {
            return 0;
        }
        WanDiscovery *expected = nullptr;
        if (!g_owner.compare_exchange_strong(expected, this)) {
            LogFormat("nxmesh: another LDN session is already active");
            return ResultDeviceNotAvailable;
        }
        auto owner_guard = SCOPE_GUARD { g_owner = nullptr; };

        /* Same request stock ldn_mitm makes: it keeps the Wi-Fi connection up
         * for a game that believes it is on local wireless. */
        Result rc = nifmCreateRequest(&m_request, true);
        if (R_FAILED(rc)) {
            LogFormat("nxmesh: nifmCreateRequest failed: %x", rc);
            return rc;
        }
        m_request_valid = true;
        auto req_guard = SCOPE_GUARD { nifmRequestCancel(&m_request); nifmRequestClose(&m_request); m_request_valid = false; };
        rc = nifmSetLocalNetworkMode(&m_request, true);
        if (R_FAILED(rc)) {
            LogFormat("nxmesh: nifmSetLocalNetworkMode failed: %x", rc);
            return rc;
        }
        rc = nifmRequestSubmitAndWait(&m_request);
        if (R_FAILED(rc)) {
            LogFormat("nxmesh: nifmRequestSubmitAndWait failed: %x", rc);
            return rc;
        }

        nxm_node_cfg cfg = NxMeshConfig::Get().node;
        cfg.local_ip = INADDR_LOOPBACK;
        cfg.log = NodeLog;
        cfg.on_event = NodeEvent;
        u32 ip = 0;
        if (R_SUCCEEDED(nifmGetCurrentIpAddress(&ip))) {
            cfg.lan_ip = ntohl(ip);
        }
        if (nxm_node_init(std::addressof(g_node), std::addressof(cfg)) != 0) {
            LogFormat("nxmesh: could not open the tunnel socket");
            return ResultDeviceNotAvailable;
        }
        LogFormat("nxmesh: tunnel on udp port %u, server %s:%u, lobby '%s'", g_node.tunnel_port, cfg.server_host, cfg.server_port, cfg.lobby);

        g_pump_stop = false;
        g_pending_update = false;
        g_pending_closed = -1;
        g_online_since_us = 0;
        g_last_offline = 0;
        g_last_closed = 0;
        g_session_start_us = nxm_now_us();
        g_sessions.fetch_add(1);
        rc = os::CreateThread(&g_pump_thread, PumpThread, nullptr, g_pump_stack, PumpStackSize, PumpPriority);
        if (R_FAILED(rc)) {
            LogFormat("nxmesh: failed to create the pump thread: %x", rc);
            nxm_node_fini(std::addressof(g_node));
            return rc;
        }
        os::SetThreadNamePointer(&g_pump_thread, "nxmesh::Pump");
        os::StartThread(&g_pump_thread);

        req_guard.Cancel();
        owner_guard.Cancel();
        m_event = lanEvent;
        m_initialized = true;
        this->disconnect_reason = DisconnectReason::None;
        g_active.store(std::addressof(g_node), std::memory_order_release);
        this->setState(CommState::Initialized);
        return 0;
    }

    Result WanDiscovery::finalize() {
        if (m_initialized) {
            g_active.store(nullptr, std::memory_order_release);
            while (g_node_users.load(std::memory_order_acquire) != 0) {
                os::SleepThread(TimeSpan::FromMilliSeconds(1));
            }
            nxm_node_leave(std::addressof(g_node));
            g_pump_stop = true;
            os::WaitThread(&g_pump_thread);
            os::DestroyThread(&g_pump_thread);
            nxm_node_fini(std::addressof(g_node));
            if (m_request_valid) {
                nifmRequestCancel(&m_request);
                nifmRequestClose(&m_request);
                m_request_valid = false;
            }
            m_initialized = false;
            g_owner = nullptr;
        }
        this->setState(CommState::None);
        return 0;
    }

    void WanDiscovery::leaveRoom() {
        if (m_initialized) {
            nxm_node_leave(std::addressof(g_node));
        }
    }

    Result WanDiscovery::scan(NetworkInfo *pOutNetwork, u16 *count, ScanFilter filter) {
        const int max = std::min<int>(*count, NXM_CLI_MAX_SCAN);
        *count = 0;
        if (!m_initialized || max <= 0) {
            return 0;
        }
        int found = 0;
        const int rc = nxm_node_scan(std::addressof(g_node), reinterpret_cast<const u8 *>(std::addressof(filter)),
                                     reinterpret_cast<u8 (*)[NXM_NETINFO_SIZE]>(pOutNetwork), max, std::addressof(found));
        if (rc != NXM_OK) {
            /* An unreachable server looks like an empty room list, exactly
             * as "nobody nearby" would on real local wireless. */
            LogFormat("nxmesh: scan failed (%d)", rc);
            return 0;
        }
        *count = static_cast<u16>(found);
        return 0;
    }

    Result WanDiscovery::setAdvertiseData(const u8 *data, uint16_t size) {
        if (size > AdvertiseDataSizeMax) {
            return MAKERESULT(ModuleID, 10);
        }
        bool live;
        u8 policy;
        {
            std::scoped_lock lk(m_lock);
            if (size > 0 && data != nullptr) {
                std::memcpy(m_adv_data, data, size);
            }
            m_adv_size = size;
            live = m_state == CommState::AccessPointCreated;
            policy = m_accept_policy;
        }
        if (live) {
            const int rc = nxm_node_update(std::addressof(g_node), policy, true, data, size);
            if (rc != NXM_OK) {
                LogFormat("nxmesh: advertise data update failed (%d)", rc);
            }
        }
        return 0;
    }

    Result WanDiscovery::setStationAcceptPolicy(u8 policy) {
        bool live;
        {
            std::scoped_lock lk(m_lock);
            m_accept_policy = policy;
            live = m_state == CommState::AccessPointCreated;
        }
        if (live) {
            const int rc = nxm_node_update(std::addressof(g_node), policy, false, nullptr, 0);
            if (rc != NXM_OK) {
                LogFormat("nxmesh: accept policy update failed (%d)", rc);
            }
        }
        return 0;
    }

    Result WanDiscovery::createNetwork(const SecurityConfig *securityConfig, const UserConfig *userConfig, const NetworkConfig *networkConfig) {
        if (this->getState() != CommState::AccessPoint) {
            return ResultInvalidState;
        }

        /* Built the way LANDiscovery builds it; the server then owns the node
         * table and hands every node its virtual address. */
        NetworkInfo info = {};
        info.common.channel = networkConfig->channel == 0 ? 6 : networkConfig->channel;
        info.common.linkLevel = 3;
        info.common.networkType = 2;
        info.common.ssid = LANDiscovery::FakeSsid;
        for (int i = 0; i < NodeCountMax; i++) {
            info.ldn.nodes[i].nodeId = i;
        }
        info.ldn.nodeCountMax = networkConfig->nodeCountMax;
        info.ldn.securityMode = securityConfig->securityMode;
        ams::os::GenerateRandomBytes(&info.networkId.sessionId, sizeof(SessionId));
        info.networkId.intentId = networkConfig->intentId;
        {
            std::scoped_lock lk(m_lock);
            info.ldn.stationAcceptPolicy = m_accept_policy;
            info.ldn.advertiseDataSize = m_adv_size;
            std::memcpy(info.ldn.advertiseData, m_adv_data, m_adv_size);
        }
        NodeInfo &node0 = info.ldn.nodes[0];
        node0.isConnected = 1;
        std::strncpy(node0.userName, userConfig->userName, UserNameBytesMax);
        node0.localCommunicationVersion = networkConfig->localCommunicationVersion;
        node0.ipv4Address = nxm_slot_ip(0);
        info.ldn.nodeCount = 1;

        const int rc = nxm_node_create(std::addressof(g_node), reinterpret_cast<const u8 *>(std::addressof(info)));
        if (rc != NXM_OK) {
            LogFormat("nxmesh: create room failed (%d)", rc);
            return ResultDeviceNotAvailable;
        }
        LogFormat("nxmesh: room created");

        this->disconnect_reason = DisconnectReason::None;
        {
            std::scoped_lock lk(m_lock);
            this->resetNodeChanges();
        }
        this->setState(CommState::AccessPointCreated);
        this->onRoomUpdated();
        return 0;
    }

    Result WanDiscovery::connect(const NetworkInfo *networkInfo, UserConfig *userConfig, u16 localCommunicationVersion) {
        if (this->getState() != CommState::Station) {
            return ResultInvalidState;
        }
        char name[UserNameBytesMax + 1] = {};
        std::strncpy(name, userConfig->userName, UserNameBytesMax);

        const int rc = nxm_node_join(std::addressof(g_node), reinterpret_cast<const u8 *>(std::addressof(networkInfo->networkId.sessionId)),
                                     localCommunicationVersion, name);
        if (rc != NXM_OK) {
            LogFormat("nxmesh: join failed (%d)", rc);
            switch (rc) {
                case NXM_E_NO_ROOM:
                    return ResultConnectNotFound;
                case NXM_E_FULL:
                case NXM_E_REJECTED:
                    this->disconnect_reason = DisconnectReason::Rejected;
                    return ResultConnectRejected;
                case NXM_E_TIMEOUT:
                case NXM_E_OFFLINE:
                    return ResultConnectTimeout;
                default:
                    return ResultConnectFailure;
            }
        }
        LogFormat("nxmesh: joined room");

        this->disconnect_reason = DisconnectReason::None;
        {
            std::scoped_lock lk(m_lock);
            this->resetNodeChanges();
        }
        this->setState(CommState::StationConnected);
        if (!nxm_node_room(std::addressof(g_node), nullptr, nullptr)) {
            /* The room closed between the join and the state change, and the
             * pump thread saw a state it had nothing to do for. */
            this->onRoomClosed(static_cast<int>(DisconnectReason::DestroyedBySystem));
            return ResultConnectFailure;
        }
        this->onRoomUpdated();
        return 0;
    }

    Result WanDiscovery::getNetworkInfo(NetworkInfo *pOutNetwork) {
        const CommState state = this->getState();
        if (state != CommState::AccessPointCreated && state != CommState::StationConnected) {
            return ResultInvalidState;
        }
        if (!nxm_node_room(std::addressof(g_node), reinterpret_cast<u8 *>(pOutNetwork), nullptr)) {
            return ResultInvalidState;
        }
        return 0;
    }

    Result WanDiscovery::getNetworkInfo(NetworkInfo *pOutNetwork, NodeLatestUpdate *pOutUpdates, int bufferCount) {
        if (bufferCount < 0 || bufferCount > NodeCountMax) {
            return MAKERESULT(ModuleID, 50);
        }
        R_TRY(this->getNetworkInfo(pOutNetwork));
        std::scoped_lock lk(m_lock);
        /* fold in anything the pump has not processed yet, so the node list
         * and the change flags the game sees always agree */
        this->trackNodeChanges(*pOutNetwork);
        for (int i = 0; i < bufferCount; i++) {
            pOutUpdates[i].stateChange = m_node_changes[i].stateChange;
            m_node_changes[i].stateChange = NodeStateChange_None;
        }
        return 0;
    }

    Result WanDiscovery::getIpv4Address(u32 *address, u32 *netmask) {
        int slot = 0;
        if (!m_initialized || !nxm_node_room(std::addressof(g_node), nullptr, std::addressof(slot))) {
            slot = 0;
        }
        *address = nxm_slot_ip(slot);
        *netmask = NXM_VNET_MASK;
        return 0;
    }

    Result WanDiscovery::destroyNetwork() {
        this->leaveRoom();
        this->setState(CommState::AccessPoint);
        return 0;
    }

    Result WanDiscovery::disconnect() {
        this->leaveRoom();
        this->setState(CommState::Station);
        return 0;
    }

    Result WanDiscovery::openAccessPoint() {
        this->disconnect_reason = DisconnectReason::None;
        if (this->getState() == CommState::None) {
            return ResultInvalidState;
        }
        this->leaveRoom();
        this->setState(CommState::AccessPoint);
        return 0;
    }

    Result WanDiscovery::closeAccessPoint() {
        if (this->getState() == CommState::None) {
            return ResultInvalidState;
        }
        this->leaveRoom();
        this->setState(CommState::Initialized);
        return 0;
    }

    Result WanDiscovery::openStation() {
        this->disconnect_reason = DisconnectReason::None;
        if (this->getState() == CommState::None) {
            return ResultInvalidState;
        }
        this->leaveRoom();
        this->setState(CommState::Station);
        return 0;
    }

    Result WanDiscovery::closeStation() {
        if (this->getState() == CommState::None) {
            return ResultInvalidState;
        }
        this->leaveRoom();
        this->setState(CommState::Initialized);
        return 0;
    }

    size_t FormatNodeStats(char *buf, size_t size) {
        NodeRef node;
        if (!node) {
            return util::TSNPrintf(buf, size, "node none (no internet-mode LDN session)\n");
        }
        nxm_stats st;
        nxm_node_stats(node.get(), std::addressof(st));
        size_t n = util::TSNPrintf(buf, size, "node conn %u in_room %d my_slot %d server_rtt_us %u\n",
                                   st.conn, st.in_room ? 1 : 0, st.my_slot, st.server_rtt_us);
        for (int i = 0; i < NXM_MAX_NODES && n < size; i++) {
            const auto &p = st.peers[i];
            if (!p.present) {
                continue;
            }
            n += util::TSNPrintf(buf + n, size - n,
                                 "peer %d path %s rtt_us %u loss_permille %u residual_permille %u peer_loss_permille %u redundancy %u "
                                 "tx %" PRIu64 " rx %" PRIu64 " recovered %" PRIu64 " relayed %" PRIu64 "\n",
                                 i, p.path == NXM_PATH_DIRECT ? (p.cand == NXM_CAND_LAN ? "direct-lan" : "direct") : (p.path == NXM_PATH_RELAY ? "relay" : "none"),
                                 p.rtt_us, p.loss_permille, p.residual_permille, p.peer_loss_permille, p.redundancy,
                                 p.tx_frames, p.rx_frames, p.rx_recovered, p.tx_relayed);
        }
        return std::min(n, size);
    }

    void FillNxMeshStatus(NxMeshStatus *out) {
        std::memset(out, 0, sizeof(*out));
        out->version = NXMESH_STATUS_VERSION;
        out->mode = NxMeshConfig::InternetEnabled() ? NXMESH_MODE_INTERNET : (NxMeshConfig::ObserveEnabled() ? NXMESH_MODE_OBSERVE : NXMESH_MODE_LAN);
        out->my_slot = -1;

        const nxm_node_cfg &cfg = NxMeshConfig::Get().node;
        util::Strlcpy(out->server, cfg.server_host, sizeof(out->server));
        util::Strlcpy(out->lobby, cfg.lobby, sizeof(out->lobby));
        out->server_port = cfg.server_port;
        out->sessions = g_sessions.load();
        out->last_offline = g_last_offline.load();
        out->last_closed = g_last_closed.load();

        NodeRef node;
        if (!node) {
            return;
        }
        nxm_stats st;
        nxm_node_stats(node.get(), std::addressof(st));
        const u64 now = nxm_now_us();

        out->active = 1;
        out->tunnel_port = node.get()->tunnel_port;
        out->session_secs = static_cast<u32>((now - g_session_start_us.load()) / 1'000'000ul);
        if (const u64 since = g_online_since_us.load(); since != 0 && st.conn == NXM_CONN_ONLINE) {
            out->online_secs = static_cast<u32>(std::max<u64>((now - since) / 1'000'000ul, 1));
        }
        out->conn = st.conn;
        out->in_room = st.in_room ? 1 : 0;
        out->orphaned = st.orphaned ? 1 : 0;
        out->my_slot = st.in_room ? static_cast<s8>(st.my_slot) : -1;
        out->server_rtt_us = st.server_rtt_us;
        out->public_ip = st.public_addr.ip;
        out->public_port = st.public_addr.port;
        static_assert(NXMESH_STATUS_MAX_PEERS == NXM_MAX_NODES);
        for (int i = 0; i < NXM_MAX_NODES; i++) {
            const auto &p = st.peers[i];
            auto &o = out->peers[i];
            if (!st.in_room || !p.present || i == st.my_slot) {
                continue;
            }
            o.present = 1;
            o.path = p.path;
            o.lan = (p.path == NXM_PATH_DIRECT && p.cand == NXM_CAND_LAN) ? 1 : 0;
            o.redundancy = p.redundancy;
            o.rtt_us = p.rtt_us;
            o.loss_permille = p.loss_permille;
            o.residual_permille = p.residual_permille;
            out->peer_count++;
        }
    }

}
