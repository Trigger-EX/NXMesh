/*
 * Copyright (c) 2018 Atmosphère-NX
 *
 * This program is free software; you can redistribute it and/or modify it
 * under the terms and conditions of the GNU General Public License,
 * version 2, as published by the Free Software Foundation.
 *
 * This program is distributed in the hope it will be useful, but WITHOUT
 * ANY WARRANTY; without even the implied warranty of MERCHANTABILITY or
 * FITNESS FOR A PARTICULAR PURPOSE.  See the GNU General Public License for
 * more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program.  If not, see <http://www.gnu.org/licenses/>.
 */
 
#pragma once
#include <switch.h>
#include <stratosphere.hpp>
#include "debug.hpp"
#include "lan_discovery.hpp"
#include "ldn_backend.hpp"
#include "ldn_types.hpp"
#include "ipinfo.hpp"
#include "interfaces/icommunication.hpp"
#include "ldn_trace.hpp"

namespace ams::mitm::ldn {
    /*
     * The game's IUserLocalCommunicationService. Normally answered by a
     * backend (LAN or nxmesh). In observe mode it is a recording proxy in
     * front of the console's real service instead: every call goes to the
     * real radio stack unchanged. Either way, with trace = yes every call is
     * recorded (ldn_trace.hpp).
     */
    class ICommunicationService {
        private:
            std::unique_ptr<ILdnBackend> backend;
            os::SystemEvent *state_event;
            u64 error_state;

            /* Observe mode only. */
            std::shared_ptr<::Service> forward_owner;
            ::Service real = {};
            bool has_real = false;
            u64 client_pid = 0;

            trace::Dedup dedup;
        public:
            ICommunicationService();
            /* Observe mode: `real_session` is the console's own service object,
             * obtained from `forward` (which must outlive it). */
            ICommunicationService(std::shared_ptr<::Service> forward, const ::Service &real_session, u64 pid);
            ~ICommunicationService();
        private:
            void onEventFired();
            Result ForwardInitialize(u32 cmd, u64 unk);
            Result ForwardNoArgs(u32 cmd);
        // private:
        public:
            Result Initialize(const sf::ClientProcessId &client_process_id);
            Result Finalize();
            Result GetState(sf::Out<u32> state);
            Result GetNetworkInfo(sf::Out<NetworkInfo> buffer);
            Result GetIpv4Address(sf::Out<u32> address, sf::Out<u32> mask);
            Result GetDisconnectReason(sf::Out<u32> reason);
            Result GetSecurityParameter(sf::Out<SecurityParameter> out);
            Result GetNetworkConfig(sf::Out<NetworkConfig> out);
            Result OpenAccessPoint();
            Result CloseAccessPoint();
            Result DestroyNetwork();
            Result CreateNetwork(CreateNetworkConfig data);
            Result OpenStation();
            Result CloseStation();
            Result Disconnect();
            Result SetAdvertiseData(sf::InAutoSelectBuffer data);
            Result AttachStateChangeEvent(sf::Out<sf::CopyHandle> handle);
            Result Scan(sf::Out<u32> count, sf::OutAutoSelectArray<NetworkInfo> buffer, u16 channel, ScanFilter filter);
            Result Connect(ConnectNetworkData dat, const NetworkInfo &data);
            Result GetNetworkInfoLatestUpdate(sf::Out<NetworkInfo> buffer, sf::OutArray<NodeLatestUpdate> pUpdates);
            Result SetWirelessControllerRestriction(u32 restriction);
            Result Reject(u32 address);
            Result AddAcceptFilterEntry(MacAddress mac);
            Result ClearAcceptFilter();
            Result SetStationAcceptPolicy(u8 policy);
            Result InitializeSystem2(u64 unk, const sf::ClientProcessId &client_process_id);

            /*nyi: system-only calls, not used by games ----------------------------------*/
            Result ScanPrivate();
            Result CreateNetworkPrivate();
            Result ConnectPrivate();
            /*-------------------------------------------------------------------------------*/
    };
    static_assert(ams::mitm::ldn::IsICommunicationInterface<ICommunicationService>);
}
