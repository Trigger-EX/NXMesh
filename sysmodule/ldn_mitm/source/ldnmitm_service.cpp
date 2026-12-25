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
 
#include <switch.h>
#include "debug.hpp"

#include "ldnmitm_service.hpp"
#include "ldn_icommunication.hpp"
#include "ldn_client_process_monitor.hpp"
#include "nxmesh_config.hpp"

namespace ams::mitm::ldn {

    using ObjectFactory = ams::sf::ObjectFactory<ams::sf::StdAllocationPolicy<std::allocator>>;

    LdnMitMService::LdnMitMService(std::shared_ptr<::Service> &&s, const sm::MitmProcessInfo &c) : sf::MitmServiceImplBase(std::forward<std::shared_ptr<::Service>>(s), c)
    {
        LogFormat("LdnMitMService created");
    }

    Result LdnMitMService::CreateUserLocalCommunicationService(sf::Out<sf::SharedPointer<ICommunicationInterface>> out) {
        LogFormat("CreateUserLocalCommunicationService: enabled %d", static_cast<u32>(LdnConfig::getEnabled()));

        if (LdnConfig::getEnabled() && NxMeshConfig::ObserveEnabled()) {
            /* Observe mode: open the console's real service for the game and
             * sit in front of it, recording every call. */
            ::Service real;
            const Result rc = serviceDispatch(m_forward_service.get(), 0,
                .out_num_objects = 1,
                .out_objects     = std::addressof(real),
            );
            trace::Record("CreateUserLocalCommunicationService", rc, m_client_info.process_id.value, m_client_info.program_id.value);
            R_TRY(rc);
            out.SetValue(sf::CreateSharedObjectEmplaced<ICommunicationInterface, ICommunicationService>(m_forward_service, real, m_client_info.process_id.value));
            return 0;
        }

        if (LdnConfig::getEnabled()) {
            trace::Record("CreateUserLocalCommunicationService", ResultSuccess(), m_client_info.process_id.value, m_client_info.program_id.value);
            out.SetValue(sf::CreateSharedObjectEmplaced<ICommunicationInterface, ICommunicationService>());
            return 0;
        }

        return sm::mitm::ResultShouldForwardToSession();
    }

    Result LdnMitMService::CreateClientProcessMonitor(sf::Out<sf::SharedPointer<IClientProcessMonitorInterface>> out) {
        LogFormat("CreateClientProcessMonitor called");

        if (NxMeshConfig::ObserveEnabled()) {
            /* The real service may rely on knowing its client. */
            trace::Record("CreateClientProcessMonitor", ResultSuccess(), 1);
            return sm::mitm::ResultShouldForwardToSession();
        }
        if (!LdnConfig::getEnabled()) {
            /* Switched off: the game talks to the real service, so it has to
             * register with that one, not with our stub. */
            trace::Record("CreateClientProcessMonitor", ResultSuccess(), 1);
            return sm::mitm::ResultShouldForwardToSession();
        }
        trace::Record("CreateClientProcessMonitor", ResultSuccess());

        // Our stub: required for firmware 18.0.0+ compatibility (Pokemon Legends Z-A)
        out.SetValue(sf::CreateSharedObjectEmplaced<IClientProcessMonitorInterface, IClientProcessMonitor>());
        return 0;
    }

    Result LdnMitMService::CreateLdnMitmConfigService(sf::Out<sf::SharedPointer<ILdnConfig>> out) {
        out.SetValue(sf::CreateSharedObjectEmplaced<ILdnConfig, LdnConfig>());
        return 0;
    }
}