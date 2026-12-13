/*
 * Remote admin on the console (core/include/nxm/admin.h): with
 * remote_admin = yes in config.ini, a background thread keeps a link to the
 * room server from boot, so its operator can pull logs and push updates with
 * nobody at the console.
 */
#pragma once
#include <stratosphere.hpp>

namespace ams::mitm::ldn::admin {

    /* First thing at boot: finish or undo an interrupted update, roll back an
     * update that keeps failing (and restart the console). */
    void BootCheck();
    /* Start the link thread if the config asks for it. */
    void Start();

}
