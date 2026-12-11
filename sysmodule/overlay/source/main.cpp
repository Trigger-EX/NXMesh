#define TESLA_INIT_IMPL // If you have more than one file using the tesla header, only define this in the main one
#include <tesla.hpp>    // The Tesla Header
#include "ldn.h"
#include <cstdio>

enum class State {
    Uninit,
    Error,
    Loaded,
};

Service g_ldnSrv;
LdnMitmConfigService g_ldnConfig;
State g_state;
char g_version[32];

class EnabledToggleListItem : public tsl::elm::ToggleListItem {
public:
    EnabledToggleListItem() : ToggleListItem("Enabled", false) {
        u32 enabled;
        Result rc;

        rc = ldnMitmGetEnabled(&g_ldnConfig, &enabled);
        if (R_FAILED(rc)) {
            g_state = State::Error;
        }

        this->setState(enabled);

        this->setStateChangedListener([](bool enabled) {
            Result rc = ldnMitmSetEnabled(&g_ldnConfig, enabled);
            if (R_FAILED(rc)) {
                g_state = State::Error;
            }
        });
    }
};

class LoggingToggleListItem : public tsl::elm::ToggleListItem {
public:
    LoggingToggleListItem() : ToggleListItem("Logging", false) {
        u32 enabled;
        Result rc;

        rc = ldnMitmGetLogging(&g_ldnConfig, &enabled);
        if (R_FAILED(rc)) {
            g_state = State::Error;
        }

        this->setState(enabled);

        this->setStateChangedListener([](bool enabled) {
            Result rc = ldnMitmSetLogging(&g_ldnConfig, enabled);
            if (R_FAILED(rc)) {
                g_state = State::Error;
            }
        });
    }
};

/* ---- nxmesh status page ---------------------------------------------- */

namespace {

    constexpr tsl::Color ColGreen  = { 0x4, 0xE, 0x6, 0xF };
    constexpr tsl::Color ColYellow = { 0xF, 0xC, 0x3, 0xF };
    constexpr tsl::Color ColRed    = { 0xF, 0x5, 0x5, 0xF };
    constexpr tsl::Color ColBlue   = { 0x5, 0xB, 0xF, 0xF };
    constexpr tsl::Color ColGrey   = { 0xA, 0xA, 0xA, 0xF };
    constexpr tsl::Color ColWhite  = { 0xF, 0xF, 0xF, 0xF };

    constexpr u16 StatusHeight = 150 + 28 * (NXMESH_STATUS_MAX_PEERS - 1);
    constexpr u32 RefreshFrames = 30; /* ~0.5 s */

    NxMeshStatus g_status;
    Result g_status_rc = 1;
    u32 g_frames = 0;

    void RefreshStatus() {
        if (g_state != State::Loaded) {
            return;
        }
        g_status_rc = ldnMitmGetNxMeshStatus(&g_ldnConfig, &g_status);
    }

    struct Headline {
        tsl::Color color;
        char title[64];
        char detail[96];
    };

    const char *CloseReason(u32 r) {
        switch (r) {
            case 1: return "left";
            case 2: return "closed by system";
            case 3: return "host closed it";
            case 4: return "server closed it";
            case 5: return "rejected";
            case 6: return "connection lost";
            default: return "closed";
        }
    }

    void Ms(char *buf, size_t size, u32 us) {
        if (us == 0) {
            snprintf(buf, size, "-- ms");
        } else {
            snprintf(buf, size, "%u ms", (us + 500) / 1000);
        }
    }

    Headline MakeHeadline() {
        Headline h = { ColGrey, "", "" };
        const NxMeshStatus &st = g_status;
        if (g_state != State::Loaded) {
            h.color = ColRed;
            snprintf(h.title, sizeof(h.title), "Not running");
            snprintf(h.detail, sizeof(h.detail), "The nxmesh sysmodule is not loaded.");
            return h;
        }
        if (R_FAILED(g_status_rc)) {
            h.color = ColYellow;
            snprintf(h.title, sizeof(h.title), "Running (old version)");
            snprintf(h.detail, sizeof(h.detail), "Update exefs.nsp to see live status.");
            return h;
        }
        if (!st.enabled) {
            snprintf(h.title, sizeof(h.title), "Off");
            snprintf(h.detail, sizeof(h.detail), "Turn on Enabled below.");
            return h;
        }
        if (st.mode == NXMESH_MODE_LAN) {
            h.color = ColBlue;
            snprintf(h.title, sizeof(h.title), "LAN play mode");
            snprintf(h.detail, sizeof(h.detail), "Internet play off (see config.ini).");
            return h;
        }
        if (st.mode == NXMESH_MODE_OBSERVE) {
            h.color = ColBlue;
            snprintf(h.title, sizeof(h.title), "Observe mode");
            snprintf(h.detail, sizeof(h.detail), "Real local wireless, calls recorded.");
            return h;
        }
        if (!st.active) {
            h.color = ColWhite;
            snprintf(h.title, sizeof(h.title), "Ready");
            if (st.sessions == 0) {
                snprintf(h.detail, sizeof(h.detail), "Starts when a game uses local wireless.");
            } else if (st.last_offline != 0) {
                snprintf(h.detail, sizeof(h.detail), "Last session lost the server.");
            } else {
                snprintf(h.detail, sizeof(h.detail), "Idle until a game uses local wireless.");
            }
            return h;
        }
        char rtt[16];
        Ms(rtt, sizeof(rtt), st.server_rtt_us);
        switch (st.conn) {
            case NXMESH_CONN_VERSION_MISMATCH:
                h.color = ColRed;
                snprintf(h.title, sizeof(h.title), "Server version mismatch");
                snprintf(h.detail, sizeof(h.detail), "Update the server or the console.");
                return h;
            case NXMESH_CONN_ONLINE:
                break;
            default:
                h.color = st.in_room ? ColYellow : (st.last_offline ? ColRed : ColYellow);
                if (st.in_room) {
                    snprintf(h.title, sizeof(h.title), "In room, no server");
                    snprintf(h.detail, sizeof(h.detail), "Peers linked, reconnecting to server");
                } else if (st.last_offline || st.session_secs >= 5) {
                    snprintf(h.title, sizeof(h.title), "Server unreachable");
                    snprintf(h.detail, sizeof(h.detail), "Retrying %.24s:%u", st.server, st.server_port);
                } else {
                    snprintf(h.title, sizeof(h.title), "Connecting...");
                    snprintf(h.detail, sizeof(h.detail), "Reaching %.24s:%u", st.server, st.server_port);
                }
                return h;
        }
        if (!st.in_room) {
            h.color = ColGreen;
            snprintf(h.title, sizeof(h.title), "Online");
            if (st.last_closed != 0) {
                snprintf(h.detail, sizeof(h.detail), "Server %s. Last room: %s.", rtt, CloseReason(st.last_closed - 1));
            } else {
                snprintf(h.detail, sizeof(h.detail), "Server %s. No room yet.", rtt);
            }
            return h;
        }
        h.color = st.orphaned ? ColYellow : ColGreen;
        snprintf(h.title, sizeof(h.title), "In room: %u player%s", st.peer_count + 1u, st.peer_count == 0 ? "" : "s");
        snprintf(h.detail, sizeof(h.detail), "%s (P%d). Server %s%s.", st.my_slot == 0 ? "Host" : "Guest", st.my_slot + 1, rtt,
                 st.orphaned ? ", room lost" : "");
        return h;
    }

    void DrawStatus(tsl::gfx::Renderer *r, s32 x, s32 y, s32 w, s32 h) {
        const Headline hl = MakeHeadline();
        const NxMeshStatus &st = g_status;
        auto a = [](tsl::Color c) { return tsl::gfx::Renderer::a(c); };

        r->drawCircle(x + 14, y + 26, 10, true, a(hl.color));
        const s32 mw = w - 8;
        r->drawString(hl.title, false, x + 36, y + 36, 28, a(hl.color), mw - 32);
        r->drawString(hl.detail, false, x + 4, y + 66, 17, a(ColGrey), mw);

        if (g_state != State::Loaded || R_FAILED(g_status_rc) || st.mode != NXMESH_MODE_INTERNET) {
            return;
        }

        char line[96];
        snprintf(line, sizeof(line), "Server  %.48s:%u", st.server[0] ? st.server : "(not set)", st.server_port);
        r->drawString(line, false, x + 4, y + 92, 17, a(ColGrey), mw);
        snprintf(line, sizeof(line), "Lobby   %.31s", st.lobby[0] ? st.lobby : "(not set)");
        r->drawString(line, false, x + 4, y + 114, 17, a(ColGrey), mw);

        if (!st.active || !st.in_room) {
            return;
        }
        if (st.peer_count == 0) {
            r->drawString("Waiting for players to join...", false, x + 4, y + 150, 20, a(ColWhite), mw);
            return;
        }
        s32 ly = y + 150;
        for (int i = 0; i < NXMESH_STATUS_MAX_PEERS; i++) {
            const NxMeshPeerStatus &p = st.peers[i];
            if (!p.present) {
                continue;
            }
            const char *path;
            tsl::Color c = ColGreen;
            switch (p.path) {
                case NXMESH_PATH_DIRECT: path = p.lan ? "Direct (LAN)" : "Direct"; break;
                case NXMESH_PATH_RELAY:  path = "Relay"; c = ColYellow; break;
                default:                 path = "No path"; c = ColRed; break;
            }
            char rtt[16];
            Ms(rtt, sizeof(rtt), p.rtt_us);
            snprintf(line, sizeof(line), "P%d", i + 1);
            r->drawString(line, false, x + 4, ly, 20, a(ColWhite));
            r->drawString(path, false, x + 50, ly, 20, a(c));
            r->drawString(rtt, false, x + 180, ly, 20, a(ColWhite));
            if (p.residual_permille >= 10 || p.loss_permille >= 10) {
                snprintf(line, sizeof(line), "loss %u.%u%%", p.residual_permille / 10, p.residual_permille % 10);
                r->drawString(line, false, x + 255, ly, 17, a(p.residual_permille >= 20 ? ColRed : ColYellow), x + w - (x + 255));
            }
            ly += 28;
        }
    }

}

class MainGui : public tsl::Gui {
public:
    MainGui() { }

    virtual tsl::elm::Element* createUI() override {
        auto frame = new tsl::elm::OverlayFrame("nxmesh", g_version);

        auto list = new tsl::elm::List();

        RefreshStatus();
        list->addItem(new tsl::elm::CustomDrawer(DrawStatus), StatusHeight);

        if (g_state == State::Loaded) {
            list->addItem(new tsl::elm::CategoryHeader("Settings"));
            list->addItem(new EnabledToggleListItem());
            list->addItem(new LoggingToggleListItem());
        }

        frame->setContent(list);

        return frame;
    }

    // Called once every frame to update values
    virtual void update() override {
        if (++g_frames >= RefreshFrames) {
            g_frames = 0;
            RefreshStatus();
        }
    }

    // Called once every frame to handle inputs not handled by other UI elements
    virtual bool handleInput(u64 keysDown, u64 keysHeld, const HidTouchState &touchPos, HidAnalogStickState joyStickPosLeft, HidAnalogStickState joyStickPosRight) {
        return false;
    }
};

class Overlay : public tsl::Overlay {
public:
    virtual void initServices() override {
        g_state = State::Uninit;
        tsl::hlp::doWithSmSession([&] {
            Result rc;

            rc = smGetService(&g_ldnSrv, "ldn:u");
            if (R_FAILED(rc)) {
                g_state = State::Error;
                return;
            }

            rc = ldnMitmGetConfigFromService(&g_ldnSrv, &g_ldnConfig);
            if (R_FAILED(rc)) {
                g_state = State::Error;
                return;
            }

            rc = ldnMitmGetVersion(&g_ldnConfig, g_version);
            if (R_FAILED(rc)) {
                strcpy(g_version, "Error");
            }

            g_state = State::Loaded;
        });

    }
    virtual void exitServices() override {
        serviceClose(&g_ldnConfig.s);
        serviceClose(&g_ldnSrv);
    }

    virtual void onShow() override {}    // Called before overlay wants to change from invisible to visible state
    virtual void onHide() override {}    // Called before overlay wants to change from visible to invisible state

    virtual std::unique_ptr<tsl::Gui> loadInitialGui() override {
        return initially<MainGui>();  // Initial Gui to load. It's possible to pass arguments to it's constructor like this
    }
};

int main(int argc, char **argv) {
    return tsl::loop<Overlay>(argc, argv);
}
