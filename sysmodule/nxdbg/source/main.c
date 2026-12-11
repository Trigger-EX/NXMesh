/*
 * nxdbg: a USB debug bridge so a PC (and an agent driving it) can operate the
 * console while nxmesh is being brought up: press buttons on a virtual Pro
 * Controller, take screenshots, and read and write files on the SD card
 * (nxmesh's log, trace and config). See proto.h for the wire format and
 * tools/nxdbg for the PC side.
 *
 * It is a plain libnx sysmodule with no game-specific code, and it does not
 * touch the memory of the running game.
 */
#include <dirent.h>
#include <errno.h>
#include <malloc.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#include <switch.h>

#include "proto.h"

/* ------------------------------------------------------------------------ */
/* process setup                                                             */

u32 __nx_applet_type = AppletType_None;
u32 __nx_fs_num_sessions = 1;

#define INNER_HEAP_SIZE 0x100000
#define SCREENSHOT_BUF_SIZE 0x80000
#define IO_CHUNK 0x10000
#define MAX_FILE_READ (16u << 20)
#define MAX_REQUEST NXDBG_MAX_REQUEST
#define MAX_SEQUENCE_MS (120u * 1000u)

void __libnx_initheap(void) {
    static u8 inner_heap[INNER_HEAP_SIZE];
    extern void *fake_heap_start;
    extern void *fake_heap_end;
    fake_heap_start = inner_heap;
    fake_heap_end = inner_heap + sizeof(inner_heap);
}

static char g_firmware[0x20];

void __appInit(void) {
    Result rc = smInitialize();
    if (R_FAILED(rc)) {
        diagAbortWithResult(MAKERESULT(Module_Libnx, LibnxError_InitFail_SM));
    }
    /* hiddbg picks its struct layouts from the HOS version. */
    if (R_SUCCEEDED(setsysInitialize())) {
        SetSysFirmwareVersion fw;
        if (R_SUCCEEDED(setsysGetFirmwareVersion(&fw))) {
            hosversionSet(MAKEHOSVERSION(fw.major, fw.minor, fw.micro));
            snprintf(g_firmware, sizeof(g_firmware), "%u.%u.%u", fw.major, fw.minor, fw.micro);
        }
        setsysExit();
    }
    rc = fsInitialize();
    if (R_FAILED(rc)) {
        diagAbortWithResult(MAKERESULT(Module_Libnx, LibnxError_InitFail_FS));
    }
    fsdevMountSdmc();
}

void __appExit(void) {
    fsdevUnmountAll();
    fsExit();
    smExit();
}

/* ------------------------------------------------------------------------ */
/* USB framing                                                               */

static bool usb_read_exact(void *buf, size_t size) {
    u8 *p = buf;
    while (size) {
        size_t got = usbCommsRead(p, size);
        if (got == 0) {
            return false;
        }
        p += got;
        size -= got;
    }
    return true;
}

static bool usb_write_all(const void *buf, size_t size) {
    const u8 *p = buf;
    while (size) {
        size_t put = usbCommsWrite(p, size);
        if (put == 0) {
            return false;
        }
        p += put;
        size -= put;
    }
    return true;
}

static const nxdbg_header *g_req; /* request being answered */

static bool send_header(Result result, u32 len) {
    nxdbg_header h = {
        .magic = NXDBG_MAGIC_RESP,
        .cmd = g_req->cmd,
        .flags = 0,
        .seq = g_req->seq,
        .result = result,
        .len = len,
    };
    return usb_write_all(&h, sizeof(h));
}

static bool reply(Result result, const void *data, u32 len) {
    if (R_FAILED(result)) {
        len = 0;
    }
    if (!send_header(result, len)) {
        return false;
    }
    return len == 0 || usb_write_all(data, len);
}

/* Read and drop a payload we will not process, to stay in step. */
static bool usb_discard(u32 len) {
    static u8 sink[0x1000];
    while (len) {
        u32 n = len < sizeof(sink) ? len : sizeof(sink);
        if (!usb_read_exact(sink, n)) {
            return false;
        }
        len -= n;
    }
    return true;
}

/* ------------------------------------------------------------------------ */
/* helpers                                                                   */

/* Copies a payload path into a C string; only the SD card is reachable. */
static bool take_path(char *out, size_t out_size, const u8 *p, size_t len) {
    if (len == 0 || len >= out_size || memchr(p, 0, len) != NULL) {
        return false;
    }
    memcpy(out, p, len);
    out[len] = 0;
    return strncmp(out, "sdmc:/", 6) == 0;
}

static Result errno_result(void) {
    return errno == ENOENT ? NXDBG_ERR_NOT_FOUND : NXDBG_ERR_IO;
}

/* ------------------------------------------------------------------------ */
/* virtual controller                                                        */

static bool g_hiddbg_ready;
static HiddbgHdlsSessionId g_hdls_session;
static void *g_hdls_workmem;
static HiddbgHdlsHandle g_pad;
static bool g_pad_attached;

static Result pad_attach(void) {
    if (g_pad_attached) {
        return 0;
    }
    if (!g_hiddbg_ready) {
        Result rc = hiddbgInitialize();
        if (R_FAILED(rc)) {
            return rc;
        }
        g_hdls_workmem = aligned_alloc(0x1000, 0x1000);
        if (!g_hdls_workmem) {
            hiddbgExit();
            return MAKERESULT(Module_Libnx, LibnxError_OutOfMemory);
        }
        rc = hiddbgAttachHdlsWorkBuffer(&g_hdls_session, g_hdls_workmem, 0x1000);
        if (R_FAILED(rc)) {
            free(g_hdls_workmem);
            g_hdls_workmem = NULL;
            hiddbgExit();
            return rc;
        }
        g_hiddbg_ready = true;
    }
    HiddbgHdlsDeviceInfo info = {0};
    info.deviceType = HidDeviceType_FullKey3; /* Pro Controller */
    info.npadInterfaceType = HidNpadInterfaceType_USB;
    info.singleColorBody = RGBA8_MAXALPHA(0x30, 0x30, 0x30);
    info.singleColorButtons = RGBA8_MAXALPHA(0xE0, 0xE0, 0xE0);
    info.colorLeftGrip = RGBA8_MAXALPHA(0x00, 0x90, 0xD0);
    info.colorRightGrip = RGBA8_MAXALPHA(0x00, 0x90, 0xD0);
    Result rc = hiddbgAttachHdlsVirtualDevice(&g_pad, &info);
    if (R_SUCCEEDED(rc)) {
        g_pad_attached = true;
    }
    return rc;
}

static void pad_detach(void) {
    if (g_pad_attached) {
        hiddbgDetachHdlsVirtualDevice(g_pad);
        g_pad_attached = false;
    }
}

static int32_t clamp_axis(int32_t v) {
    return v > JOYSTICK_MAX ? JOYSTICK_MAX : v < JOYSTICK_MIN ? JOYSTICK_MIN : v;
}

static Result pad_set(const nxdbg_pad_state *s) {
    Result rc = pad_attach();
    if (R_FAILED(rc)) {
        return rc;
    }
    HiddbgHdlsState st = {0};
    st.battery_level = 4;
    st.buttons = s->buttons;
    st.analog_stick_l.x = clamp_axis(s->lx);
    st.analog_stick_l.y = clamp_axis(s->ly);
    st.analog_stick_r.x = clamp_axis(s->rx);
    st.analog_stick_r.y = clamp_axis(s->ry);
    return hiddbgSetHdlsState(g_pad, &st);
}

/* ------------------------------------------------------------------------ */
/* commands                                                                  */

static bool cmd_info(void) {
    char ams[0x20] = "unknown";
    if (R_SUCCEEDED(splInitialize())) {
        u64 v = 0;
        /* Atmosphère exposes its own version as config item 65000. */
        if (R_SUCCEEDED(splGetConfig((SplConfigItem)65000, &v))) {
            snprintf(ams, sizeof(ams), "%u.%u.%u", (unsigned)((v >> 56) & 0xFF), (unsigned)((v >> 48) & 0xFF),
                     (unsigned)((v >> 40) & 0xFF));
        }
        splExit();
    }

    u64 pid = 0, program_id = 0;
    bool app_running = false;
    if (R_SUCCEEDED(pmdmntInitialize())) {
        app_running = R_SUCCEEDED(pmdmntGetApplicationProcessId(&pid));
        pmdmntExit();
    }
    if (app_running && R_SUCCEEDED(pminfoInitialize())) {
        if (R_FAILED(pminfoGetProgramId(&program_id, pid))) {
            program_id = 0;
        }
        pminfoExit();
    }

    char json[512];
    int n = snprintf(json, sizeof(json),
                     "{\"nxdbg\": %d, \"firmware\": \"%s\", \"atmosphere\": \"%s\", "
                     "\"application_running\": %s, \"application_pid\": %llu, "
                     "\"application_program_id\": \"%016llX\", \"pad_attached\": %s}",
                     NXDBG_VERSION, g_firmware[0] ? g_firmware : "unknown", ams, app_running ? "true" : "false",
                     (unsigned long long)pid, (unsigned long long)program_id, g_pad_attached ? "true" : "false");
    return reply(0, json, (u32)n);
}

static bool cmd_pad_sequence(const u8 *p, u32 len) {
    u32 count;
    if (len < 4) {
        return reply(NXDBG_ERR_BAD_PAYLOAD, NULL, 0);
    }
    memcpy(&count, p, 4);
    if (count == 0 || (u64)len != 4 + (u64)count * sizeof(nxdbg_pad_step)) {
        return reply(NXDBG_ERR_BAD_PAYLOAD, NULL, 0);
    }
    u64 total_ms = 0;
    for (u32 i = 0; i < count; i++) {
        nxdbg_pad_step step;
        memcpy(&step, p + 4 + i * sizeof(step), sizeof(step));
        total_ms += step.duration_ms;
    }
    if (total_ms > MAX_SEQUENCE_MS) {
        return reply(NXDBG_ERR_TOO_LARGE, NULL, 0);
    }

    Result rc = 0;
    for (u32 i = 0; i < count && R_SUCCEEDED(rc); i++) {
        nxdbg_pad_step step;
        memcpy(&step, p + 4 + i * sizeof(step), sizeof(step));
        rc = pad_set(&step.state);
        if (R_SUCCEEDED(rc)) {
            svcSleepThread((s64)step.duration_ms * 1000000LL);
        }
    }
    const nxdbg_pad_state neutral = {0};
    if (g_pad_attached) {
        Result rc2 = pad_set(&neutral);
        if (R_SUCCEEDED(rc)) {
            rc = rc2;
        }
    }
    return reply(rc, NULL, 0);
}

static bool cmd_screenshot(void) {
    static bool caps_ready;
    if (!caps_ready) {
        Result rc = capsscInitialize();
        if (R_FAILED(rc)) {
            return reply(rc, NULL, 0);
        }
        caps_ready = true;
    }
    void *buf = aligned_alloc(0x1000, SCREENSHOT_BUF_SIZE);
    if (!buf) {
        return reply(MAKERESULT(Module_Libnx, LibnxError_OutOfMemory), NULL, 0);
    }
    u64 size = 0;
    Result rc = capsscCaptureJpegScreenShot(&size, buf, SCREENSHOT_BUF_SIZE, ViLayerStack_Screenshot, 2000000000LL);
    if (R_SUCCEEDED(rc) && size > SCREENSHOT_BUF_SIZE) {
        rc = NXDBG_ERR_TOO_LARGE;
    }
    bool ok = reply(rc, buf, (u32)size);
    free(buf);
    return ok;
}

static bool cmd_file_list(const u8 *p, u32 len) {
    char path[FS_MAX_PATH];
    if (!take_path(path, sizeof(path), p, len)) {
        return reply(NXDBG_ERR_BAD_PATH, NULL, 0);
    }
    DIR *d = opendir(path);
    if (!d) {
        return reply(errno_result(), NULL, 0);
    }
    size_t cap = 0x2000, used = 0;
    char *out = malloc(cap);
    struct dirent *e;
    while (out && (e = readdir(d)) != NULL) {
        char line[FS_MAX_PATH + 32];
        int n;
        if (e->d_type == DT_DIR) {
            n = snprintf(line, sizeof(line), "d %s\n", e->d_name);
        } else {
            char full[FS_MAX_PATH * 2];
            struct stat st;
            snprintf(full, sizeof(full), "%s%s%s", path, path[strlen(path) - 1] == '/' ? "" : "/", e->d_name);
            long long size = stat(full, &st) == 0 ? (long long)st.st_size : -1;
            n = snprintf(line, sizeof(line), "f %lld %s\n", size, e->d_name);
        }
        if (n <= 0) {
            continue;
        }
        if (used + (size_t)n > cap) {
            if (cap >= MAX_REQUEST) {
                break; /* truncated listing; enough for a human or an agent */
            }
            char *bigger = realloc(out, cap * 2);
            if (!bigger) {
                break;
            }
            out = bigger;
            cap *= 2;
        }
        memcpy(out + used, line, (size_t)n);
        used += (size_t)n;
    }
    closedir(d);
    if (!out) {
        return reply(MAKERESULT(Module_Libnx, LibnxError_OutOfMemory), NULL, 0);
    }
    bool ok = reply(0, out, (u32)used);
    free(out);
    return ok;
}

static bool cmd_file_read(const u8 *p, u32 len) {
    u64 offset;
    u32 max_size;
    char path[FS_MAX_PATH];
    if (len < 12) {
        return reply(NXDBG_ERR_BAD_PAYLOAD, NULL, 0);
    }
    memcpy(&offset, p, 8);
    memcpy(&max_size, p + 8, 4);
    if (!take_path(path, sizeof(path), p + 12, len - 12)) {
        return reply(NXDBG_ERR_BAD_PATH, NULL, 0);
    }
    if (max_size > MAX_FILE_READ) {
        max_size = MAX_FILE_READ;
    }
    FILE *f = fopen(path, "rb");
    if (!f) {
        return reply(errno_result(), NULL, 0);
    }
    struct stat st;
    if (fstat(fileno(f), &st) != 0 || fseeko(f, (off_t)offset, SEEK_SET) != 0) {
        fclose(f);
        return reply(NXDBG_ERR_IO, NULL, 0);
    }
    u64 avail = (u64)st.st_size > offset ? (u64)st.st_size - offset : 0;
    u32 total = avail < max_size ? (u32)avail : max_size;

    /* Stream it: the header promises `total` bytes, so a short read is padded. */
    u8 *chunk = malloc(IO_CHUNK);
    if (!chunk) {
        fclose(f);
        return reply(MAKERESULT(Module_Libnx, LibnxError_OutOfMemory), NULL, 0);
    }
    bool ok = send_header(0, total);
    u32 left = total;
    while (ok && left) {
        u32 n = left < IO_CHUNK ? left : IO_CHUNK;
        size_t got = fread(chunk, 1, n, f);
        if (got < n) {
            memset(chunk + got, 0, n - got);
        }
        ok = usb_write_all(chunk, n);
        left -= n;
    }
    free(chunk);
    fclose(f);
    return ok;
}

static bool cmd_file_stat(const u8 *p, u32 len) {
    char path[FS_MAX_PATH];
    if (!take_path(path, sizeof(path), p, len)) {
        return reply(NXDBG_ERR_BAD_PATH, NULL, 0);
    }
    struct stat st;
    if (stat(path, &st) != 0) {
        return reply(errno_result(), NULL, 0);
    }
    u64 size = S_ISDIR(st.st_mode) ? UINT64_MAX : (u64)st.st_size;
    return reply(0, &size, sizeof(size));
}

static bool cmd_file_write(const u8 *p, u32 len) {
    u16 path_len;
    char path[FS_MAX_PATH];
    if (len < 4) {
        return reply(NXDBG_ERR_BAD_PAYLOAD, NULL, 0);
    }
    memcpy(&path_len, p + 2, 2);
    if (4u + path_len > len || !take_path(path, sizeof(path), p + 4, path_len)) {
        return reply(NXDBG_ERR_BAD_PATH, NULL, 0);
    }
    FILE *f = fopen(path, p[0] ? "ab" : "wb");
    if (!f) {
        return reply(errno_result(), NULL, 0);
    }
    size_t data_len = len - 4u - path_len;
    size_t put = data_len ? fwrite(p + 4 + path_len, 1, data_len, f) : 0;
    int closed = fclose(f);
    return reply(put == data_len && closed == 0 ? 0 : NXDBG_ERR_IO, NULL, 0);
}

static bool cmd_path_op(const u8 *p, u32 len, bool mkdir_op) {
    char path[FS_MAX_PATH];
    if (!take_path(path, sizeof(path), p, len)) {
        return reply(NXDBG_ERR_BAD_PATH, NULL, 0);
    }
    int r;
    if (mkdir_op) {
        r = mkdir(path, 0777);
        if (r != 0 && errno == EEXIST) {
            r = 0;
        }
    } else {
        r = remove(path);
    }
    return reply(r == 0 ? 0 : errno_result(), NULL, 0);
}

static bool cmd_reboot(void) {
    Result rc = bpcInitialize();
    if (R_FAILED(rc)) {
        return reply(rc, NULL, 0);
    }
    reply(0, NULL, 0);
    svcSleepThread(200000000LL); /* let the response leave */
    bpcRebootSystem();
    bpcExit();
    return true;
}

static nxdbg_ldn_monitor g_ldn_monitor;

static bool cmd_ldn_monitor(void) {
    _Static_assert(sizeof(LdnNetworkInfo) == sizeof(g_ldn_monitor.network_info), "LdnNetworkInfo size");
    nxdbg_ldn_monitor *m = &g_ldn_monitor;
    memset(m, 0, sizeof(*m));
    Result rc = ldnmInitialize();
    if (R_FAILED(rc)) {
        return reply(rc, NULL, 0);
    }
    LdnState state = LdnState_None;
    m->state_result = ldnmGetState(&state);
    m->state = R_SUCCEEDED(m->state_result) ? (u32)state : 0;
    LdnIpv4Address addr = {0};
    LdnSubnetMask mask = {0};
    m->ipv4_result = ldnmGetIpv4Address(&addr, &mask);
    if (R_SUCCEEDED(m->ipv4_result)) {
        m->ipv4 = addr.addr;
        m->netmask = mask.mask;
    }
    m->info_result = ldnmGetNetworkInfo((LdnNetworkInfo *)m->network_info);
    if (R_FAILED(m->info_result)) {
        memset(m->network_info, 0, sizeof(m->network_info));
    }
    ldnmExit();
    return reply(0, m, sizeof(*m));
}

static bool dispatch(const nxdbg_header *h, const u8 *p) {
    switch (h->cmd) {
        case NXDBG_CMD_PING:
            return reply(0, p, h->len);
        case NXDBG_CMD_INFO:
            return cmd_info();
        case NXDBG_CMD_PAD_SET:
            if (h->len != sizeof(nxdbg_pad_state)) {
                return reply(NXDBG_ERR_BAD_PAYLOAD, NULL, 0);
            } else {
                nxdbg_pad_state s;
                memcpy(&s, p, sizeof(s));
                return reply(pad_set(&s), NULL, 0);
            }
        case NXDBG_CMD_PAD_SEQUENCE:
            return cmd_pad_sequence(p, h->len);
        case NXDBG_CMD_PAD_DETACH:
            pad_detach();
            return reply(0, NULL, 0);
        case NXDBG_CMD_SCREENSHOT:
            return cmd_screenshot();
        case NXDBG_CMD_FILE_LIST:
            return cmd_file_list(p, h->len);
        case NXDBG_CMD_FILE_READ:
            return cmd_file_read(p, h->len);
        case NXDBG_CMD_FILE_WRITE:
            return cmd_file_write(p, h->len);
        case NXDBG_CMD_FILE_DELETE:
            return cmd_path_op(p, h->len, false);
        case NXDBG_CMD_MKDIR:
            return cmd_path_op(p, h->len, true);
        case NXDBG_CMD_FILE_STAT:
            return cmd_file_stat(p, h->len);
        case NXDBG_CMD_REBOOT:
            return cmd_reboot();
        case NXDBG_CMD_LDN_MONITOR:
            return cmd_ldn_monitor();
        default:
            return reply(NXDBG_ERR_UNKNOWN_CMD, NULL, 0);
    }
}

int main(int argc, char **argv) {
    (void)argc;
    (void)argv;

    while (R_FAILED(usbCommsInitialize())) {
        /* Another program owns usb:ds (an installer, usb-botbase...). */
        svcSleepThread(5000000000LL);
    }

    for (;;) {
        nxdbg_header h;
        /* Blocks until a host has configured the device and sent something. */
        if (!usb_read_exact(&h, sizeof(h))) {
            svcSleepThread(100000000LL);
            continue;
        }
        if (h.magic != NXDBG_MAGIC_REQ) {
            continue; /* out of step; the host drains and retries */
        }
        g_req = &h;
        if (h.len > MAX_REQUEST) {
            if (usb_discard(h.len)) {
                reply(NXDBG_ERR_TOO_LARGE, NULL, 0);
            }
            continue;
        }
        u8 *payload = NULL;
        if (h.len) {
            payload = malloc(h.len);
            if (!payload) {
                if (usb_discard(h.len)) {
                    reply(MAKERESULT(Module_Libnx, LibnxError_OutOfMemory), NULL, 0);
                }
                continue;
            }
            if (!usb_read_exact(payload, h.len)) {
                free(payload);
                continue;
            }
        }
        dispatch(&h, payload);
        free(payload);
    }

    pad_detach();
    usbCommsExit();
    return 0;
}
