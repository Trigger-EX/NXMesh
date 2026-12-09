/*
 * nxdbg wire protocol, USB bulk (libnx usbComms: VID 057e, PID 3000,
 * vendor-specific interface, one bulk IN and one bulk OUT endpoint).
 *
 * Every message, both directions, is a 20-byte header followed by `len` bytes
 * of payload. The header and the payload are separate bulk transfers: the
 * console posts a read for exactly the header, so a host that glued payload
 * onto the header would lose it.
 *
 *   u32 magic    NXDBG_MAGIC_REQ (host -> console) or NXDBG_MAGIC_RESP
 *   u16 cmd      command id (echoed in the response)
 *   u16 flags    0
 *   u32 seq      chosen by the host, echoed in the response
 *   u32 result   0 in requests; libnx Result in responses (0 = success)
 *   u32 len      payload length
 *
 * All integers little-endian. Exactly one response per request, in order.
 * The Python side (tools/nxdbg/nxdbg/protocol.py) mirrors this file.
 */
#pragma once
#include <stdint.h>

#define NXDBG_MAGIC_REQ  0x4244584Eu /* "NXDB" */
#define NXDBG_MAGIC_RESP 0x5244584Eu /* "NXDR" */
#define NXDBG_VERSION    2 /* 2: LDN_MONITOR */
#define NXDBG_MAX_REQUEST (256u << 10) /* largest request payload accepted */

typedef struct {
    uint32_t magic;
    uint16_t cmd;
    uint16_t flags;
    uint32_t seq;
    uint32_t result;
    uint32_t len;
} __attribute__((packed)) nxdbg_header;

enum {
    /* payload: anything; response: the same bytes */
    NXDBG_CMD_PING = 0x01,
    /* response: JSON object (firmware, Atmosphère, running title, ...) */
    NXDBG_CMD_INFO = 0x02,

    /* payload: nxdbg_pad_state. Sets the virtual Pro Controller to that state
     * until the next PAD_* command, attaching it first if needed. */
    NXDBG_CMD_PAD_SET = 0x10,
    /* payload: u32 count, then count x nxdbg_pad_step. Played back on the
     * console with its own timer, then the pad returns to neutral. The
     * response is sent when playback has finished. */
    NXDBG_CMD_PAD_SEQUENCE = 0x11,
    /* Unplug the virtual controller. */
    NXDBG_CMD_PAD_DETACH = 0x12,

    /* response: JPEG of what is on screen (game and overlays). */
    NXDBG_CMD_SCREENSHOT = 0x20,

    /* Paths are UTF-8, no terminator, and must start with "sdmc:/". */
    /* payload: path; response: lines "d <name>" or "f <size> <name>" */
    NXDBG_CMD_FILE_LIST = 0x30,
    /* payload: u64 offset, u32 max_size, path; response: the bytes read */
    NXDBG_CMD_FILE_READ = 0x31,
    /* payload: u8 append, u8 pad, u16 path_len, path, data */
    NXDBG_CMD_FILE_WRITE = 0x32,
    /* payload: path (file, or empty directory) */
    NXDBG_CMD_FILE_DELETE = 0x33,
    /* payload: path */
    NXDBG_CMD_MKDIR = 0x34,
    /* payload: path; response: u64 size, or result != 0 if missing */
    NXDBG_CMD_FILE_STAT = 0x35,

    /* Reboot the console. The response is sent first. */
    NXDBG_CMD_REBOOT = 0x40,

    /* The console's own local wireless state, read through ldn:m (the
     * system's monitor view, independent of any game and of ldn_mitm).
     * response: nxdbg_ldn_monitor. */
    NXDBG_CMD_LDN_MONITOR = 0x50,
};

typedef struct {
    uint32_t state;           /* LdnState; 0 when state_result != 0 */
    uint32_t state_result;    /* Result of GetState */
    uint32_t info_result;     /* Result of GetNetworkInfo (fails unless in a network) */
    uint32_t ipv4_result;     /* Result of GetIpv4Address */
    uint32_t ipv4;            /* host order */
    uint32_t netmask;
    uint8_t network_info[0x480]; /* LdnNetworkInfo, zeros if info_result != 0 */
} __attribute__((packed)) nxdbg_ldn_monitor;

typedef struct {
    uint64_t buttons; /* HidNpadButton bits; HOME = bit 18, Capture = bit 19 */
    int32_t lx, ly, rx, ry; /* -32767 .. 32767 */
} __attribute__((packed)) nxdbg_pad_state;

typedef struct {
    nxdbg_pad_state state;
    uint32_t duration_ms;
} __attribute__((packed)) nxdbg_pad_step;

/* Results the console reports for protocol-level problems (module 0x1DB). */
#define NXDBG_RESULT(desc) (0x1DBu | ((uint32_t)(desc) << 9))
#define NXDBG_ERR_UNKNOWN_CMD   NXDBG_RESULT(1)
#define NXDBG_ERR_BAD_PAYLOAD   NXDBG_RESULT(2)
#define NXDBG_ERR_BAD_PATH      NXDBG_RESULT(3)
#define NXDBG_ERR_IO            NXDBG_RESULT(4)
#define NXDBG_ERR_TOO_LARGE     NXDBG_RESULT(5)
#define NXDBG_ERR_NOT_FOUND     NXDBG_RESULT(6)
