#!/usr/bin/env python3
"""Stand-in for bridge/ldn_air.py in tests: a pretend console on 169.254.85.1
that lets everyone join, handing out .3, .4, ... Speaks the same line protocol."""
import sys

ADV = bytes(range(40)).hex()


def emit(line):
    sys.stdout.write(line + "\n")
    sys.stdout.flush()


emit("LOG fake air up")
emit("NET mac=02:00:00:00:00:01 ch=6 lcid=0x1006a800016e000 scene=0 ssid=00112233445566778899aabbccddeeff "
     "rand=" + "ab" * 16 + " sec=1 policy=0 max=8 adv=" + ADV +
     " p0=169.254.85.1,02:00:00:00:00:01,9," + b"BigED".hex())
next_ip = 3
for raw in sys.stdin:
    w = raw.split()
    if w and w[0] == "JOIN":
        ask, ifname, lcv, name, pw = w[1], w[2], w[3], w[4], w[5]
        emit(f"LOG join ask={ask} if={ifname} lcv={lcv} name={bytes.fromhex(name).decode()} pass={pw}")
        emit(f"JOINED {ask} {ifname} 169.254.85.{next_ip} 02:00:00:00:00:{next_ip:02x}")
        next_ip += 1
    elif w and w[0] == "LEAVE":
        emit(f"LOG leave ask={w[1]}")
