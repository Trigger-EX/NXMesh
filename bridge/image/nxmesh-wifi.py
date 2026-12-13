#!/usr/bin/python3
"""Bring up the Pi's own Wi-Fi from settings on the boot partition, so the Pi
gets online with nobody at a screen. Runs at every boot (nxmesh-import.sh).

Sources, both optional:
  <boot>/network-config   written by Raspberry Pi Imager (netplan "wifis:")
  <boot>/nxmesh/wifi.txt  SSID=..., PASSWORD=..., optional COUNTRY=US
Each network becomes a NetworkManager connection named "nxmesh-<SSID>" on the
built-in wlan0 (never the bridge's USB adapter). Editing wifi.txt and
rebooting updates it. The radio is unblocked and a Wi-Fi country is set (US
unless COUNTRY says otherwise), since Raspberry Pi OS keeps Wi-Fi off until
one is set."""
import os
import subprocess
import sys

BOOT = "/boot/firmware" if os.path.isdir("/boot/firmware") else "/boot"
IFACE = "wlan0"


def log(msg):
    print(f"nxmesh-wifi: {msg}", flush=True)


def run(*args):
    return subprocess.run(args, capture_output=True, text=True)


def read_wifi_txt(path):
    nets, country = [], None
    try:
        with open(path, encoding="utf-8-sig") as f:
            kv = {}
            for line in f:
                line = line.strip()
                if not line or line.startswith("#") or "=" not in line:
                    continue
                k, v = line.split("=", 1)
                kv[k.strip().upper()] = v.strip().strip('"')
    except OSError:
        return nets, country
    if kv.get("SSID"):
        nets.append((kv["SSID"], kv.get("PASSWORD", "")))
    country = kv.get("COUNTRY") or None
    return nets, country


def read_network_config(path):
    nets = []
    try:
        import yaml
        with open(path, encoding="utf-8") as f:
            cfg = yaml.safe_load(f) or {}
    except Exception as e:  # missing file, no PyYAML, bad YAML: nothing to add
        if os.path.exists(path):
            log(f"could not read {path}: {e}")
        return nets
    cfg = cfg.get("network", cfg)
    for dev in (cfg.get("wifis") or {}).values():
        if not isinstance(dev, dict):
            continue
        for ssid, ap in (dev.get("access-points") or {}).items():
            pw = (ap or {}).get("password", "") if isinstance(ap, dict) else ""
            nets.append((str(ssid), str(pw or "")))
    return nets


def main():
    nets, country = read_wifi_txt(os.path.join(BOOT, "nxmesh", "wifi.txt"))
    nets += read_network_config(os.path.join(BOOT, "network-config"))
    if not nets:
        return 0

    have = run("raspi-config", "nonint", "get_wifi_country").stdout.strip()
    want = (country or have or "US").upper()
    if want != have:
        r = run("raspi-config", "nonint", "do_wifi_country", want)
        log(f"Wi-Fi country {want}" + ("" if r.returncode == 0 else f" failed: {r.stderr.strip()}"))
    run("rfkill", "unblock", "wifi")
    run("nmcli", "radio", "wifi", "on")

    seen = set()
    for ssid, pw in nets:
        if ssid in seen:
            continue
        seen.add(ssid)
        name = f"nxmesh-{ssid}"
        exists = run("nmcli", "-g", "connection.id", "connection", "show", name).returncode == 0
        props = ["connection.interface-name", IFACE, "802-11-wireless.ssid", ssid,
                 "connection.autoconnect", "yes"]
        if pw:
            props += ["802-11-wireless-security.key-mgmt", "wpa-psk", "802-11-wireless-security.psk", pw]
        if exists:
            r = run("nmcli", "connection", "modify", name, *props)
        else:
            r = run("nmcli", "connection", "add", "type", "wifi", "con-name", name, *props)
        ok = r.returncode == 0
        log(f"{'updated' if exists else 'added'} {ssid}" if ok else f"could not set up {ssid}: {r.stderr.strip()}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
