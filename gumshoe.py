# gumshoe: Lightweight LAN reconnaissance plugin for Pwnagotchi v2.9.5.3
# Reuses system 20-OUI.hwdb, /etc/services, pwnagotchi.fs.ensure_write, StatusFile, and agent.run.

import asyncio
import contextlib
import datetime
import hashlib
import html
import ipaddress
import json
import logging
import os
import random
import re
import socket
import ssl
import string
import struct
import subprocess
import threading
import time
from json.decoder import JSONDecodeError
from pathlib import Path

import pwnagotchi.plugins as plugins
import pwnagotchi.ui.faces as faces
from pwnagotchi.fs import ensure_write
from pwnagotchi.utils import StatusFile

DATA_DIR = Path(__file__).resolve().parent / "gumshoe_data"
DEFAULT_PROFILES_PATH = DATA_DIR / "profiles.json"
AVAILABLE_PROFILES_PATH = Path("/usr/local/share/pwnagotchi/available-plugins/gumshoe_data/profiles.json")
HWDB_PATHS = (
    Path("/usr/lib/udev/hwdb.d/20-OUI.hwdb"),
    Path("/lib/udev/hwdb.d/20-OUI.hwdb"),
)

_ALL_TAGS = (
    "Router / Gateway",
    "Access Point / Mesh",
    "Printer / Scanner",
    "NAS / Storage",
    "Server / Hypervisor",
    "Raspberry Pi / SBC",
    "IP Camera / NVR",
    "Game Console",
    "Smart TV / Media",
    "Smart Home / IoT",
    "Phone / Tablet",
    "Mac",
    "Windows PC",
    "Linux PC / Host",
    "Unknown",
)

_SHORT_TAGS = {
    "Router / Gateway": "rtr",
    "Access Point / Mesh": "ap",
    "Printer / Scanner": "prt",
    "NAS / Storage": "nas",
    "Server / Hypervisor": "srv",
    "Raspberry Pi / SBC": "rpi",
    "IP Camera / NVR": "cam",
    "Game Console": "con",
    "Smart TV / Media": "tv",
    "Smart Home / IoT": "iot",
    "Phone / Tablet": "phn",
    "Mac": "mac",
    "Windows PC": "win",
    "Linux PC / Host": "lnx",
    "Unknown": "unk",
}

_COVER_PREFIXES = (
    "galaxy-a54-", "iphone-", "ipad-", "redmi-note-", "pixel-", "desktop-", "laptop-",
)

_ACRONYMS = {"HP", "LG", "IBM", "NEC", "ZTE", "TCL", "MSI", "AMD", "QNAP", "MEO", "ASUS", "TP-LINK", "D-LINK"}
_PCAP_CRACKED_RE = re.compile(r"^(.*)_([0-9a-fA-F]{12})\.pcap\.cracked$")
_TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.IGNORECASE | re.DOTALL)
_SERVER_RE = re.compile(r"^Server:\s*(.+)$", re.IGNORECASE | re.MULTILINE)
_HEX_RE = re.compile(r"^[0-9a-fA-F]+$")
_LAN_ID_RE = re.compile(r"^[A-Za-z0-9_-]+$")
_CORP_SUFFIX_RE = re.compile(
    r",?\s*\b(CO\.,?\s*LTD\.?|CORPORATION|INCORPORATED|INC\.?|LIMITED|LTD\.?|GMBH|S\.A\.|LLC|PTY\.?|CORP\.?)\s*$",
    re.IGNORECASE,
)

_FALLBACK_PROFILES = {
    "ports": [22, 53, 80, 139, 443, 445, 554, 631, 1883, 2049, 3389, 5000, 5001, 8006, 8008, 8080, 8291, 9100, 62078],
    "service_overrides": {"62078": "ios-sync", "8008": "cast", "8291": "winbox", "9100": "jetdirect"},
    "http_probe_ports": [80, 8080, 443, 8443, 631, 5000, 8006, 8008],
    "tls_ports": [443, 8443, 5001, 8006],
    "oui_overrides": {},
    "classification": {},
    "voice": {
        "faces": {
            "joining": "(⌐■_☉)",
            "dhcp": "(⌐⊙_☉)",
            "scanning": "(⚆_⚆)⌕",
            "found": "(⌐⊙‿⊙)",
            "empty": "( ◔_◔)",
            "failed": "(╥☁╥ )",
            "leaving": "(◔_◔ )",
        },
        "lines": {
            "joining": ["Sneaking into {ssid}'s WiFi ..."],
            "dhcp": ["Asking {ssid} for an undercover IP ..."],
            "scanning": ["Snooping inside {ssid} ({ip}) ..."],
            "found": ["Spotted {count} suspect{plural} inside {ssid}! ({summary})"],
            "empty": ["Nobody home inside {ssid} ... ghost town!"],
            "failed": ["Bounced at {ssid}'s door ..."],
            "leaving": ["Tiptoeing out of {ssid} ..."],
        },
    },
}

_PROFILES_CACHE = {"path": None, "mtime": None, "data": None}


def load_profiles(profiles_path: Path | None = None) -> dict:
    if profiles_path is not None:
        candidates = (Path(profiles_path),)
    else:
        candidates = (DEFAULT_PROFILES_PATH, AVAILABLE_PROFILES_PATH)
    path = None
    mtime = None
    for cand in candidates:
        try:
            mtime = cand.stat().st_mtime
            path = cand
            break
        except OSError:
            continue
    if path is None:
        return _FALLBACK_PROFILES
    if (
        _PROFILES_CACHE["path"] == str(path)
        and _PROFILES_CACHE["mtime"] == mtime
        and _PROFILES_CACHE["data"] is not None
    ):
        return _PROFILES_CACHE["data"]
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        if isinstance(data, dict):
            _PROFILES_CACHE["path"] = str(path)
            _PROFILES_CACHE["mtime"] = mtime
            _PROFILES_CACHE["data"] = data
            return data
    except (OSError, json.JSONDecodeError) as exc:
        logging.warning("[gumshoe] failed loading %s: %s", path, exc)
    return _FALLBACK_PROFILES


def normalize_mac(mac: str) -> str:
    if not mac:
        return ""
    hex_only = re.sub(r"[^0-9a-fA-F]", "", str(mac)).lower()
    if len(hex_only) != 12:
        return ""
    return ":".join(hex_only[i:i + 2] for i in range(0, 12, 2))


def _clean_vendor_name(raw: str) -> str:
    name = (raw or "").strip()
    if not name:
        return ""
    name = _CORP_SUFFIX_RE.sub("", name).strip(" ,.")
    if name.isupper() and len(name) > 4:
        words = []
        for word in name.split():
            upper = word.upper()
            if upper in _ACRONYMS:
                words.append(upper if upper not in {"TP-LINK", "D-LINK"} else upper[:3] + upper[3:].lower())
            else:
                words.append(word.title())
        name = " ".join(words)
    return name


def _find_hwdb_path(hwdb_path: Path | None = None) -> Path | None:
    if hwdb_path is not None:
        return hwdb_path if hwdb_path.is_file() else None
    for candidate in HWDB_PATHS:
        if candidate.is_file():
            return candidate
    return None


def _bsearch_hwdb_oui(hwdb_path: Path, target_prefix: str) -> str:
    try:
        size = hwdb_path.stat().st_size
    except OSError:
        return ""
    if size <= 0:
        return ""
    try:
        with hwdb_path.open("rb") as fh:
            lo, hi = 0, size
            while lo < hi:
                mid = (lo + hi) // 2
                fh.seek(mid)
                if mid > 0:
                    fh.readline()
                rec_pos = -1
                key = ""
                while fh.tell() < hi:
                    pos = fh.tell()
                    raw = fh.readline()
                    if not raw:
                        break
                    if raw.startswith(b"OUI:"):
                        rec_pos = pos
                        key = raw[4:].decode("ascii", "ignore").strip().rstrip("*").upper()
                        break
                if rec_pos == -1:
                    fh.seek(lo)
                    while fh.tell() < hi:
                        raw = fh.readline()
                        if not raw:
                            break
                        if raw.startswith(b"OUI:"):
                            k = raw[4:].decode("ascii", "ignore").strip().rstrip("*").upper()
                            if k == target_prefix:
                                val = fh.readline().decode("utf-8", "ignore").strip()
                                return val.split("=", 1)[1].strip() if val.startswith("ID_OUI_FROM_DATABASE=") else ""
                            if k > target_prefix:
                                return ""
                    return ""
                if key == target_prefix:
                    val = fh.readline().decode("utf-8", "ignore").strip()
                    return val.split("=", 1)[1].strip() if val.startswith("ID_OUI_FROM_DATABASE=") else ""
                if key < target_prefix:
                    lo = fh.tell()
                else:
                    hi = rec_pos
    except OSError:
        return ""
    return ""


def lookup_mac_vendor(
    mac: str,
    hwdb_path: Path | None = None,
    profiles: dict | None = None,
) -> tuple[str, bool]:
    norm = normalize_mac(mac)
    if not norm:
        return ("", False)
    hex_only = norm.replace(":", "").upper()
    is_random = bool(int(hex_only[:2], 16) & 0x02)

    prof = profiles if profiles is not None else load_profiles()
    overrides = prof.get("oui_overrides", {}) or {}
    vendor = ""
    for plen in (9, 7, 6):
        pref = hex_only[:plen]
        if pref in overrides:
            vendor = str(overrides[pref])
            break

    if not vendor:
        db_path = _find_hwdb_path(hwdb_path)
        if db_path is not None:
            for plen in (9, 7, 6):
                raw_vendor = _bsearch_hwdb_oui(db_path, hex_only[:plen])
                if raw_vendor:
                    vendor = _clean_vendor_name(raw_vendor)
                    break

    if not vendor and is_random:
        return ("Randomized MAC", True)
    return (vendor, is_random)


def resolve_port_service(port: int, profiles: dict | None = None) -> str:
    prof = profiles if profiles is not None else load_profiles()
    overrides = prof.get("service_overrides", {}) or {}
    override = overrides.get(str(port))
    if override:
        return str(override)
    try:
        return socket.getservbyport(int(port), "tcp")
    except OSError:
        return str(port)


def _is_valid_psk(password: str) -> bool:
    if not password:
        return False
    encoded_len = len(password.encode("utf-8"))
    return (8 <= encoded_len <= 63) or (len(password) == 64 and bool(_HEX_RE.match(password)))


def load_cracked_credentials(
    potfile_path: str,
    handshakes_dir: str,
    use_pcap_cracked: bool = True,
) -> dict:
    by_bssid = {}
    by_ssid = {}

    if potfile_path and os.path.isfile(potfile_path):
        try:
            with open(potfile_path, "r", encoding="utf-8", errors="replace") as fh:
                for raw_line in fh:
                    parts = raw_line.rstrip("\r\n").split(":", 3)
                    if len(parts) < 4:
                        continue
                    bssid_raw, _sta, ssid, pwd = parts
                    if not _is_valid_psk(pwd):
                        continue
                    norm_bssid = normalize_mac(bssid_raw)
                    if norm_bssid:
                        by_bssid[norm_bssid] = {"ssid": ssid, "password": pwd}
                    if ssid:
                        by_ssid[ssid] = pwd
        except OSError as exc:
            logging.debug("[gumshoe] failed reading potfile %s: %s", potfile_path, exc)

    if use_pcap_cracked and handshakes_dir and os.path.isdir(handshakes_dir):
        try:
            for entry in os.listdir(handshakes_dir):
                match = _PCAP_CRACKED_RE.match(entry)
                if not match:
                    continue
                prefix, bssid_hex = match.groups()
                norm_bssid = normalize_mac(bssid_hex)
                try:
                    with open(os.path.join(handshakes_dir, entry), "r", encoding="utf-8", errors="replace") as fh:
                        pwd = fh.readline().rstrip("\r\n")
                except OSError:
                    continue
                if not _is_valid_psk(pwd):
                    continue
                if norm_bssid and norm_bssid not in by_bssid:
                    by_bssid[norm_bssid] = {"ssid": prefix, "password": pwd}
                if prefix and prefix not in by_ssid:
                    by_ssid[prefix] = pwd
        except OSError as exc:
            logging.debug("[gumshoe] failed reading handshakes dir %s: %s", handshakes_dir, exc)

    return {"by_bssid": by_bssid, "by_ssid": by_ssid}


def build_wpa_supplicant_conf(ssid: str, password: str) -> str:
    ssid_bytes = ssid.encode("utf-8")
    ssid_hex = ssid_bytes.hex()
    if len(password) == 64 and _HEX_RE.match(password):
        psk_hex = password.lower()
    else:
        psk_hex = hashlib.pbkdf2_hmac("sha1", password.encode("utf-8"), ssid_bytes, 4096, 32).hex()
    return (
        "ctrl_interface=DIR=/var/run/wpa_supplicant\n"
        "update_config=1\n\n"
        "network={\n"
        f"\tssid={ssid_hex}\n"
        f"\tpsk={psk_hex}\n"
        "\tscan_ssid=1\n"
        "}\n"
    )


def plan_scan_targets(cidr_interface: str, gateway_ip: str = "") -> tuple[str, list[str]]:
    iface = ipaddress.IPv4Interface(cidr_interface)
    local_ip = str(iface.ip)
    scan_net = iface.network
    if scan_net.prefixlen < 24:
        scan_net = ipaddress.IPv4Network(f"{iface.ip}/24", strict=False)

    targets = []
    seen = set()
    if gateway_ip:
        try:
            gw_str = str(ipaddress.IPv4Address(gateway_ip))
            if gw_str != local_ip:
                targets.append(gw_str)
                seen.add(gw_str)
        except ipaddress.AddressValueError:
            pass

    for host in scan_net.hosts():
        host_str = str(host)
        if host_str != local_ip and host_str not in seen:
            targets.append(host_str)
            seen.add(host_str)
    return (str(scan_net), targets)


def parse_proc_net_arp(content: str, iface: str) -> dict[str, str]:
    hosts = {}
    for line in content.splitlines()[1:]:
        parts = line.split()
        if len(parts) < 6:
            continue
        ip_addr, _hw_type, flags, mac_addr, _mask, dev = parts[:6]
        if dev != iface or flags == "0x0":
            continue
        norm_mac = normalize_mac(mac_addr)
        if norm_mac and norm_mac != "00:00:00:00:00:00":
            hosts[ip_addr] = norm_mac
    return hosts


def _build_arp_request(src_mac_bytes: bytes, src_ip: str, target_ip: str) -> bytes:
    eth_header = b"\xff\xff\xff\xff\xff\xff" + src_mac_bytes + struct.pack("!H", 0x0806)
    arp_payload = struct.pack(
        "!HHBBH6s4s6s4s",
        1, 0x0800, 6, 4, 1,
        src_mac_bytes, socket.inet_aton(src_ip),
        b"\x00" * 6, socket.inet_aton(target_ip),
    )
    return eth_header + arp_payload


def arp_sweep_raw(
    iface: str,
    src_mac: str,
    src_ip: str,
    target_ips: list[str],
    timeout: float = 0.9,
) -> dict[str, str]:
    found = {}
    if not hasattr(socket, "AF_PACKET") or not target_ips:
        return found
    norm_src = normalize_mac(src_mac)
    if not norm_src:
        return found
    src_mac_bytes = bytes.fromhex(norm_src.replace(":", ""))
    sock = None
    try:
        sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0806))
        sock.bind((iface, 0))
        sock.setblocking(False)

        def drain():
            while True:
                try:
                    frame = sock.recv(2048)
                except (BlockingIOError, InterruptedError):
                    break
                if len(frame) < 42:
                    continue
                if struct.unpack("!H", frame[12:14])[0] != 0x0806:
                    continue
                if struct.unpack("!H", frame[20:22])[0] != 2:
                    continue
                sender_mac = ":".join(f"{b:02x}" for b in frame[22:28])
                sender_ip = socket.inet_ntoa(frame[28:32])
                if sender_ip != src_ip:
                    found[sender_ip] = sender_mac

        for _pass in range(2):
            for idx, tip in enumerate(target_ips):
                try:
                    sock.send(_build_arp_request(src_mac_bytes, src_ip, tip))
                except OSError:
                    continue
                if (idx + 1) % 32 == 0:
                    drain()
                    time.sleep(0.012)
            drain()

        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            drain()
            time.sleep(0.03)
    except OSError as exc:
        logging.debug("[gumshoe] raw ARP sweep unavailable: %s", exc)
    finally:
        if sock is not None:
            sock.close()
    return found


def read_kernel_arp(iface: str, local_ip: str = "") -> dict[str, str]:
    found = {}
    arp_path = Path("/proc/net/arp")
    if arp_path.is_file():
        try:
            for ip_addr, mac_addr in parse_proc_net_arp(
                arp_path.read_text(encoding="utf-8", errors="ignore"), iface
            ).items():
                if ip_addr != local_ip:
                    found[ip_addr] = mac_addr
        except OSError:
            pass
    return found


def discover_hosts(
    iface: str,
    local_ip: str,
    target_ips: list[str],
    chunk_size: int = 64,
    batch_size: int = 16,
    batch_delay: float = 0.04,
    settle_delay: float = 1.1,
) -> dict[str, str]:
    found = read_kernel_arp(iface, local_ip)
    if not target_ips:
        return found

    udp_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    udp_sock.setblocking(False)
    try:
        try:
            udp_sock.setsockopt(socket.SOL_SOCKET, 25, iface.encode("ascii") + b"\x00")  # SO_BINDTODEVICE
        except OSError:
            pass
        if local_ip:
            try:
                udp_sock.bind((local_ip, 0))
            except OSError:
                pass

        for c_start in range(0, len(target_ips), chunk_size):
            chunk = [ip for ip in target_ips[c_start:c_start + chunk_size] if ip not in found]
            if not chunk:
                continue
            for b_start in range(0, len(chunk), batch_size):
                for tip in chunk[b_start:b_start + batch_size]:
                    try:
                        udp_sock.sendto(b"\x00", (tip, 5353))
                    except OSError:
                        pass
                time.sleep(batch_delay)
            time.sleep(settle_delay)
            found.update(read_kernel_arp(iface, local_ip))
    finally:
        udp_sock.close()

    return found


def query_netbios_name(ip: str, timeout: float = 0.3) -> str:
    txn_id = random.randint(0, 0xFFFF)
    nb_query = (
        struct.pack("!HHHHHH", txn_id, 0x0000, 1, 0, 0, 0)
        + b"\x20CKAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\x00"
        + struct.pack("!HH", 0x0021, 0x0001)
    )
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(timeout)
    try:
        sock.sendto(nb_query, (ip, 137))
        data, _ = sock.recvfrom(1024)
        if len(data) < 57:
            return ""
        num_names = data[56]
        offset = 57
        for _ in range(num_names):
            if offset + 18 > len(data):
                break
            raw_name = data[offset:offset + 15].decode("ascii", errors="ignore").strip()
            name_type = data[offset + 15]
            flags = struct.unpack("!H", data[offset + 16:offset + 18])[0]
            offset += 18
            if raw_name and name_type == 0x00 and not (flags & 0x8000):
                return raw_name
    except OSError:
        return ""
    finally:
        sock.close()
    return ""


def _encode_dns_name(name: str) -> bytes:
    parts = [p.encode("ascii") for p in name.strip(".").split(".") if p]
    return b"".join(bytes([len(p)]) + p for p in parts) + b"\x00"


def _read_dns_name(data: bytes, offset: int) -> tuple[str, int]:
    labels, jumped, orig_next, seen = [], False, offset, set()
    while offset < len(data) and offset not in seen:
        seen.add(offset)
        length = data[offset]
        if length == 0:
            offset += 1
            break
        if (length & 0xC0) == 0xC0:
            if offset + 1 >= len(data):
                break
            ptr = ((length & 0x3F) << 8) | data[offset + 1]
            if not jumped:
                orig_next = offset + 2
                jumped = True
            offset = ptr
            continue
        offset += 1
        labels.append(data[offset:offset + length].decode("ascii", errors="ignore"))
        offset += length
    return (".".join(labels), orig_next if jumped else offset)


def query_dns_ptr(ip: str, dns_ip: str, timeout: float = 0.3) -> str:
    if not dns_ip:
        return ""
    try:
        ptr_name = ipaddress.IPv4Address(ip).reverse_pointer
    except ipaddress.AddressValueError:
        return ""
    txn_id = random.randint(0, 0xFFFF)
    packet = (
        struct.pack("!HHHHHH", txn_id, 0x0100, 1, 0, 0, 0)
        + _encode_dns_name(ptr_name)
        + struct.pack("!HH", 12, 1)
    )
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(timeout)
    try:
        sock.sendto(packet, (dns_ip, 53))
        data, _ = sock.recvfrom(1024)
        if len(data) < 12:
            return ""
        r_id, _flags, qdcount, ancount, _nsc, _arc = struct.unpack("!HHHHHH", data[:12])
        if r_id != txn_id or ancount == 0:
            return ""
        pos = 12
        for _ in range(qdcount):
            _, pos = _read_dns_name(data, pos)
            pos += 4
        for _ in range(ancount):
            _, pos = _read_dns_name(data, pos)
            if pos + 10 > len(data):
                break
            rtype, _rclass, _ttl, rdlen = struct.unpack("!HHIH", data[pos:pos + 10])
            pos += 10
            if rtype == 12:
                host, _ = _read_dns_name(data, pos)
                return host.rstrip(".")
            pos += rdlen
    except OSError:
        return ""
    finally:
        sock.close()
    return ""


def _clean_text(text: str, limit: int = 60) -> str:
    cleaned = re.sub(r"\s+", " ", html.unescape(text or "")).strip()
    cleaned = "".join(ch for ch in cleaned if 32 <= ord(ch) <= 126)
    return cleaned[:limit]


async def _check_port(ip: str, port: int, timeout: float, sem: asyncio.Semaphore) -> int | None:
    async with sem:
        writer = None
        try:
            _, writer = await asyncio.wait_for(asyncio.open_connection(ip, port), timeout=timeout)
            return port
        except Exception:
            return None
        finally:
            if writer is not None:
                writer.close()
                try:
                    await writer.wait_closed()
                except Exception:
                    pass


async def _grab_ssh_banner(ip: str, port: int, timeout: float) -> str:
    writer = None
    try:
        reader, writer = await asyncio.wait_for(asyncio.open_connection(ip, port), timeout=timeout)
        raw = await asyncio.wait_for(reader.read(96), timeout=timeout)
        return _clean_text(raw.decode("utf-8", errors="ignore").splitlines()[0]) if raw else ""
    except Exception:
        return ""
    finally:
        if writer is not None:
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass


async def _grab_http_banner(ip: str, port: int, timeout: float, tls_ports: set[int]) -> str:
    writer = None
    ssl_ctx = ssl._create_unverified_context() if port in tls_ports else None
    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(ip, port, ssl=ssl_ctx), timeout=timeout
        )
        writer.write(f"GET / HTTP/1.0\r\nHost: {ip}\r\nConnection: close\r\n\r\n".encode("ascii"))
        await writer.drain()
        raw = await asyncio.wait_for(reader.read(2048), timeout=timeout)
        text = raw.decode("utf-8", errors="ignore")
        parts = []
        title_m = _TITLE_RE.search(text)
        if title_m and _clean_text(title_m.group(1), 40):
            parts.append(_clean_text(title_m.group(1), 40))
        server_m = _SERVER_RE.search(text)
        if server_m and _clean_text(server_m.group(1), 30):
            parts.append(_clean_text(server_m.group(1), 30))
        return _clean_text(" | ".join(parts), 60)
    except Exception:
        return ""
    finally:
        if writer is not None:
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass


async def probe_host_async(
    ip: str,
    gateway_ip: str,
    ports: list[int],
    timeout: float,
    sem: asyncio.Semaphore,
    profiles: dict | None = None,
) -> dict:
    prof = profiles if profiles is not None else load_profiles()
    http_order = prof.get("http_probe_ports", _FALLBACK_PROFILES["http_probe_ports"])
    tls_ports = set(prof.get("tls_ports", _FALLBACK_PROFILES["tls_ports"]))

    results = await asyncio.gather(*(_check_port(ip, p, timeout, sem) for p in ports))
    open_ports = sorted(p for p in results if p is not None)
    banners = {}

    if 22 in open_ports:
        ssh_banner = await _grab_ssh_banner(ip, 22, min(timeout + 0.3, 1.0))
        if ssh_banner:
            banners["ssh"] = ssh_banner

    for hport in http_order:
        if hport in open_ports:
            http_banner = await _grab_http_banner(ip, hport, min(timeout + 0.4, 1.2), tls_ports)
            if http_banner:
                banners["http"] = http_banner
                break

    hostname = ""
    if gateway_ip:
        hostname = await asyncio.to_thread(query_dns_ptr, ip, gateway_ip, 0.3)
    if not hostname:
        hostname = await asyncio.to_thread(query_netbios_name, ip, 0.3)

    return {"ip": ip, "ports": open_ports, "hostname": hostname, "banners": banners}


def infer_device_tag(
    ip: str,
    gateway_ip: str,
    mac: str,
    vendor: str,
    is_random_mac: bool,
    ports: list[int],
    hostname: str,
    banners: dict[str, str],
    profiles: dict | None = None,
) -> tuple[str, str]:
    prof = profiles if profiles is not None else load_profiles()
    cls = prof.get("classification", {}) or {}
    port_set = set(ports or ())
    norm_mac = normalize_mac(mac)
    vendor_l = (vendor or "").lower()
    host_l = (hostname or "").lower()
    banner_l = " ".join(str(v) for v in (banners or {}).values()).lower()
    blob = f"{vendor_l} {host_l} {banner_l}"

    def has_any(words):
        return any(w in blob for w in words)

    # 1. Router / Gateway
    if ip and gateway_ip and ip == gateway_ip:
        return ("Router / Gateway", "Default gateway")
    if 8291 in port_set:
        return ("Router / Gateway", "MikroTik Winbox (8291)")
    if has_any(cls.get("router_keywords", ())) and ({53, 80, 443} & port_set):
        return ("Router / Gateway", "Router web/vendor signature")

    # 2. Printer / Scanner
    if {9100, 515} & port_set:
        return ("Printer / Scanner", "Printer port (9100/515)")
    if 631 in port_set and not ({445, 3389, 548} & port_set):
        return ("Printer / Scanner", "IPP printing (631)")
    if any(v in vendor_l for v in cls.get("printer_vendors", ())) and ({80, 443, 631} & port_set):
        return ("Printer / Scanner", f"{vendor} web/IPP")
    if any(k in f"{host_l} {banner_l}" for k in cls.get("printer_keywords", ())):
        return ("Printer / Scanner", "Printer hostname/banner")

    # 3. NAS / Storage
    if {5001, 2049} & port_set:
        return ("NAS / Storage", "NAS/NFS port")
    if any(v in vendor_l for v in cls.get("nas_vendors", ())):
        return ("NAS / Storage", f"{vendor} OUI")
    if has_any(cls.get("nas_keywords", ())):
        return ("NAS / Storage", "NAS signature")

    # 4. Server / Hypervisor
    if 8006 in port_set or any(k in blob for k in cls.get("hypervisor_keywords", ())):
        return ("Server / Hypervisor", "Hypervisor/management port")
    if any(v in vendor_l for v in cls.get("hypervisor_vendors", ())) or norm_mac.startswith("52:54:00"):
        return ("Server / Hypervisor", "Virtual/VM MAC")
    if {3306, 5432} & port_set:
        return ("Server / Hypervisor", "Database port (3306/5432)")

    # 5. Raspberry Pi / SBC
    if any(v in vendor_l for v in cls.get("sbc_vendors", ())) or "raspberrypi" in host_l:
        return ("Raspberry Pi / SBC", vendor or "SBC hostname")

    # 6. IP Camera / NVR
    if {554, 37777} & port_set:
        return ("IP Camera / NVR", "RTSP/Dahua port")
    if has_any(cls.get("camera_keywords", ())):
        return ("IP Camera / NVR", "Camera/NVR signature")

    # 7. Game Console
    if has_any(cls.get("console_keywords", ())):
        return ("Game Console", "Console OUI/hostname")

    # 8. Smart TV / Media
    if {8008, 8009} & port_set:
        return ("Smart TV / Media", "Google Cast (8008/8009)")
    if has_any(cls.get("media_keywords", ())):
        return ("Smart TV / Media", "Media device signature")

    # 9. Access Point / Mesh
    if ip != gateway_ip and any(v in vendor_l for v in cls.get("ap_vendors", ())) and (
        ({22, 80, 443} & port_set) or not port_set
    ):
        return ("Access Point / Mesh", f"{vendor} networking")

    # 10. Smart Home / IoT
    if 1883 in port_set:
        return ("Smart Home / IoT", "MQTT broker (1883)")
    if has_any(cls.get("iot_keywords", ())):
        return ("Smart Home / IoT", "IoT vendor/signature")

    # 11. Phone / Tablet
    if 62078 in port_set:
        return ("Phone / Tablet", "Apple lockdownd (62078)")
    if any(k in host_l for k in cls.get("phone_keywords", ())):
        return ("Phone / Tablet", "Mobile hostname")
    if any(v in vendor_l for v in cls.get("phone_vendors", ())) and not ({445, 3389, 22} & port_set):
        return ("Phone / Tablet", f"{vendor} Wi-Fi")
    if is_random_mac and not port_set:
        return ("Phone / Tablet", "Randomized MAC, no open ports")

    # 12. Mac
    if any(k in host_l for k in cls.get("mac_keywords", ())) or (
        "apple" in vendor_l and ({22, 445, 548, 5900} & port_set)
    ):
        return ("Mac", "Apple desktop services")

    # 13. Windows PC
    if 3389 in port_set:
        return ("Windows PC", "RDP (3389)")
    if any(k in host_l for k in cls.get("windows_keywords", ())):
        return ("Windows PC", "Windows hostname")
    if ({445, 139} & port_set) and "apple" not in vendor_l and not (
        22 in port_set and any(k in blob for k in ("ubuntu", "debian", "kali", "samba"))
    ):
        return ("Windows PC", "SMB/NetBIOS (445/139)")

    # 14. Linux PC / Host
    if 22 in port_set and has_any(cls.get("linux_keywords", ())):
        return ("Linux PC / Host", "SSH Linux host")
    if any(v in vendor_l for v in cls.get("pc_vendors", ())):
        return ("Linux PC / Host" if 22 in port_set else "Windows PC", f"{vendor} Wi-Fi adapter")

    # Soft Apple fallback
    if "apple" in vendor_l:
        return ("Phone / Tablet", "Apple Wi-Fi device")

    return ("Unknown", "Active ARP host")


def _ip_sort_key(host: dict, gateway_ip: str) -> tuple:
    is_gw = 0 if host.get("ip") == gateway_ip else 1
    try:
        ip_int = int(ipaddress.IPv4Address(host.get("ip", "0.0.0.0")))
    except ipaddress.AddressValueError:
        ip_int = 0xFFFFFFFF
    return (is_gw, ip_int)


def scan_network(
    iface: str,
    cidr: str,
    gateway_ip: str = "",
    ports: list[int] | None = None,
    port_timeout: float = 0.55,
    concurrency: int = 24,
    profiles: dict | None = None,
    ap_bssid: str = "",
) -> tuple[str, list[dict]]:
    prof = profiles if profiles is not None else load_profiles()
    scan_cidr, target_ips = plan_scan_targets(cidr, gateway_ip)
    local_ip = str(ipaddress.IPv4Interface(cidr).ip)
    live_arp = discover_hosts(iface, local_ip, target_ips)
    port_list = list(ports) if ports is not None else [int(p) for p in prof.get("ports", _FALLBACK_PROFILES["ports"])]

    probe_ips = set(live_arp.keys())
    if gateway_ip and gateway_ip != local_ip:
        try:
            ipaddress.IPv4Address(gateway_ip)
            probe_ips.add(gateway_ip)
        except ipaddress.AddressValueError:
            pass

    async def _run_all():
        sem = asyncio.Semaphore(max(1, concurrency))
        tasks = [
            probe_host_async(ip_addr, gateway_ip, port_list, port_timeout, sem, prof)
            for ip_addr in sorted(probe_ips)
        ]
        return await asyncio.gather(*tasks) if tasks else []

    probed = asyncio.run(_run_all())
    live_arp.update(read_kernel_arp(iface, local_ip))

    devices = []
    for item in probed:
        ip_addr = item["ip"]
        mac_addr = live_arp.get(ip_addr, "")
        if not mac_addr:
            if ip_addr == gateway_ip and (item["ports"] or item["hostname"]):
                mac_addr = normalize_mac(ap_bssid)
            else:
                continue
        vendor, is_random = lookup_mac_vendor(mac_addr, profiles=prof)
        tag, reason = infer_device_tag(
            ip=ip_addr, gateway_ip=gateway_ip, mac=mac_addr, vendor=vendor,
            is_random_mac=is_random, ports=item["ports"],
            hostname=item["hostname"], banners=item["banners"], profiles=prof,
        )
        devices.append({
            "ip": ip_addr,
            "mac": mac_addr,
            "vendor": vendor,
            "random_mac": is_random,
            "hostname": item["hostname"],
            "ports": item["ports"],
            "services": [resolve_port_service(p, prof) for p in item["ports"]],
            "banners": item["banners"],
            "tag": tag,
            "reason": reason,
        })

    devices.sort(key=lambda h: _ip_sort_key(h, gateway_ip))
    return (scan_cidr, devices)


def lan_record_id(ssid: str, bssid: str) -> str:
    safe_ssid = re.sub(r"[^A-Za-z0-9_-]+", "_", ssid or "hidden").strip("_")[:32] or "hidden"
    bssid12 = normalize_mac(bssid).replace(":", "") or "unknown"
    return f"{safe_ssid}_{bssid12}"


def count_tags(devices: list[dict]) -> dict[str, int]:
    counts = {}
    for dev in devices:
        tag = dev.get("tag", "Unknown")
        counts[tag] = counts.get(tag, 0) + 1
    return dict(sorted(counts.items(), key=lambda kv: (-kv[1], kv[0])))


def summarize_tags(devices: list[dict]) -> str:
    counts = count_tags(devices)
    if not counts:
        return "0 found"
    top = list(counts.items())[:3]
    return " ".join(f"{n}{_SHORT_TAGS.get(tag, tag[:3].lower())}" for tag, n in top)


def save_lan_record(save_dir: str, record: dict) -> Path:
    os.makedirs(save_dir, exist_ok=True)
    target = Path(save_dir) / f"{record['id']}.json"
    with ensure_write(str(target), "w") as fh:
        json.dump(record, fh, indent=2)
    try:
        os.chmod(target, 0o644)
    except OSError:
        pass
    return target


def list_lan_records(save_dir: str) -> list[dict]:
    base = Path(save_dir)
    if not base.is_dir():
        return []
    records = []
    for path in base.glob("*.json"):
        if path.name.startswith("."):
            continue
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
            if isinstance(data, dict) and "devices" in data:
                data.setdefault("id", path.stem)
                data.setdefault("tag_counts", count_tags(data["devices"]))
                records.append(data)
        except (OSError, json.JSONDecodeError):
            continue
    records.sort(key=lambda r: r.get("scanned_at", ""), reverse=True)
    return records


def _run_cmd(cmd: list[str], timeout: int = 10) -> subprocess.CompletedProcess:
    return subprocess.run(
        cmd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL, text=True, timeout=timeout,
    )


WEB_TEMPLATE = """{% extends "base.html" %}
{% set active_page = "plugins" %}
{% block title %}GUMSHOE // Casebook{% endblock %}
{% block styles %}
{{ super() }}
<style>
  .gs-wrap, .gs-wrap * { box-sizing: border-box; text-shadow: none !important; }
  .gs-wrap { padding: 14px 12px 28px; max-width: 1140px; margin: 0 auto;
             font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; color: #1f2328; }
  .gs-hero { background: #181a1f; color: #f3ede0; border: 1px solid #0e1013; border-bottom: 3px solid #c99a3a;
             border-radius: 6px; padding: 14px 16px; margin-bottom: 12px;
             display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center; gap: 12px; }
  .gs-brand { font-size: 18px; font-weight: 700; letter-spacing: 0.06em; color: #f6e7c1; }
  .gs-sub { font-size: 11px; color: #b5b0a1; margin-top: 3px; }
  .gs-stats { display: flex; flex-wrap: wrap; gap: 8px; margin-top: 8px; font-size: 11px; }
  .gs-stat { background: #262930; border: 1px solid #3a3f4a; padding: 3px 8px; border-radius: 3px; color: #e8e2d5; }
  .gs-stat-live { border-color: #c99a3a; color: #f6d379; font-weight: 700; }
  .gs-actions { display: flex; flex-wrap: wrap; gap: 6px; align-items: center; }
  .gs-actions form { display: inline-block; margin: 0; }
  .gs-btn { background: #2a2e37; color: #f3ede0 !important; border: 1px solid #49505e; border-radius: 4px;
            padding: 5px 10px; cursor: pointer; font-family: inherit; font-size: 11px; font-weight: 700;
            text-decoration: none !important; display: inline-block; letter-spacing: 0.03em; }
  .gs-btn:hover { background: #373c47; }
  .gs-btn.alt { background: #fffdf7; color: #1f2328 !important; border: 1px solid #b8ab8e; }
  .gs-btn.alt:hover { background: #f2ebd8; }
  .gs-btn.warn { background: #8c2323; border-color: #631616; color: #fff !important; }
  .gs-btn.warn:hover { background: #a82b2b; }
  .gs-filters { background: #f7f3e8; border: 1px solid #d5cab0; border-radius: 6px;
                padding: 10px; margin-bottom: 12px; display: flex; flex-direction: column; gap: 8px; }
  .gs-search-row { display: flex; flex-wrap: wrap; gap: 8px; align-items: center; }
  .gs-search { flex: 1 1 240px; padding: 7px 10px; border: 1px solid #b8ab8e; border-radius: 4px;
               background: #fff; color: #1f2328; font-family: inherit; font-size: 13px; }
  .gs-count { font-size: 11px; color: #5c5340; font-weight: 700; white-space: nowrap; }
  .gs-pills { display: flex; flex-wrap: wrap; gap: 5px; }
  .gs-pill { padding: 3px 9px; border: 1px solid #b8ab8e; border-radius: 999px; background: #fff;
             color: #3a3428; cursor: pointer; font-size: 11px; font-family: inherit; }
  .gs-pill:hover { background: #efe7d2; }
  .gs-pill.active { background: #181a1f; color: #f6d379; border-color: #181a1f; font-weight: 700; }
  details.gs-lan { border: 1px solid #c9bc9d; border-left: 4px solid #8a6d32; border-radius: 5px;
                   margin-bottom: 10px; background: #fffdf9; overflow: hidden; }
  summary.gs-lan-sum { list-style: none; cursor: pointer; padding: 10px 12px; background: #f5efe0;
                       display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center; gap: 8px; }
  summary.gs-lan-sum::-webkit-details-marker { display: none; }
  details.gs-lan[open] > summary.gs-lan-sum { border-bottom: 1px solid #c9bc9d; background: #ebe2cc; }
  .gs-caret { display: inline-block; transition: transform 0.15s ease; margin-right: 4px; color: #6e5523; }
  details.gs-lan[open] .gs-caret { transform: rotate(90deg); }
  .gs-case-title { font-size: 14px; font-weight: 700; color: #181a1f; }
  .gs-lan-meta { padding: 7px 12px; background: #faf6eb; border-bottom: 1px solid #e2d8c0;
                 display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center; gap: 6px; font-size: 11px; }
  .gs-lan-meta form { display: inline-block; margin: 0; }
  .gs-table-wrap { overflow-x: auto; }
  .gs-table { width: 100%; border-collapse: collapse; font-size: 12px; background: #fffdf9; }
  .gs-table th, .gs-table td { border-bottom: 1px solid #e8dfd0; padding: 7px 10px; text-align: left; vertical-align: top; }
  .gs-table th { background: #f2ead7; color: #463d2b; font-size: 10px; letter-spacing: 0.06em; text-transform: uppercase; }
  .gs-table tr.gs-row:hover td { background: #fcf7e8; }
  .gs-tag { display: inline-block; padding: 2px 7px; font-size: 11px; font-weight: 700;
            border-radius: 3px; border: 1px solid #555; background: #eee; white-space: nowrap; }
  .gs-stamp { display: inline-block; padding: 2px 7px; font-size: 11px; font-weight: 700;
              border: 1px solid #181a1f; background: #181a1f; color: #f6d379; border-radius: 3px; }
  .gs-mini { display: inline-block; padding: 2px 6px; font-size: 10px; font-weight: 700;
             border: 1px solid #999; background: #fff; border-radius: 3px; margin: 2px 0 0 3px; }
  .gs-chip { display: inline-block; padding: 1px 5px; font-size: 10px; font-weight: 700;
             border-radius: 3px; border: 1px solid #c99a3a; background: #fef3c7; color: #6e4f0e; margin-left: 4px; }
  .gs-chip.mask { border-color: #7c3aed; background: #f3e8ff; color: #4c1d95; margin-left: 0; margin-top: 2px; }
  .gs-port { display: inline-block; padding: 1px 5px; margin: 1px 2px 1px 0; font-size: 10px;
             background: #eef1f5; border: 1px solid #cbd2dc; border-radius: 3px; color: #24292f; white-space: nowrap; }
  .gs-t-router { background: #dceeff; border-color: #2b6cb0; color: #1a365d; }
  .gs-t-ap { background: #e6fffa; border-color: #319795; color: #234e52; }
  .gs-t-printer { background: #fff0d6; border-color: #c05621; color: #652b19; }
  .gs-t-nas { background: #e9d8fd; border-color: #6b46c1; color: #322659; }
  .gs-t-server { background: #ebf4ff; border-color: #4c51bf; color: #3c366b; }
  .gs-t-sbc { background: #ffe4e6; border-color: #be123c; color: #881337; }
  .gs-t-camera { background: #fef3c7; border-color: #b45309; color: #78350f; }
  .gs-t-console { background: #e0e7ff; border-color: #4338ca; color: #312e81; }
  .gs-t-media { background: #fde2e4; border-color: #b83280; color: #521b41; }
  .gs-t-iot { background: #fefcbf; border-color: #b7791f; color: #5f370e; }
  .gs-t-phone { background: #d4f7dc; border-color: #2f855a; color: #1c4532; }
  .gs-t-mac { background: #f1f5f9; border-color: #475569; color: #0f172a; }
  .gs-t-windows { background: #dbeafe; border-color: #1d4ed8; color: #1e3a8a; }
  .gs-t-linux { background: #ffedd5; border-color: #c2410c; color: #7c2d12; }
  .gs-t-unknown { background: #f3f3f3; border-color: #999; color: #444; }
  .gs-muted { color: #665e4c; font-size: 11px; }
  .gs-empty { padding: 26px 18px; text-align: center; border: 2px dashed #c9bc9d;
              border-radius: 6px; background: #faf6eb; color: #463d2b; }
</style>
{% endblock %}
{% block content %}
{% macro tag_cls(t) -%}
  {%- if 'Router' in t -%}router
  {%- elif 'Access Point' in t -%}ap
  {%- elif 'Printer' in t -%}printer
  {%- elif 'NAS' in t -%}nas
  {%- elif 'Server' in t -%}server
  {%- elif 'Raspberry' in t -%}sbc
  {%- elif 'Camera' in t -%}camera
  {%- elif 'Console' in t -%}console
  {%- elif 'TV' in t -%}media
  {%- elif 'IoT' in t -%}iot
  {%- elif 'Phone' in t -%}phone
  {%- elif t == 'Mac' -%}mac
  {%- elif 'Windows' in t -%}windows
  {%- elif 'Linux' in t -%}linux
  {%- else -%}unknown
  {%- endif -%}
{%- endmacro %}
{% set state_map = {
  'idle': 'ON STAKEOUT',
  'joining': 'PICKING LOCK',
  'dhcp': 'FORGING CREDENTIALS',
  'scanning': 'DUSTING PRINTS',
  'leaving': 'VANISHING',
} %}
<div class="gs-wrap">
  <div class="gs-hero">
    <div>
      <div class="gs-brand">(&#9926;_&#9926;)&#8981; GUMSHOE // DETECTIVE AGENCY</div>
      <div class="gs-sub">Undercover LAN Dossiers &amp; Suspect Registry</div>
      <div class="gs-stats">
        <span class="gs-stat gs-stat-live">{{ state_map.get(state_label, state_label | upper) }}</span>
        <span class="gs-stat">DOSSIERS: <strong>{{ lans | length }}</strong></span>
        <span class="gs-stat">SUSPECTS: <strong>{{ total_devices }}</strong></span>
        <span class="gs-stat">VAULT: {{ save_dir }}</span>
      </div>
    </div>
    <div class="gs-actions">
      <button type="button" data-role="none" class="gs-btn" id="gs-expand">Open All</button>
      <button type="button" data-role="none" class="gs-btn" id="gs-collapse">Close All</button>
      <a class="gs-btn" href="/plugins/gumshoe/json" target="_blank">Export Vault JSON</a>
      <form method="POST" action="/plugins/gumshoe/reset-cooldowns">
        <input type="hidden" name="csrf_token" value="{{ csrf_token() }}"/>
        <button class="gs-btn" data-role="none" type="submit">Clear Cooldowns</button>
      </form>
      <form method="POST" action="/plugins/gumshoe/delete-all" onsubmit="return confirm('Shred all saved LAN dossiers?');">
        <input type="hidden" name="csrf_token" value="{{ csrf_token() }}"/>
        <button class="gs-btn warn" data-role="none" type="submit">Shred All</button>
      </form>
    </div>
  </div>

  <div class="gs-filters">
    <div class="gs-search-row">
      <input id="gs-search" class="gs-search" data-role="none" type="text" placeholder="Search case SSID, suspect IP, fingerprint MAC, vendor, alias, port..."/>
      <span id="gs-match-count" class="gs-count"></span>
    </div>
    <div class="gs-pills">
      <button type="button" data-role="none" class="gs-pill active" data-tag="ALL">All Profiles</button>
      {% for tag in used_tags %}
        <button type="button" data-role="none" class="gs-pill" data-tag="{{ tag }}">{{ tag }}</button>
      {% endfor %}
    </div>
  </div>

  {% if lans %}
    {% for lan in lans %}
      <details class="gs-lan" data-lan-text="{{ (lan.ssid ~ ' ' ~ lan.bssid ~ ' ' ~ lan.cidr) | lower }}">
        <summary class="gs-lan-sum">
          <div>
            <span class="gs-case-title"><span class="gs-caret">&#9656;</span>CASE: {{ lan.ssid }}</span>
            <span class="gs-muted">({{ lan.bssid or 'n/a' }} · CH {{ lan.channel }} · {{ lan.rssi }} dBm)</span><br/>
            <span class="gs-muted">TURF: {{ lan.cidr }} · FILED: {{ lan.scanned_at }}</span>
          </div>
          <div>
            <span class="gs-stamp">{{ lan.devices | length }} SUSPECT{{ '' if (lan.devices | length) == 1 else 'S' }}</span>
            {% for t, c in lan.tag_counts.items() %}
              <span class="gs-mini gs-t-{{ tag_cls(t) }}">{{ c }} {{ t }}</span>
            {% endfor %}
          </div>
        </summary>
        <div class="gs-lan-meta">
          <span class="gs-muted">
            DOSSIER: {{ save_dir }}/{{ lan.id }}.json · KINGPIN (GW): {{ lan.gateway or '?' }} · COVER IP: {{ lan.local_ip or '?' }}
          </span>
          <div>
            <a class="gs-btn alt" href="/plugins/gumshoe/lan/{{ lan.id }}" target="_blank">Raw Dossier</a>
            <form method="POST" action="/plugins/gumshoe/delete" onsubmit="return confirm('Shred dossier for {{ lan.ssid | replace("'", "") }}?');">
              <input type="hidden" name="csrf_token" value="{{ csrf_token() }}"/>
              <input type="hidden" name="id" value="{{ lan.id }}"/>
              <button class="gs-btn warn" data-role="none" type="submit">Shred Case</button>
            </form>
          </div>
        </div>
        <div class="gs-table-wrap">
          <table class="gs-table">
            <thead>
              <tr>
                <th>Profile</th>
                <th>IP Address</th>
                <th>Fingerprint (MAC / Vendor)</th>
                <th>Known Alias &amp; Intel</th>
                <th>Open Doors</th>
              </tr>
            </thead>
            <tbody>
              {% for dev in lan.devices %}
                <tr class="gs-row" data-tag="{{ dev.tag }}" data-text="{{ (lan.ssid ~ ' ' ~ dev.tag ~ ' ' ~ dev.ip ~ ' ' ~ dev.mac ~ ' ' ~ dev.vendor ~ ' ' ~ dev.hostname ~ ' ' ~ (dev.banners.get('http', '')) ~ ' ' ~ (dev.banners.get('ssh', '')) ~ ' ' ~ (dev.ports | join(' ')) ~ ' ' ~ (dev.services | join(' '))) | lower }}">
                  <td>
                    <span class="gs-tag gs-t-{{ tag_cls(dev.tag) }}">{{ dev.tag }}</span><br/>
                    <span class="gs-muted">{{ dev.reason }}</span>
                  </td>
                  <td>
                    <strong>{{ dev.ip }}</strong>
                    {% if dev.ip == lan.gateway %}<span class="gs-chip">GW</span>{% endif %}
                  </td>
                  <td>
                    {{ dev.mac or '-' }}<br/>
                    <span class="gs-muted">{{ dev.vendor or 'Unknown' }}</span>
                    {% if dev.random_mac %}<br/><span class="gs-chip mask">MASKED MAC</span>{% endif %}
                  </td>
                  <td>
                    {{ dev.hostname or '-' }}
                    {% if dev.banners.get('http') %}<br/><span class="gs-muted">HTTP: {{ dev.banners.get('http') }}</span>{% endif %}
                    {% if dev.banners.get('ssh') %}<br/><span class="gs-muted">SSH: {{ dev.banners.get('ssh') }}</span>{% endif %}
                  </td>
                  <td>
                    {% if dev.ports %}
                      {% for p in dev.ports %}<span class="gs-port">{{ p }}{% if dev.services and dev.services[loop.index0] != (p | string) %}/{{ dev.services[loop.index0] }}{% endif %}</span>{% endfor %}
                    {% else %}
                      <span class="gs-muted">sealed</span>
                    {% endif %}
                  </td>
                </tr>
              {% endfor %}
            </tbody>
          </table>
        </div>
      </details>
    {% endfor %}
  {% else %}
    <div class="gs-empty">
      <strong>(&#9926;_&#9926;)&#8981; Cold vault.</strong><br/>
      No case dossiers filed in <code>{{ save_dir }}</code> yet. Once <code>gumshoe</code> slips into a strong cracked AP, each LAN dossier will appear here.
    </div>
  {% endif %}
</div>
{% endblock %}
{% block script %}
(function() {
  var activeTag = 'ALL';
  var searchEl = document.getElementById('gs-search');
  var countEl = document.getElementById('gs-match-count');
  var pills = document.querySelectorAll('.gs-pill');
  var lans = document.querySelectorAll('details.gs-lan');

  function applyFilter() {
    var q = (searchEl ? searchEl.value : '').trim().toLowerCase();
    var totalVisibleRows = 0;
    var totalVisibleLans = 0;
    for (var i = 0; i < lans.length; i++) {
      var lan = lans[i];
      var rows = lan.querySelectorAll('.gs-row');
      var visible = 0;
      for (var j = 0; j < rows.length; j++) {
        var row = rows[j];
        var matchTag = (activeTag === 'ALL' || row.getAttribute('data-tag') === activeTag);
        var matchText = (!q || (row.getAttribute('data-text') || '').indexOf(q) !== -1);
        var show = matchTag && matchText;
        row.style.display = show ? '' : 'none';
        if (show) visible++;
      }
      var lanMatch = (activeTag === 'ALL' && (!q || (lan.getAttribute('data-lan-text') || '').indexOf(q) !== -1));
      var showLan = (visible > 0 || lanMatch);
      lan.style.display = showLan ? '' : 'none';
      if (showLan) {
        totalVisibleLans++;
        totalVisibleRows += visible;
      }
      if ((q || activeTag !== 'ALL') && visible > 0) {
        lan.open = true;
      }
    }
    if (countEl) {
      countEl.textContent = (q || activeTag !== 'ALL')
        ? (totalVisibleLans + ' case(s) · ' + totalVisibleRows + ' suspect(s)')
        : '';
    }
  }

  if (searchEl) searchEl.addEventListener('input', applyFilter);
  for (var p = 0; p < pills.length; p++) {
    pills[p].addEventListener('click', function() {
      for (var k = 0; k < pills.length; k++) pills[k].classList.remove('active');
      this.classList.add('active');
      activeTag = this.getAttribute('data-tag') || 'ALL';
      applyFilter();
    });
  }
  var ex = document.getElementById('gs-expand');
  var co = document.getElementById('gs-collapse');
  if (ex) ex.addEventListener('click', function() { for (var i = 0; i < lans.length; i++) lans[i].open = true; });
  if (co) co.addEventListener('click', function() { for (var i = 0; i < lans.length; i++) lans[i].open = false; });
})();
{% endblock %}
"""


class Gumshoe(plugins.Plugin):
    __author__ = "IceNaito"
    __version__ = "1.1.0"
    __license__ = "GPL3"
    __description__ = "Noir detective LAN recon plugin: saves one JSON dossier per cracked network in /home/pi/gumshoe, profiles suspects via system OUI/services databases, and drops detective quips on e-ink."
    __defaults__ = {
        "enabled": False,
        "save_dir": "/home/pi/gumshoe",
        "potfile": "/home/pi/handshakes/wpa-sec.cracked.potfile",
        "handshakes_dir": "/home/pi/handshakes",
        "use_pcap_cracked": True,
        "sta_iface": "wlan0",
        "min_rssi": -85,
        "cooldown_sec": 21600,
        "fail_cooldown_sec": 900,
        "port_timeout": 0.55,
        "concurrency": 24,
        "skip_ssids": [],
    }

    def __init__(self):
        # Never read self.options in __init__ (injected after Plugin.__init_subclass__).
        self.options = dict()
        self.access_points = []
        self._scan_lock = threading.Lock()
        self._active_recon = False
        self._unloading = False
        self._state_label = "idle"
        self._cooldowns = None
        self._orig_hostname = self._read_system_hostname()

    @staticmethod
    def _read_system_hostname() -> str:
        try:
            text = Path("/etc/hostname").read_text(encoding="utf-8").strip()
            if text:
                return text
        except OSError:
            pass
        try:
            return socket.gethostname() or "pide"
        except OSError:
            return "pide"

    def _opt(self, key: str):
        return (self.options or {}).get(key, self.__defaults__.get(key))

    def _save_dir(self) -> str:
        return str(self._opt("save_dir"))

    def _init_cooldowns(self) -> StatusFile:
        save_dir = self._save_dir()
        os.makedirs(save_dir, exist_ok=True)
        path = os.path.join(save_dir, ".cooldowns.json")
        try:
            sf = StatusFile(path, data_format="json")
        except JSONDecodeError:
            os.remove(path)
            sf = StatusFile(path, data_format="json")
        if not isinstance(sf.data, dict):
            sf.data = {}
        return sf

    def _get_cooldowns(self) -> StatusFile:
        if self._cooldowns is None:
            self._cooldowns = self._init_cooldowns()
        return self._cooldowns

    def _say(self, agent, stage: str, **fmt):
        self._state_label = "idle" if stage in ("found", "empty", "failed") else stage
        prof = load_profiles()
        voice = prof.get("voice", _FALLBACK_PROFILES["voice"])
        face = (voice.get("faces") or {}).get(stage) or getattr(faces, "DEBUG", "(#__#)")
        lines = (voice.get("lines") or {}).get(stage) or []
        template = random.choice(lines) if lines else "Snooping {ssid} ..."
        try:
            status_msg = template.format(**fmt)
        except Exception:
            status_msg = template

        view = None
        if agent is not None and hasattr(agent, "view"):
            try:
                view = agent.view()
            except Exception:
                view = None
        if view is None:
            try:
                import pwnagotchi.ui.view as pwn_view
                view = getattr(pwn_view, "ROOT", None)
            except Exception:
                view = None
        if view is None:
            return
        try:
            view.set("face", face)
            view.set("status", status_msg)
            view.update(force=True)
        except Exception as exc:
            logging.debug("[gumshoe] e-ink update skipped: %s", exc)

    def on_loaded(self):
        try:
            if AVAILABLE_PROFILES_PATH.is_file():
                need_copy = not DEFAULT_PROFILES_PATH.is_file() or (
                    AVAILABLE_PROFILES_PATH.stat().st_mtime > DEFAULT_PROFILES_PATH.stat().st_mtime
                )
                if need_copy:
                    import shutil
                    DEFAULT_PROFILES_PATH.parent.mkdir(parents=True, exist_ok=True)
                    shutil.copyfile(AVAILABLE_PROFILES_PATH, DEFAULT_PROFILES_PATH)
        except OSError as exc:
            logging.debug("[gumshoe] profiles sync skipped: %s", exc)
        self._cooldowns = self._init_cooldowns()
        lans = list_lan_records(self._save_dir())
        logging.info("[gumshoe] loaded v%s (saved dossiers: %d in %s)", self.__version__, len(lans), self._save_dir())

    def on_unload(self, ui):
        self._unloading = True
        with ui._lock:
            try:
                ui.remove_element("woop_woop")
            except Exception:
                pass
        logging.info("[gumshoe] unloaded")

    def _select_target_ap(self) -> dict | None:
        if not self.access_points:
            return None
        creds = load_cracked_credentials(
            str(self._opt("potfile")),
            str(self._opt("handshakes_dir")),
            bool(self._opt("use_pcap_cracked")),
        )
        by_bssid, by_ssid = creds["by_bssid"], creds["by_ssid"]
        min_rssi = int(self._opt("min_rssi"))
        skip_ssids = {str(s).lower() for s in (self._opt("skip_ssids") or [])}
        cooldowns = self._get_cooldowns().data or {}
        now = time.time()

        candidates = []
        for ap in self.access_points:
            if not isinstance(ap, dict):
                continue
            ssid = str(ap.get("hostname", "") or "")
            bssid = normalize_mac(ap.get("mac", "") or ap.get("bssid", ""))
            rssi = int(ap.get("rssi", -999))
            channel = int(ap.get("channel", 1) or 1)
            if not ssid or rssi < min_rssi or ssid.lower() in skip_ssids:
                continue
            password = ""
            if bssid and bssid in by_bssid:
                password = by_bssid[bssid]["password"]
            elif ssid in by_ssid:
                password = by_ssid[ssid]
            if not password:
                continue
            key = bssid or ssid
            if now < float(cooldowns.get(key, 0)):
                continue
            candidates.append({
                "key": key, "ssid": ssid, "bssid": bssid,
                "channel": channel, "rssi": rssi, "password": password,
            })

        if not candidates:
            return None
        candidates.sort(key=lambda item: item["rssi"], reverse=True)
        return candidates[0]

    def _set_cooldown(self, key: str, seconds: int):
        sf = self._get_cooldowns()
        data = dict(sf.data or {})
        data[key] = time.time() + seconds
        sf.update(data)

    def _get_mon_commands(self, agent) -> tuple[str, str]:
        mon_start, mon_stop = "/usr/bin/monstart", "/usr/bin/monstop"
        if agent is not None and hasattr(agent, "config"):
            try:
                main_cfg = (agent.config() or {}).get("main", {})
                mon_start = main_cfg.get("mon_start_cmd", mon_start) or mon_start
                mon_stop = main_cfg.get("mon_stop_cmd", mon_stop) or mon_stop
            except Exception:
                pass
        return (str(mon_start), str(mon_stop))

    def _read_ipv4_and_gateway(self, iface: str) -> tuple[str, str]:
        addr_res = _run_cmd(["ip", "-4", "-o", "addr", "show", "dev", iface], timeout=5)
        match = re.search(r"\binet\s+(\d+\.\d+\.\d+\.\d+/\d+)", addr_res.stdout or "")
        cidr = match.group(1) if match else ""
        route_res = _run_cmd(["ip", "-4", "route", "show", "dev", iface], timeout=5)
        gw_match = re.search(r"^default\s+via\s+(\d+\.\d+\.\d+\.\d+)", route_res.stdout or "", re.MULTILINE)
        gateway = gw_match.group(1) if gw_match else ""
        return (cidr, gateway)

    def _cleanup_station(self, agent, mon_start: str, sta_iface: str):
        for pf in ("/tmp/gumshoe_dhclient.pid", "/tmp/gumshoe_wpa.pid"):
            if os.path.isfile(pf):
                try:
                    pid_str = Path(pf).read_text(encoding="utf-8").strip()
                    if pid_str.isdigit():
                        os.kill(int(pid_str), 15)
                except OSError:
                    pass
        _run_cmd(["dhclient", "-r", sta_iface], timeout=5)
        _run_cmd(["killall", "wpa_supplicant"], timeout=5)
        _run_cmd(["killall", "dhclient"], timeout=5)
        for tmp in (
            "/tmp/gumshoe_wpa.conf",
            "/tmp/gumshoe_wpa.pid",
            "/tmp/gumshoe_dhclient.pid",
            "/tmp/gumshoe_dhclient.leases",
        ):
            try:
                if os.path.exists(tmp):
                    os.unlink(tmp)
            except OSError:
                pass
        if self._orig_hostname:
            _run_cmd(["hostname", self._orig_hostname], timeout=5)
        _run_cmd([mon_start], timeout=20)
        if not os.path.exists("/sys/class/net/wlan0mon"):
            phy_res = _run_cmd(["iw", "phy"], timeout=5)
            if phy_res.stdout:
                parts = phy_res.stdout.splitlines()[0].split()
                if len(parts) >= 2:
                    _run_cmd(["iw", "phy", parts[1], "interface", "add", "wlan0mon", "type", "monitor"], timeout=8)
                    _run_cmd(["ip", "link", "set", "wlan0mon", "up"], timeout=5)
        try:
            agent.run("wifi.recon on")
        except Exception as exc:
            logging.debug("[gumshoe] agent.run(wifi.recon on) failed: %s", exc)

    @contextlib.contextmanager
    def _pause_agent_activity(self, agent):
        recon_thread = threading.current_thread()
        orig_run = getattr(agent, "run", None) if agent is not None else None
        had_own_run = "run" in getattr(agent, "__dict__", {}) if agent is not None else False

        view = None
        if agent is not None and hasattr(agent, "view"):
            try:
                view = agent.view()
            except Exception:
                view = None
        if view is None:
            try:
                import pwnagotchi.ui.view as pwn_view
                view = getattr(pwn_view, "ROOT", None)
            except Exception:
                view = None
        orig_view_set = getattr(view, "set", None) if view is not None else None
        had_own_set = "set" in getattr(view, "__dict__", {}) if view is not None else False

        if orig_run is not None and callable(orig_run):
            def _guarded_run(cmd, *args, **kwargs):
                if threading.current_thread() is not recon_thread and str(cmd).strip().startswith("wifi."):
                    return {"success": True}
                return orig_run(cmd, *args, **kwargs)

            agent.run = _guarded_run

        if orig_view_set is not None and callable(orig_view_set):
            def _guarded_set(key, value):
                if threading.current_thread() is not recon_thread and key in ("face", "status"):
                    return None
                return orig_view_set(key, value)

            view.set = _guarded_set

        try:
            yield
        finally:
            if agent is not None and orig_run is not None:
                if had_own_run:
                    agent.run = orig_run
                else:
                    getattr(agent, "__dict__", {}).pop("run", None)
            if view is not None and orig_view_set is not None:
                if had_own_set:
                    view.set = orig_view_set
                else:
                    getattr(view, "__dict__", {}).pop("set", None)

    def _run_recon_cycle(self, agent, target: dict):
        if not self._scan_lock.acquire(blocking=False):
            return
        self._active_recon = True
        ssid, key, channel = target["ssid"], target["key"], target["channel"]
        sta_iface = str(self._opt("sta_iface"))
        mon_start, mon_stop = self._get_mon_commands(agent)
        cooldown_sec = int(self._opt("cooldown_sec"))
        fail_cooldown_sec = int(self._opt("fail_cooldown_sec"))

        with self._pause_agent_activity(agent):
            try:
                self._say(agent, "joining", ssid=ssid)
                logging.info("[gumshoe] starting recon on %s (%s, ch%d, rssi %d)", ssid, key, channel, target["rssi"])
                try:
                    agent.run("wifi.recon off")
                except Exception as exc:
                    logging.debug("[gumshoe] agent.run(wifi.recon off) failed: %s", exc)

                _run_cmd([mon_stop], timeout=20)
                _run_cmd(["killall", "wpa_supplicant"], timeout=5)
                _run_cmd(["ip", "link", "set", sta_iface, "down"], timeout=5)
                random_mac = "02:%02x:%02x:%02x:%02x:%02x" % tuple(random.randint(0, 255) for _ in range(5))
                _run_cmd(["ip", "link", "set", sta_iface, "address", random_mac], timeout=5)
                stealth_name = random.choice(_COVER_PREFIXES) + "".join(
                    random.choice(string.ascii_lowercase + string.digits) for _ in range(4)
                )
                _run_cmd(["hostname", stealth_name], timeout=5)
                _run_cmd(["ip", "link", "set", sta_iface, "up"], timeout=5)

                conf_path = "/tmp/gumshoe_wpa.conf"
                fd = os.open(conf_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
                with os.fdopen(fd, "w", encoding="utf-8") as fh:
                    fh.write(build_wpa_supplicant_conf(ssid, target["password"]))

                _run_cmd(
                    ["wpa_supplicant", "-B", "-i", sta_iface, "-c", conf_path, "-P", "/tmp/gumshoe_wpa.pid"],
                    timeout=10,
                )

                associated = False
                for _ in range(10):
                    if self._unloading:
                        raise RuntimeError("Plugin unloading")
                    if "Connected to" in (_run_cmd(["iw", "dev", sta_iface, "link"], timeout=5).stdout or ""):
                        associated = True
                        break
                    time.sleep(1.0)
                if not associated:
                    raise RuntimeError("Association timed out")

                self._say(agent, "dhcp", ssid=ssid)
                _run_cmd(
                    ["dhclient", "-1", "-pf", "/tmp/gumshoe_dhclient.pid", "-lf", "/tmp/gumshoe_dhclient.leases", sta_iface],
                    timeout=15,
                )

                cidr, gateway = self._read_ipv4_and_gateway(sta_iface)
                if not cidr:
                    raise RuntimeError("DHCP lease failed")
                local_ip = str(ipaddress.IPv4Interface(cidr).ip)

                self._say(agent, "scanning", ssid=ssid, ip=local_ip)
                scan_cidr, devices = scan_network(
                    iface=sta_iface, cidr=cidr, gateway_ip=gateway,
                    port_timeout=float(self._opt("port_timeout")),
                    concurrency=int(self._opt("concurrency")),
                    ap_bssid=target["bssid"],
                )

                rec_id = lan_record_id(ssid, target["bssid"])
                record = {
                    "id": rec_id,
                    "ssid": ssid,
                    "bssid": target["bssid"],
                    "channel": channel,
                    "rssi": target["rssi"],
                    "local_ip": local_ip,
                    "gateway": gateway,
                    "cidr": scan_cidr,
                    "scanned_at": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d %H:%M UTC"),
                    "tag_counts": count_tags(devices),
                    "devices": devices,
                }
                saved_path = save_lan_record(self._save_dir(), record)
                self._set_cooldown(key, cooldown_sec)
                summary = summarize_tags(devices)
                logging.info("[gumshoe] saved %s (%d devices: %s)", saved_path, len(devices), summary)
                if devices:
                    self._say(
                        agent, "found", ssid=ssid, count=len(devices),
                        plural="" if len(devices) == 1 else "s", summary=summary,
                    )
                else:
                    self._say(agent, "empty", ssid=ssid)
                time.sleep(3.0)
            except Exception as exc:
                logging.warning("[gumshoe] recon failed on %s: %s", ssid, exc)
                self._set_cooldown(key, fail_cooldown_sec)
                self._say(agent, "failed", ssid=ssid)
                time.sleep(1.5)
            finally:
                self._say(agent, "leaving", ssid=ssid)
                self._cleanup_station(agent, mon_start, sta_iface)
                self._state_label = "idle"
                self._active_recon = False
                self._scan_lock.release()

    def _maybe_recon(self, agent):
        if self._unloading or self._active_recon or self._scan_lock.locked():
            return
        target = self._select_target_ap()
        if target is not None:
            self._run_recon_cycle(agent, target)

    def on_wifi_update(self, agent, access_points):
        self.access_points = list(access_points or [])
        self._maybe_recon(agent)

    def on_bored(self, agent):
        self._maybe_recon(agent)

    def on_webhook(self, path, request):
        from flask import abort, jsonify, redirect, render_template_string

        save_dir = self._save_dir()
        subpath = (path or "").strip("/")

        if subpath == "json":
            lans = list_lan_records(save_dir)
            return jsonify({
                "state": self._state_label,
                "active": self._active_recon,
                "save_dir": save_dir,
                "total_lans": len(lans),
                "total_devices": sum(len(l.get("devices", [])) for l in lans),
                "lans": lans,
            })

        if subpath.startswith("lan/"):
            lan_id = subpath.split("/", 1)[1]
            if not _LAN_ID_RE.fullmatch(lan_id):
                abort(400)
            target = Path(save_dir) / f"{lan_id}.json"
            if not target.is_file():
                abort(404)
            return jsonify(json.loads(target.read_text(encoding="utf-8")))

        if subpath == "reset-cooldowns" and request.method == "POST":
            self._get_cooldowns().update({})
            return redirect("/plugins/gumshoe")

        if subpath == "delete" and request.method == "POST":
            lan_id = request.form.get("id", "").strip()
            if _LAN_ID_RE.fullmatch(lan_id):
                target = Path(save_dir) / f"{lan_id}.json"
                bssid = ""
                if target.is_file():
                    try:
                        bssid = json.loads(target.read_text(encoding="utf-8")).get("bssid", "")
                    except (OSError, json.JSONDecodeError):
                        pass
                    target.unlink()
                if bssid:
                    sf = self._get_cooldowns()
                    data = dict(sf.data or {})
                    data.pop(normalize_mac(bssid), None)
                    sf.update(data)
            return redirect("/plugins/gumshoe")

        if subpath == "delete-all" and request.method == "POST":
            base = Path(save_dir)
            if base.is_dir():
                for p in base.glob("*.json"):
                    if not p.name.startswith("."):
                        try:
                            p.unlink()
                        except OSError:
                            pass
            self._get_cooldowns().update({})
            return redirect("/plugins/gumshoe")

        lans = list_lan_records(save_dir)
        used_tags_set = {dev.get("tag", "Unknown") for lan in lans for dev in lan.get("devices", [])}
        used_tags = [t for t in _ALL_TAGS if t in used_tags_set]
        total_devices = sum(len(l.get("devices", [])) for l in lans)

        return render_template_string(
            WEB_TEMPLATE,
            state_label=self._state_label,
            save_dir=save_dir,
            lans=lans,
            total_devices=total_devices,
            used_tags=used_tags,
        )
