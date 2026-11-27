#!/usr/bin/env python3
"""
Linklemo camera WiFi provisioning tool.

Usage:
  1. Put camera in AP mode (hold button until indicator blinks)
  2. Connect YOUR computer to the camera's WiFi hotspot
  3. Run:  python3 linklemo_wifi_setup.py scan --ap-password 12345678
     (finds camera + lists nearby WiFi networks)
  4. Run:  python3 linklemo_wifi_setup.py configure "MyHomeWiFi" "MyPassword" --ap-password 12345678
     (tells camera to connect to your home network)

Protocol reverse-engineered from com.xcthings.fchan / com.xcthings.llcam.
Wire format: pprpc/packets.FixHeader over UDP port 20190.

Packet layout:
  [0x55][0xAA][types(1)][flag(1)][length_hi(1)][length_lo(1)]  ← FixHeader (6 bytes)
  [...payload (length bytes)...]                                ← JSON body
  [crc16_hi(1)][crc16_lo(1)]                                   ← CRC16-CCITT of payload

  types: packet kind  (4 = CustomerPacket / JSON command, default in app)
  flag:  bit0 = direction (0=request, 1=response), bits1-7 = sequence

Discovery (LinklemoDiscovery) payload — camera validates AP password before responding:
  {"ssid": "<camera_ap_ssid>", "password": "<camera_ap_password>"}

JSON payloads:
  GetwifilistReq  →  {"channel": 0}   (or {"ssid":..., "password":..., "channel": 0})
  SetwifiReq      →  {"ssid": "...", "password": "...", "vcode": ""}

Camera AP addresses tried (in order):
  192.168.9.1, 192.168.9.252, 192.168.9.254, broadcast 255.255.255.255
"""

import socket
import struct
import json
import time
import sys
import argparse
import ipaddress
import subprocess

# ── Protocol constants ────────────────────────────────────────────────────────

MAGIC         = 0x55AA
CAMERA_PORT   = 20190          # 0x4ede

# types byte values inferred from packet name strings in libgojni.so
# HBPacket=?, CmdPacket=?, CustomerPacket=4 (Java default), AVPacket=...
PKT_CUSTOMER  = 0x04           # CustomerPacket / JSON data — default in app

# flag byte: bit0=direction (0=req, 1=resp), bits 7-1=seq
FLAG_REQUEST  = 0x00

# Candidate AP gateway IPs (hardcoded in libgojni.so + DHCP gateway)
AP_CANDIDATE_IPS = [
    "192.168.9.1",
    "192.168.9.252",
    "192.168.9.254",
    "192.168.9.2",
]

TIMEOUT_S = 5.0

# Camera AP credentials — used by LinklemoDiscovery to authenticate.
# The camera validates the AP password before responding to any provisioning packet.
# Override via --ap-ssid / --ap-password CLI args.
AP_SSID     = ""   # e.g. "LLM_0A16_02638B"  (auto-detected from network if empty)
AP_PASSWORD = ""   # e.g. "12345678"


# ── CRC16-CCITT (polynomial 0x1021, init 0xFFFF) ─────────────────────────────

def crc16_ccitt(data: bytes) -> int:
    crc = 0xFFFF
    for byte in data:
        crc ^= byte << 8
        for _ in range(8):
            crc = ((crc << 1) ^ 0x1021) if (crc & 0x8000) else (crc << 1)
            crc &= 0xFFFF
    return crc


def crc16_ibm(data: bytes) -> int:
    """Alternative: CRC16-IBM (poly 0x8005) — fallback if CCITT fails."""
    crc = 0x0000
    for byte in data:
        crc ^= byte
        for _ in range(8):
            crc = ((crc >> 1) ^ 0xA001) if (crc & 0x0001) else (crc >> 1)
    return crc


# ── Packet builder / parser ───────────────────────────────────────────────────

def build_packet(payload: dict,
                 pkt_type: int = PKT_CUSTOMER,
                 flag: int = FLAG_REQUEST,
                 crc_fn=crc16_ccitt) -> bytes:
    body = json.dumps(payload, separators=(',', ':')).encode('utf-8')
    header = struct.pack('>HBBH', MAGIC, pkt_type, flag, len(body))
    crc = crc_fn(body)
    return header + body + struct.pack('>H', crc)


def parse_packet(data: bytes):
    """Return dict with decoded fields, or None if invalid magic/length."""
    if len(data) < 8:
        return None
    magic, pkt_type, flag, length = struct.unpack('>HBBH', data[:6])
    if magic != MAGIC:
        return None
    if len(data) < 6 + length + 2:
        return None
    payload_bytes = data[6:6 + length]
    crc_rx = struct.unpack('>H', data[6 + length:6 + length + 2])[0]
    return {
        'pkt_type': pkt_type,
        'flag':     flag,
        'direct':   flag & 0x01,
        'seq':      (flag >> 1) & 0x7F,
        'length':   length,
        'payload':  payload_bytes,
        'crc_rx':   crc_rx,
        'crc_ccitt': crc16_ccitt(payload_bytes),
        'crc_ibm':   crc16_ibm(payload_bytes),
    }


def try_parse_json(payload_bytes: bytes):
    try:
        return json.loads(payload_bytes.decode('utf-8'))
    except Exception:
        return None


# ── Network helpers ───────────────────────────────────────────────────────────

def detect_gateway() -> str | None:
    """Try to read the default gateway IP from the OS routing table."""
    try:
        out = subprocess.check_output(
            ['ip', 'route', 'show', 'default'], text=True, timeout=3)
        for token in out.split():
            if token not in ('default', 'via', 'dev', 'proto', 'metric', 'src'):
                try:
                    addr = ipaddress.ip_address(token)
                    if addr.is_private:
                        return str(addr)
                except ValueError:
                    pass
    except Exception:
        pass
    return None


def send_udp(sock: socket.socket,
             target_ip: str,
             payload: dict,
             pkt_type: int = PKT_CUSTOMER,
             verbose: bool = True) -> bytes | None:
    """Build + send a packet, wait for a reply. Returns raw reply bytes."""
    pkt = build_packet(payload, pkt_type)
    if verbose:
        body = json.dumps(payload, separators=(',', ':')).encode()
        print(f"    → {target_ip}:{CAMERA_PORT}  hex=[{pkt.hex()}]  json={body.decode()}")
    try:
        sock.sendto(pkt, (target_ip, CAMERA_PORT))
        data, addr = sock.recvfrom(65535)
        if verbose:
            print(f"    ← {addr}  hex=[{data.hex()}]")
        return data
    except socket.timeout:
        if verbose:
            print(f"    ✗ no reply from {target_ip} (timeout)")
        return None


def open_udp_socket(bind_port: int = 0, timeout: float = TIMEOUT_S) -> socket.socket:
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.settimeout(timeout)
    sock.bind(('', bind_port))
    return sock


# ── Discovery ─────────────────────────────────────────────────────────────────

def _detect_ap_ssid() -> str:
    """Try to detect the camera AP SSID from the connected WiFi interface."""
    try:
        out = subprocess.check_output(
            ['iw', 'dev'], text=True, timeout=3)
        for line in out.splitlines():
            line = line.strip()
            if line.startswith('ssid '):
                ssid = line[5:].strip()
                if ssid.startswith('LLM') or ssid.startswith('IPC') or ssid.startswith('XC'):
                    return ssid
    except Exception:
        pass
    return ""


def _discovery_payloads(ap_ssid: str = "", ap_password: str = "") -> list:
    """
    Build ordered list of discovery payloads to try.
    LinklemoDiscovery authenticates using the camera's own AP SSID + password.
    """
    candidates = []
    if ap_ssid and ap_password:
        # Primary: authenticated discovery (LinklemoDiscovery format)
        candidates.append({"ssid": ap_ssid, "password": ap_password})
        candidates.append({"ssid": ap_ssid, "password": ap_password, "channel": 0})
        candidates.append({"ssid": ap_ssid, "pwd": ap_password})
        candidates.append({"ssid": ap_ssid, "passwd": ap_password})
    if ap_ssid:
        candidates.append({"ssid": ap_ssid})
    # Fallback: unauthenticated
    candidates.append({"channel": 0})
    candidates.append({})
    return candidates


def discover_camera(verbose: bool = True,
                    ap_ssid: str = "",
                    ap_password: str = "") -> str | None:
    """
    Broadcast LinklemoDiscovery packets on port 20190 and collect replies.
    The camera authenticates via its own AP SSID + password in the payload.
    Returns the first responding camera IP, or None.
    """
    ap_ssid     = ap_ssid     or AP_SSID     or _detect_ap_ssid()
    ap_password = ap_password or AP_PASSWORD

    gateway = detect_gateway()
    if gateway:
        if verbose:
            print(f"[*] Default gateway: {gateway}")
        if gateway not in AP_CANDIDATE_IPS:
            AP_CANDIDATE_IPS.insert(0, gateway)

    if verbose:
        print(f"[*] Scanning for camera on AP subnet (port {CAMERA_PORT})…")
        if ap_ssid:
            print(f"[*] Using AP SSID={ap_ssid!r}  password={'*'*len(ap_password) if ap_password else '(none)'}")

    payloads = _discovery_payloads(ap_ssid, ap_password)

    with open_udp_socket(bind_port=CAMERA_PORT) as sock:
        for target in AP_CANDIDATE_IPS + ['255.255.255.255']:
            for payload in payloads:
                raw = send_udp(sock, target, payload, verbose=verbose)
                if raw is None:
                    continue
                pkt = parse_packet(raw)
                if pkt:
                    src_ip = target if target != '255.255.255.255' else '(broadcast reply)'
                    print(f"[+] Camera found at: {src_ip}")
                    body = try_parse_json(pkt['payload'])
                    if body:
                        print(f"    Response: {json.dumps(body, indent=2)}")
                    return target

    # Listen passively for any beacon the camera might broadcast
    print("[*] Listening for camera beacon on port 20190 (5 s)…")
    try:
        with open_udp_socket(bind_port=CAMERA_PORT, timeout=5.0) as sock:
            data, addr = sock.recvfrom(65535)
            print(f"[+] Received broadcast from {addr}: {data.hex()}")
            pkt = parse_packet(data)
            if pkt:
                body = try_parse_json(pkt['payload'])
                if body:
                    print(f"    Body: {json.dumps(body, indent=2)}")
            return addr[0]
    except socket.timeout:
        pass

    return None


# ── WiFi list ─────────────────────────────────────────────────────────────────

def get_wifi_list(camera_ip: str, verbose: bool = True,
                  ap_ssid: str = "", ap_password: str = "") -> list:
    """
    Send GetwifilistReq → return list of {ssid, qos} dicts.
    GetwifilistReq: {channel: 0}   (channel=0 means scan all channels)
    GetwifilistResp: {result: [...], error_msg: ""}
    """
    ap_ssid     = ap_ssid     or AP_SSID
    ap_password = ap_password or AP_PASSWORD

    # Try auth-bearing payload first, fall back to plain
    if ap_ssid and ap_password:
        getwifi_payload = {"ssid": ap_ssid, "password": ap_password, "channel": 0}
    else:
        getwifi_payload = {"channel": 0}

    print(f"\n[*] Requesting WiFi scan from {camera_ip}…")
    with open_udp_socket() as sock:
        raw = send_udp(sock, camera_ip, getwifi_payload, verbose=verbose)
        if raw is None and ap_ssid and ap_password:
            # Retry with plain payload
            raw = send_udp(sock, camera_ip, {"channel": 0}, verbose=verbose)
    if raw is None:
        return []
    pkt = parse_packet(raw)
    if not pkt:
        print(f"[-] Could not parse response (hex: {raw.hex()})")
        return []
    body = try_parse_json(pkt['payload'])
    if not body:
        print(f"[-] Response payload is not JSON: {pkt['payload']}")
        return []
    networks = body.get('result', body.get('wifiList', body.get('wifi_list', [])))
    if isinstance(networks, str):
        # Sometimes result is a JSON string embedded inside JSON
        try:
            networks = json.loads(networks)
        except Exception:
            networks = []
    return networks


# ── WiFi configure ────────────────────────────────────────────────────────────

def set_wifi(camera_ip: str,
             ssid: str,
             password: str,
             vcode: str = "",
             verbose: bool = True) -> bool:
    """
    Send SetwifiReq to tell the camera which WiFi network to join.
    SetwifiReq: {ssid, password, vcode}
    SetwifiResp: {result: 0, error_msg: ""}   (result=0 means OK)
    """
    payload = {
        "ssid":     ssid,
        "password": password,
        "vcode":    vcode,
    }
    print(f"\n[*] Sending WiFi config to {camera_ip}…")
    print(f"    SSID:     {ssid}")
    print(f"    Password: {'*' * len(password)}")

    with open_udp_socket(timeout=10.0) as sock:
        raw = send_udp(sock, camera_ip, payload, verbose=verbose)
    if raw is None:
        return False
    pkt = parse_packet(raw)
    if not pkt:
        print(f"[-] Could not parse response (hex: {raw.hex()})")
        return False
    body = try_parse_json(pkt['payload'])
    if body:
        result = body.get('result', -1)
        errmsg = body.get('error_msg', '')
        if result == 0:
            print(f"[+] Camera accepted WiFi config!  result={result}")
            return True
        else:
            print(f"[-] Camera rejected config.  result={result}  error_msg={errmsg!r}")
    else:
        print(f"[-] Response payload is not JSON: {pkt['payload']}")
    return False


# ── Sniffer (debug) ───────────────────────────────────────────────────────────

def sniff(duration: float = 30.0):
    """
    Listen on UDP 20190 and pretty-print every packet received.
    Useful when running the official app to capture the exact wire format.
    """
    print(f"[*] Sniffing UDP port {CAMERA_PORT} for {duration:.0f} s…")
    print("    (connect official app to camera AP in another window)\n")
    deadline = time.monotonic() + duration
    with open_udp_socket(bind_port=CAMERA_PORT, timeout=1.0) as sock:
        while time.monotonic() < deadline:
            try:
                data, addr = sock.recvfrom(65535)
            except socket.timeout:
                continue
            print(f"[{time.strftime('%H:%M:%S')}] {addr[0]}:{addr[1]}  {len(data)} bytes")
            print(f"  hex:    {data.hex()}")
            pkt = parse_packet(data)
            if pkt:
                print(f"  magic:  OK (0x55AA)")
                print(f"  type:   0x{pkt['pkt_type']:02X}  flag=0x{pkt['flag']:02X}"
                      f"  dir={'resp' if pkt['direct'] else 'req'}  seq={pkt['seq']}")
                print(f"  length: {pkt['length']}")
                print(f"  crc_rx: 0x{pkt['crc_rx']:04X}  "
                      f"ccitt=0x{pkt['crc_ccitt']:04X}  ibm=0x{pkt['crc_ibm']:04X}")
                body = try_parse_json(pkt['payload'])
                if body:
                    print(f"  json:   {json.dumps(body)}")
                else:
                    print(f"  payload (raw): {pkt['payload'].hex()}")
            else:
                print(f"  *** invalid magic / too short — raw: {data.hex()}")
            print()


# ── Probe (try unknown packet types) ─────────────────────────────────────────

def probe(camera_ip: str):
    """
    Try several types byte values and JSON payloads to find which
    combination triggers a valid camera response.
    """
    print(f"[*] Probing {camera_ip}:{CAMERA_PORT} with multiple packet types…\n")
    payloads = [
        {"channel": 0},
        {"cmd": "getwifilist", "channel": 0},
        {"cmd": "get", "channel": 0},
        {},
    ]
    with open_udp_socket() as sock:
        for ptype in range(0, 8):
            for payload in payloads:
                body_bytes = json.dumps(payload, separators=(',', ':')).encode()
                pkt = build_packet(payload, pkt_type=ptype)
                print(f"  type=0x{ptype:02X}  payload={body_bytes.decode()}")
                try:
                    sock.sendto(pkt, (camera_ip, CAMERA_PORT))
                    data, addr = sock.recvfrom(65535)
                    print(f"  *** RESPONSE from {addr}: {data.hex()}")
                    p = parse_packet(data)
                    if p:
                        j = try_parse_json(p['payload'])
                        print(f"      json: {json.dumps(j) if j else p['payload'].hex()}")
                except socket.timeout:
                    print(f"      (timeout)")
                time.sleep(0.1)


# ── CLI ────────────────────────────────────────────────────────────────────────

def main():
    parser = argparse.ArgumentParser(
        description='Linklemo camera AP-mode WiFi provisioning tool',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__)
    sub = parser.add_subparsers(dest='cmd')

    def add_ap_args(p):
        p.add_argument('--ap-ssid',     default='', metavar='SSID',
                       help='Camera hotspot SSID (e.g. LLM_0A16_02638B, auto-detected if omitted)')
        p.add_argument('--ap-password', default='', metavar='PWD',
                       help='Camera hotspot password (e.g. 12345678)')

    p_scan = sub.add_parser('scan', help='Find camera + list nearby WiFi networks')
    p_scan.add_argument('--ip', help='Camera AP IP (auto-detected if omitted)')
    add_ap_args(p_scan)

    p_cfg = sub.add_parser('configure', help='Set camera WiFi credentials')
    p_cfg.add_argument('ssid', help='Target WiFi SSID')
    p_cfg.add_argument('password', help='Target WiFi password')
    p_cfg.add_argument('--ip', help='Camera AP IP (auto-detected if omitted)')
    p_cfg.add_argument('--vcode', default='', help='Verification code (usually empty)')
    add_ap_args(p_cfg)

    p_sniff = sub.add_parser('sniff', help='Capture raw UDP packets from/to camera (debug)')
    p_sniff.add_argument('--duration', type=float, default=30.0, help='Seconds to listen')

    p_probe = sub.add_parser('probe', help='Brute-force probe packet type values (debug)')
    p_probe.add_argument('--ip', help='Camera AP IP')
    add_ap_args(p_probe)

    args = parser.parse_args()

    if args.cmd == 'scan':
        cam_ip = args.ip or discover_camera(
            ap_ssid=args.ap_ssid, ap_password=args.ap_password)
        if not cam_ip:
            print("[-] Camera not found. Make sure you are connected to the camera's AP hotspot.")
            sys.exit(1)
        networks = get_wifi_list(cam_ip,
                                 ap_ssid=args.ap_ssid, ap_password=args.ap_password)
        if networks:
            print(f"\n[+] Found {len(networks)} WiFi network(s):")
            for i, net in enumerate(networks, 1):
                if isinstance(net, dict):
                    ssid = net.get('ssid', net.get('Ssid', '?'))
                    qos  = net.get('qos',  net.get('Qos',  '?'))
                    print(f"  {i:2}.  SSID: {ssid!r:30s}  signal: {qos}")
                else:
                    print(f"  {i:2}.  {net}")
        else:
            print("[-] No networks returned (or unexpected response format).")
            print("    Try:  python3 linklemo_wifi_setup.py sniff")
            print("    Then run the official app to capture the exact packet format.")

    elif args.cmd == 'configure':
        cam_ip = args.ip or discover_camera(
            verbose=False, ap_ssid=args.ap_ssid, ap_password=args.ap_password)
        if not cam_ip:
            print("[-] Camera not found. Make sure you are connected to the camera's AP hotspot.")
            sys.exit(1)
        ok = set_wifi(cam_ip, args.ssid, args.password, vcode=args.vcode)
        if ok:
            print("\n[+] Done! Camera should now connect to your WiFi network.")
            print("    Disconnect from the camera AP hotspot and reconnect to your home network.")
            print("    The camera will appear on your LAN in ~30 seconds.")
        else:
            print("\n[-] WiFi configuration may have failed.")
            print("    Try running with --verbose or use 'sniff' mode to debug.")

    elif args.cmd == 'sniff':
        sniff(args.duration)

    elif args.cmd == 'probe':
        cam_ip = args.ip or discover_camera(
            verbose=False, ap_ssid=args.ap_ssid, ap_password=args.ap_password)
        if not cam_ip:
            print("[-] Camera not found.")
            sys.exit(1)
        probe(cam_ip)

    else:
        parser.print_help()


if __name__ == '__main__':
    main()
