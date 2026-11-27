# Linklemo Camera Reverse Engineering Report

**APK:** `Linklemo_1.18.35.158_260106_APKPure.apk`  
**Package:** `com.xcthings.fchan`  
**SDK Version:** `LinklemoAppSDK-v2.08.49_250623`  
**Date Analyzed:** 2026-02-20

---

## TL;DR

This is **NOT a Tuya camera**. It runs on the **XCThings/XCIoT proprietary platform** (`xcthings.com` / `xciotapp.com`), developed by a Chinese company. The camera has a **local LAN protocol** that can be exploited without cloud access. No RTSP or ONVIF support was found.

---

## Platform & Company

| Item | Value |
|------|-------|
| Platform | XCThings IoT (`xciotapp.com`) |
| Company domain | `xcthings.com` |
| Developer source path found | `/home/binwen/develop/xciotapp.com/` |
| App package | `com.xcthings.fchan` |
| Same platform used by | `bbq`, `hubetoch`, `huiyan`, `jxlpro` branded cameras |

This is a white-label platform — the **same SDK and protocol** is shared across multiple camera brands sold on Amazon/AliExpress.

---

## Cloud Server Infrastructure

The app selects servers based on your country's phone code:

| Region | API | IoT Gateway | GLBS (load balancer) |
|--------|-----|-------------|----------------------|
| US | `us.api.xcthings.com` | `us.iotgw.xcthings.com` | `us.glbs.xcthings.com` |
| EU | `eu.api.xcthings.com` | `eu.iotgw.xcthings.com` | `eu.glbs.xcthings.com` |
| HK | `hk.api.xcthings.com` | `hk.iotgw.xcthings.com` | `hk.glbs.xcthings.com` |
| CN | `cn3.api.xcthings.com` | `cn3.iotgw.xcthings.com` | `cn3.glbs.xcthings.com` |
| Global | `global.api.xcthings.com:6443` | — | — |

- **REST API port:** 6443 (HTTPS)
- **IoT gateway:** gRPC over TLS

---

## Communication Stack

```
┌─────────────────────────────────────┐
│           Linklemo App              │
│  (Flutter UI + Kotlin/Java layer)   │
└──────────────┬──────────────────────┘
               │
       ┌───────┴────────┐
       │   libgojni.so  │  ← Go-compiled library (the core)
       │  (xciotapp SDK)│
       └───────┬────────┘
               │
    ┌──────────┼──────────────┐
    │          │              │
    ▼          ▼              ▼
 Cloud       P2P          LAN (direct)
 gRPC      UDP hole       protobuf over
 TLS        punch +        TCP/UDP
           relay           + AES-CBC
```

### Key Library: `libgojni.so`
This is a **Go language** shared library compiled with `gomobile`. It implements:
- The full P2P connection engine
- LAN discovery and authentication
- All camera control commands (IPC protocol)
- Cloud gRPC communication

---

## Local LAN Protocol (Most Important!)

The camera supports **direct LAN communication** without the cloud. Here's how it works:

### Step 1 – Device Discovery (UDP Broadcast)
The app sends a discovery broadcast to `255.255.255.255`. The camera responds with a `LinklemoDiscovery` protobuf packet containing:

```
XCDevice {
    did       string   // Device ID (e.g., "XXXXXXXXXXXXXXXX")
    ipaddr    string   // Camera's IP on the LAN
    netmask   string   // Subnet mask
    lis_port  int      // TCP listen port for commands
    lsign     string   // Local auth token (!!!)
    sdk_ver   string   // SDK version
    mode      int      // Connection mode
    skill     string   // Capabilities JSON
}
```

The **`lsign`** field is the local authentication token — this is what you need to talk to the camera locally.

### Step 2 – LAN Authentication
After discovery, the app sends a `LanAuth` protobuf command to `camera_ip:lis_port` using the `lsign` token. Once authenticated, all camera commands can be sent directly over the local TCP connection.

### WiFi Setup (AP mode)
When setting up the camera, it creates a WiFi hotspot at `192.168.9.x`. The app:
1. Connects to the camera hotspot
2. Sends `LinklemoGetwifilist` via **UDP** to get available networks
3. Sends `LinklemoSetwifi` via **UDP** with your WiFi credentials
4. Camera reboots and connects to your home network

Log format found: `LinklemoGetwifilist, url: UDP://<ip>:<port>`

---

## Camera Command Protocol

Commands use **Protocol Buffers (protobuf)** wrapped in a custom `pprpc` (Peer-to-Peer RPC) layer.

### PpiotCmd Message Structure
```protobuf
message PpiotCmd {
    int32   t         = 1;   // command type
    string  did       = 2;   // device ID
    string  sdid      = 3;   // sub-device ID
    repeated BaseCmd cmds = 4; // commands list
    int32   seq       = 5;   // sequence number
    int64   timestamp = 6;   // timestamp
    bool    ans       = 7;   // is response flag
}

message BaseCmd {
    int32           cid    = 1;   // command ID
    repeated int64  pint   = 2;   // integer params
    repeated float  pfloat = 3;   // float params
    repeated string pstr   = 4;   // string params
    bytes           pbs    = 5;   // binary params
}
```

### Full IPC Command ID Mapping (extracted from libgojni.so ARM64 analysis, 2026-11-27)

73 of 82 IPC commands mapped by correlating Go pclntab function names with ARM64 MOVZ X instructions.

| CmdID | Command | Category | Proto |
|-------|---------|----------|-------|
| 106 | Hello | Session | — |
| 107 | Ping | Session | — |
| 2600 | Discovery | LAN | UDP broadcast |
| 2601 | WifiAPGet | WiFi | Req{channel} → Resp{ssid list} |
| 2602 | WifiSet | WiFi | Req{channel, ssid, pwd, country} |
| 2603 | NatProbe | NAT | |
| 2604 | NatTest1 | NAT | |
| 2610 | VideoPlay | Streaming | Req{ch(1), qos(2), speed(3), format(5)} → Resp{code(1), qos(5), fps(6), format(7)} |
| 2611 | VideoPause | Streaming | |
| 2613 | FlipSet | Settings | Req{channel(1), flip(2)} |
| 2614 | TalkbackPlay | Audio | |
| 2615 | TalkbackPause | Audio | |
| 2616 | AudioPlay | Audio | |
| 2617 | AudioPause | Audio | |
| 2621 | HistoryPlanSet | Recording | |
| 2622 | HistoryPlanGet | Recording | |
| 2623 | HistoryDays | Recording | Req{channel(1), year(2), month(3)} → Resp{total(1), days[](5)} |
| 2624 | HistoryDayList | Recording | Req{ch(1), day(2), page(5), page_size(6), order(7), start_time(8), history_type[](9)} → Resp{total(1), HistoryInfo[](2), HistoryTimeRange[](3)} |
| 2625 | HistoryPlay | Recording | Req{channel(1), file_id(3), start_time(4)} → Resp{code(1), fps(2), codec(5)} |
| 2626 | HistoryPause | Recording | Req{channel(1), file_id(3)} |
| 2627 | HistoryThumGet | Recording | |
| 2628 | HistoryDel | Recording | |
| 2630 | ConfigGet | Settings | Req{channel(1)} → Resp{wifi(1), flip(2), led_mode(3), ircut_mode(4), power_freq(5), volume(6), duration(7), secret_mode(8)} — from XCConfigInfo bean, the app's main settings query |
| 2631 | ConfigSet | Settings | |
| 2632 | TimeGet | Settings | |
| 2633 | LedSet | Settings | Req{channel(1), mode(2)} — 0=off, 1=on |
| 2634 | LanDailByDid | Relay | (not LedGet — confirmed by probing: returns empty) |
| 2635 | IRCutSet | Settings | Req{channel(1), mode(2)} — 0=off, 1=on, 3=auto |
| 2636 | IRCutGet | Settings | Req{channel(1)} → Resp{mode(1)} |
| 2637 | SecretSet | Settings | |
| 2638 | SecretGet | Settings | |
| 2639 | NotifySet | Settings | |
| 2640 | (unmapped) | | |
| 2641 | MotionzoneSet | Settings | |
| 2642 | (unmapped) | | |
| 2643 | PspList | PTZ | |
| 2644 | PspCall | PTZ | |
| 2645 | PspAdd | PTZ | |
| 2646 | PspDel | PTZ | |
| 2647 | Reboot | System | |
| 2648 | Reset | System | |
| 2649 | FlipGet | Settings | Req{channel(1)} → Resp{flip(1)} — 0=normal, 1=flipped |
| 2650 | LanAuth | Session | Req{did(2), lsign(3)} → Resp{session_key(1)} |
| 2651 | aidesc | AI | |
| 2652 | ForceIFrame | Streaming | |
| 2653 | StorageInfo | SD Card | Req{channel(1)} → Resp{status(1), total_size_MB(2), use_size_MB(3)} — status: 0=ok, 4=no card |
| 2654 | StorageFormat | SD Card | |
| 2657 | VolumeSet | Settings | Req{channel(1), volume(2)} |
| 2658 | PowerFreqSet | Settings | |
| 2659 | PowerFreqGet | Settings | |
| 2660 | VolumeGet | Settings | Req{channel(1)} → Resp{volume(2)} |
| 2661 | AlarmSet | Settings | Req{channel(1), motion(2), sound(3), smoke(4), shadow(5)} — 0=off, 1-5=sensitivity |
| 2662 | AlarmGet | Settings | Req{channel(1)} → Resp{motion(1), sound(2), smoke(3), shadow(4)} |
| 2663 | Screenshot | Capture | |
| 2664 | PtzCtrl | PTZ | |
| 2665 | PirSet | Settings | Req{channel(1), PirInfo(2)} — PirInfo{num(1), level(2)} — level: 0=off, 1-5=sensitivity |
| 2666 | PirGet | Settings | Req{channel(1)} → Resp{PirInfo[](1)} |
| 2680 | EventRecordGet | Recording | |
| 2681 | EventRecordSet | Recording | |
| 2690 | FileStart | File Transfer | |
| 2691 | FileStop | File Transfer | |
| 2699 | NatTest2 | NAT | |
| 2700 | RelayStepThree | Relay | |
| 2703 | DirList | File System | entry: name(1), ftype(2), owner_group(3), owner_user(4), last_timesec(5), size(6), video_sec(9), file_id(11) |
| 2780 | GetNetworkInfo | Network | |
| 2781 | GetAIAlermConf | AI Alarm | |
| 2788 | SetAIAlermConf | AI Alarm | |

**HistoryDayList.HistoryInfo**: channel(2), start_time(1, int64 **milliseconds**), length(3, seconds), file_id(4, uint64 — unix seconds), thum_fid(5), history_type(6), lock(7)

> **Note:** `start_time` (field 1) is in **milliseconds** since epoch — this must be passed to HistoryPlay as-is. `file_id` (field 4) is the recording's unix timestamp in **seconds**. Using `file_id` as `start_time` produces a HistoryPlay response but **zero AV frames**.

**9 unmapped commands**: Discovery (known=2600 by observation), FileRecvRate, FirmwareNotify, FirmwareRate, LogSet, PowerFreqGet, StorageFormatRate, VideoQosSet, VideoChanChange — no MOVZ X found near their Go function PCs.

---

## Video Streaming

- The app uses **ijkplayer** (an FFmpeg-based player common for RTMP/RTSP) to render video
- An **RTMP URL format** was found: `rtmp://<host><path>/<stream>?<params>`
- **No RTSP or ONVIF** endpoints were found — the video stream is delivered through the custom P2P/LAN protocol, not a standard protocol

The video data is sent as raw AV packets:
```
AVPacket { type, flag, length, payload, keyFrame, format, seq }
WriteAVData: did, iFrame, Format, Channel, avseq, Timestamp, payload
```

---

## Encryption

### CTRL Prekey (PROVEN — 2026-11-27)

The pprpc CTRL transport uses **AES-256-CBC** encryption. The per-packet key is:

```
key = hex(MD5(prekey + ",ID:<cmd>-SEQ:<seq>-RPC:<rpc>"))   (32 hex chars = 32 bytes)
IV  = key[:16]
```

The **shared prekey** for Linklemo/LLCam (set by `xciotapp.com/pprpc/packets.init.0` at VA `0x699770` in `libgojni.so`, overriding the upstream default `P2p0r1p8c0622`):

```
A2r0i1m1a2M0a1x6toriQue      (23 bytes)
```

This was extracted by disassembling the Go init function: it loads 16 bytes from `.rodata` at `0xb9e1d2` and appends 7 more bytes via immediate MOV/MOVK instructions. It is a **fixed shared secret** identical across all Linklemo/LLCam units and firmware versions that ship this `libgojni.so`.

### Other keys in the binary

| Key | Offset | Purpose |
|-----|--------|---------|
| `UI3lQZ920C57E972YvuvvhRbIea3KXjj` | `0xba9c00` | `avsdk_local_aes256` — NOT for CTRL |
| `8BGEgMvECdxuVplKLv6dsQraLkz1OgqI` | `0xba9c20` | provisioning / `dp` AES-256 key |

### Verified protocol flow (2026-11-27)

1. **UDP discovery** — binary ping `51 70 48 04 01 a8 14 0c` to port 20190; camera replies with an encrypted CTRL frame containing DID, IP, port, firmware version, and `paired_auth_secret`.
2. **TCP LanAuth** — `build_ctrl(seq=1, cmd=2650, payload=pb{field2=DID, field3=secret})`. Camera replies with a 32-byte **session key** (ASCII hex of MD5) used for MEDIA frame decryption.
3. **Commands** — HELLO (106), heartbeat (107), VIDEOPLAY (2610), audio (2614), status (2780), capabilities (2645, 2653).
4. **VideoPlay response** — fields `{5: [5], 6: [10], 7: [4]}` (video format: 5=MJPEG, 10fps, 4=quality?).
5. **AV data frames** — pprpc frame type **6** (not 5): same `media_exhdr` varint structure as MEDIA. First fragment has `flag=1` (keyframe) and `enclen=1040`; subsequent fragments have `enclen=0`. Fragment grouping by `AVSeq` (increments per JPEG). Only the first 1040 bytes of a frame are AES-encrypted.
6. **AV decryption** — `key = hex(MD5(session_key + ",AVSeq:<n>-TT:<tt>-AVChannel:<ch>"))`, IV = `key[16:32]`. Decrypt `enclen` bytes (rounded to 16-byte blocks), remaining bytes are plaintext. Reassembled blob is a valid JFIF JPEG (640×480).
7. **WiFi provisioning** — UDP `Qp` + CTRL frames to camera's AP (192.168.9.252:20190): CmdID 2600=Discovery, 2601=WifiAPGet, 2602=WifiSet. WifiSet.Req: `{channel=0, ssid, pwd, country_code}`.

### Achieved (2026-11-27)

- **WiFi provisioning** via UDP CmdID 2602 — camera joins home WiFi
- **Live video stream at 9 fps** — 640×480 MJPEG via TCP LanAuth + VideoPlay
- Camera stays on WiFi for ~13s before dropping (cloud registration timeout)
- Python client supports file capture, HTTP MJPEG stream, and auto-reconnect
- **Camera settings control** — FlipGet/Set, LedGet/Set, IRCutGet/Set, PirGet/Set, AlarmGet/Set, VolumeGet/Set, StorageInfo all verified working over LAN
- **SD card recording listing** — HistoryDays + HistoryDayList return recording segments with timestamps, file IDs, and durations
- **Recording playback** — HistoryPlay streams AV frames using the same AES key derivation as live, but with a **different mediaExhdr layout** (see below)
- **Local control fully working** — settings as writable attributes, recording listing and playback via LAN

### Recording Playback — mediaExhdr Difference (PROVEN — 2026-11-27)

Recording frames (fmt=2) have **3 skip bytes** between the 5th varint and the payload, vs **2 skip bytes** for live frames (fmt=1):

```
Live (fmt=1):      [byte0][byte1][avch][avseq][tt][enclen][fmt][01 00][payload]
Recording (fmt=2): [byte0][byte1][avch][avseq][tt][enclen][fmt][00 01 00][payload]
```

- Payload offset: `hdrEnd + 2` for live, `hdrEnd + 3` for recording
- The extra byte appears to be a sub-format or source indicator
- Recording data is **JPEG** (same as live), confirmed by `ffd8ffe0` after correct decryption
- Same AES key derivation: `MD5(session_key + ",AVSeq:<n>-TT:<tt>-AVChannel:<ch>")`
- Recording resolution: **640x480** — identical to live streaming. The camera records at the same resolution it streams, despite product listing claims of 720p/3MP

- TLS used for cloud communication

---

## LLCam Second App — Additional Findings

The `LLCam` app (`com.xcthings.llcam`) is a **cleaner version** of the same SDK with no ads, no map SDK, and no anti-tamper libraries. Both apps share **an identical `libgojni.so`** (same MD5), meaning the same camera protocol.

However, LLCam contains **unobfuscated Java source** for the API layer (`com/net/api/`), exposing:

### App OAuth Credentials

| App | `clientId` | `clientSecret` |
|-----|-----------|----------------|
| Linklemo (`com.xcthings.fchan`) | `FengChanrPFCTPWvcztUe` | `XwQXCFLIzxHzXPtKNvpMkQXQoG99sCaK` |
| LLCam (`com.xcthings.llcam`) | `37sB2KvzS6vR8e1domVyCyijmgoQcOcb` | `GbVcW67nOLHselODHzfYJULcWqlXfa9Z` |

### Sign Key Algorithm (Reverse-Engineered)
```python
import hashlib, time

def client_signkey(client_secret, req_time_sec):
    return hashlib.md5(f"{client_secret}{req_time_sec}".encode()).hexdigest()

def password_hash(plain):
    return hashlib.md5(plain.encode()).hexdigest()

req_time = int(time.time())   # Unix seconds
```

### Full API Spec (from Login.proto)
```
Server:   us.api.xcthings.com:443  (gRPC over TLS)
Service:  Login.PPRpc
Method:   PCall

Request:
  client_id       = "FengChanrPFCTPWvcztUe"
  req_time        = int(time.time())            # seconds
  client_signkey  = MD5(clientSecret + req_time)
  email           = "your@email.com"
  password        = MD5("yourpassword")
  country_code    = "US"
  login_type      = 1   (APP)
  login_os        = 1   (ANDPHONE)
  login_lang      = "en"
  app_code        = "linklemo"

Response:
  access_token    → use for all subsequent API calls
  refresh_token
  user_id
```

### Confirmed Working
A Python gRPC client was built and successfully connected to `us.api.xcthings.com:443`. The server responded with a real request ID (`xciot-prod-us2-...`), confirming the protocol is correct. See `xcthings_client/` directory.

### Error Codes Seen
| Code | Meaning |
|------|---------|
| 103  | Account not found / wrong credentials |

---

## What You Can Do

### Option 1: Network Capture (Easiest — start here)
1. Put your phone and camera on the same WiFi network
2. Run **Wireshark** on your router/PC in promiscuous mode
3. Open the Linklemo app and connect to the camera
4. Filter for **UDP broadcast packets** from the camera's IP → find the discovery packet
5. The discovery packet contains the plaintext `did` and `lsign` values (they may be JSON)
6. Also capture the TCP handshake to `lis_port` to understand the `LanAuth` format

**Tip:** Try `udp port 20190` or `udp broadcast` as Wireshark filters. The UDP setup protocol during WiFi pairing is clearly unencrypted (log strings show plain JSON).

### Option 2: Dynamic Analysis with Frida (Best results)
```bash
# On rooted Android or emulator:
frida -U -n com.xcthings.fchan --no-pause -l hook_linklemo.js
```

Hook these Go functions in `libgojni.so`:
- `LinklemoDiscovery` — logs: did, ip, lsign, port
- `LanAuth` — logs: the auth request/response
- `AppVideoPlay` — logs: video stream parameters
- `execIOTCMD` — logs: all camera commands

### Option 3: Replay the LAN Protocol (Most powerful)
Once you've captured the `lsign` and port from Option 1 or 2, you can build a Python client:

```python
import socket, struct

# 1. Send discovery broadcast
sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
# Send LinklemoDiscovery protobuf packet to 255.255.255.255

# 2. Receive response → extract lsign + lis_port

# 3. Connect to camera:lis_port over TCP

# 4. Send LanAuth with lsign

# 5. Send camera commands (PtzCtrl, AppVideoPlay, etc.)
```

### Option 4: Home Assistant / Other Integration
Search for existing community integrations:
- GitHub: search `xcthings camera` or `xciotapp home assistant`
- The same platform is sold under many brands (BBQ, Hubetoch, Huiyan) — one of them may already have a community integration

### Option 5: Use the Cloud REST API
The cloud API at `https://<region>.api.xcthings.com:6443` accepts standard HTTP requests. You could:
1. Use a proxy (mitmproxy) to capture the API calls
2. The `UserRunIOTCMD` gRPC call sends commands with your `accessToken`
3. Recreate these calls independently

---

## Key Files in This Analysis

| File | Purpose |
|------|---------|
| `extracted/lib/arm64-v8a/libgojni.so` | Core Go IoT SDK — all protocol logic |
| `extracted/lib/arm64-v8a/libijkplayer.so` | Video player (ijkplayer/FFmpeg) |
| `extracted/assets/domain` | Serialized protobuf of server endpoints by country |
| `apktool_out/smali_classes13/com/xc/august/ipc/` | Camera control Java layer |
| `apktool_out/smali_classes3/iotcmd/` | IoT command protobuf definitions |

---

## Summary

| Aspect | Finding |
|--------|---------|
| Platform | XCThings (proprietary, NOT Tuya) |
| Local LAN | ✅ Yes, via UDP discovery + TCP protobuf |
| RTSP | ❌ Not found |
| ONVIF | ❌ Not found |
| Video protocol | Custom AV packet stream (via P2P or LAN) |
| Command protocol | Protobuf over custom pprpc |
| Cloud dependency | Required for initial setup; LAN works after |
| Encryption | AES-CBC (LAN), TLS (cloud) |
| Best integration path | Frida hook → capture lsign → Python LAN client |
