# XCThings / Linklemo Camera Protocol

Reverse-engineering documentation and Python tools for **Linklemo** and **LLCam** IP cameras, which run on the proprietary **XCThings/XCIoT** platform (`xcthings.com` / `xciotapp.com`). This is a white-label platform shared across multiple Amazon/AliExpress camera brands (Linklemo, LLCam, bbq, hubetoch, huiyan, jxlpro, etc.).

These cameras have **no RTSP, no ONVIF, and are not Tuya-based**. This project documents the LAN protocol and provides tools for local control without the cloud.

## What's here

- **[REVERSE_ENGINEERING_REPORT.md](REVERSE_ENGINEERING_REPORT.md)** — Full protocol documentation: cloud endpoints, LAN discovery/auth, 73 mapped IPC commands, encryption keys, video streaming, and WiFi provisioning.
- **[xcthings_client/](xcthings_client/)** — Python tools for cloud login and WiFi provisioning.

## What works

- **WiFi provisioning** — configure camera WiFi via UDP in AP mode
- **LAN discovery** — UDP broadcast finds cameras on the network, returns device ID and auth token
- **LAN authentication** — TCP connection with AES-256-CBC encrypted commands
- **Live MJPEG streaming** — 640x480 at ~10 fps over LAN
- **Camera settings** — LED, flip, IR cut, PIR sensitivity, motion/sound alarms, volume
- **SD card** — storage info, format, recording listing, playback
- **Cloud API** — gRPC login with reverse-engineered OAuth credentials and sign-key algorithm

## Quick start

```bash
cd xcthings_client
pip install grpcio protobuf

# Cloud login
python3 xcthings_api.py login <email> <password>

# WiFi setup (while connected to camera's AP hotspot)
python3 linklemo_wifi_setup.py scan --ap-password 12345678
python3 linklemo_wifi_setup.py configure "<SSID>" "<PASSWORD>" --ap-password 12345678
```

## Protocol overview

The camera uses a custom **pprpc** (Peer-to-Peer RPC) protocol implemented in a Go shared library (`libgojni.so`). Communication happens over:

1. **UDP broadcast** (port 20190) — LAN discovery
2. **TCP** (port from discovery) — commands and video streaming
3. **gRPC over TLS** (port 443) — cloud API

All LAN traffic is **AES-256-CBC** encrypted with per-packet keys derived from a shared prekey and packet metadata. See the [full report](REVERSE_ENGINEERING_REPORT.md) for key derivation details.

## Reverse engineering notes

The APK packages and their decompiled outputs are not included (too large / copyrighted). If you want to do your own analysis:

- **LLCam** (`com.xcthings.llcam`) has **unobfuscated Java** for the API layer — start there
- **Linklemo** (`com.xcthings.fchan`) is obfuscated but has the same `libgojni.so`
- The Go binary contains all protocol logic and can be analyzed with Ghidra or IDA

## License

This is a research project for interoperability purposes. Use at your own risk.
