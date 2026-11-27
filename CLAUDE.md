# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## What this is

A reverse-engineering project for Linklemo / LLCam IP cameras, which run on the proprietary **XCThings/XCIoT** platform (not Tuya; no RTSP/ONVIF). The goal is local control of the cameras without the cloud. `REVERSE_ENGINEERING_REPORT.md` holds the full findings: cloud endpoints, LAN protocol, command list, app OAuth credentials and sign-key algorithm. Read it before you change protocol code, and add new findings to it.

## Layout

- `xcthings_client/`: Python tools for cloud login and WiFi provisioning.
- `REVERSE_ENGINEERING_REPORT.md`: Complete protocol documentation.

The APK files and decompiled outputs are excluded via `.gitignore` (too large / copyrighted). If present locally:
- `apktool_out/`, `extracted/`: Decoded Linklemo APK. Camera control smali is in `apktool_out/smali_classes13/com/xc/august/ipc/` and IoT command protos in `apktool_out/smali_classes3/iotcmd/`.
- `llcam_apktool/`, `llcam_native/`: Decoded LLCam APK. LLCam has **unobfuscated** Java for the API layer (`com/net/api/`), so look there first.
- `libgojni.so` (gomobile-compiled Go, identical in both apps) holds the actual protocol implementation.

## xcthings_client

Requires `grpcio` and `protobuf` (gencode was built with protobuf 6.31.1). Run the scripts from inside `xcthings_client/`, because they import `xcthings_pb2` from that directory.

```bash
# Cloud login (gRPC over TLS :443, service Login.PPRpc/PCall)
python3 xcthings_api.py login <email> <password> [--app linklemo|llcam] [--region us|eu|hk|cn|global] [--country US]
python3 xcthings_api.py signkey [--app linklemo]

# WiFi provisioning while connected to the camera's AP hotspot (192.168.9.x, UDP 20190)
python3 linklemo_wifi_setup.py scan --ap-password 12345678 [--ip IP]
python3 linklemo_wifi_setup.py configure "<SSID>" "<PASSWORD>" --ap-password 12345678
python3 linklemo_wifi_setup.py sniff --duration 30     # debug: dump raw UDP traffic
python3 linklemo_wifi_setup.py probe --ip IP           # debug: brute-force packet type values

# Regenerate the gRPC stubs after editing proto/xcthings.proto
python3 -m grpc_tools.protoc -Iproto --python_out=. --grpc_python_out=. proto/xcthings.proto
```

There are no tests. You can only verify the tools against a real camera or the live cloud.

## Protocol essentials

- **Cloud auth:** `client_signkey = MD5(client_secret + str(req_time_sec))`, and the password is sent as `MD5(plain)`. The per-app `client_id`/`client_secret` and the region hosts are in `xcthings_api.py` (`APPS`, `REGIONS`).
- **AP-mode UDP framing** (`pprpc/packets.FixHeader`): `0x55 0xAA | type(1) | flag(1) | len(2, BE) | JSON payload | CRC16(2)`. Type 4 is the JSON CustomerPacket. In `flag`, bit 0 is the direction and the upper bits are the sequence number. The camera checks the AP SSID and password in the discovery payload before it replies.
- **LAN mode:** UDP broadcast discovery returns `did`, `ipaddr`, `lis_port` and the `lsign` token. Then `LanAuth` is sent over TCP to `lis_port`, followed by protobuf commands. The traffic is AES-256-CBC encrypted; key = `hex(MD5(prekey + ",ID:<cmd>-SEQ:<seq>-RPC:<rpc>"))`.
