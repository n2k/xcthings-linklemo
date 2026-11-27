#!/usr/bin/env python3
"""
XCThings / Linklemo camera cloud API client.

Reverse-engineered from:
  - com.xcthings.fchan  (Linklemo app, v1.18.35.158)
  - com.xcthings.llcam  (LLCam app, v1.18.35.146)

Protocol:  gRPC over TLS, port 443
Service:   <ProtoName>.PPRpc / PCall

Auth flow:
  req_time      = int(time.time())          # Unix seconds
  client_signkey = MD5(clientSecret + str(req_time))
  password       = MD5(plain_password)
"""

import grpc
import hashlib
import time
import sys
import json

import xcthings_pb2 as pb
import xcthings_pb2_grpc as pb_grpc


# ── App credentials (from BuildConfig / RpcApi) ──────────────────────────────

APPS = {
    "linklemo": {
        "client_id":     "FengChanrPFCTPWvcztUe",
        "client_secret": "XwQXCFLIzxHzXPtKNvpMkQXQoG99sCaK",
        "flavor":        "linklemo",
    },
    "llcam": {
        "client_id":     "37sB2KvzS6vR8e1domVyCyijmgoQcOcb",
        "client_secret": "GbVcW67nOLHselODHzfYJULcWqlXfa9Z",
        "flavor":        "llcam",
    },
}

# ── Region servers (from assets/domain protobuf) ─────────────────────────────

REGIONS = {
    "us":     "us.api.xcthings.com",
    "eu":     "eu.api.xcthings.com",
    "hk":     "hk.api.xcthings.com",
    "cn":     "cn3.api.xcthings.com",
    "global": "global.api.xcthings.com",
}

DEFAULT_PORT = 443


# ── Crypto helpers ────────────────────────────────────────────────────────────

def md5(s: str) -> str:
    """Return lowercase hex MD5 of a UTF-8 string."""
    return hashlib.md5(s.encode("utf-8")).hexdigest()


def make_client_signkey(client_secret: str, req_time: int) -> str:
    """
    client_signkey = MD5(clientSecret + str(req_time))
    Reverse-engineered from EncryptUtils.getSignkey(long)
    """
    return md5(client_secret + str(req_time))


def make_password_hash(plain_password: str) -> str:
    """Passwords are sent as MD5(plain_password)."""
    return md5(plain_password)


# ── gRPC channel ─────────────────────────────────────────────────────────────

def make_channel(host: str, port: int = DEFAULT_PORT) -> grpc.Channel:
    """Create a TLS gRPC channel (same as OkHttpChannelBuilder with SSL)."""
    target = f"{host}:{port}"
    creds  = grpc.ssl_channel_credentials()
    return grpc.secure_channel(target, creds)


# ── Login ─────────────────────────────────────────────────────────────────────

def login(
    email: str,
    password: str,
    app: str = "linklemo",
    region: str = "us",
    country_code: str = "US",
) -> dict:
    """
    Authenticate against the XCThings cloud API.

    Returns a dict with:
      user_id, access_token, refresh_token, expires_in, profile
    """
    creds     = APPS[app]
    req_time  = int(time.time())                                   # Unix seconds
    signkey   = make_client_signkey(creds["client_secret"], req_time)
    pw_hash   = make_password_hash(password)
    host      = REGIONS[region]

    print(f"[*] Connecting to {host}:{DEFAULT_PORT}")
    print(f"[*] req_time={req_time}  signkey={signkey}")

    channel = make_channel(host)
    stub    = pb_grpc.PPRpcStub(channel)

    req = pb.Req(
        client_id        = creds["client_id"],
        req_time         = req_time,
        client_signkey   = signkey,
        email            = email,
        password         = pw_hash,
        country_code     = country_code,
        login_type       = 1,   # APP
        login_os         = 1,   # ANDPHONE
        login_lang       = "en",
        login_deviceid   = "deadbeefdeadbeef",
        login_deviceinfo = "python-client",
        app_code         = creds["flavor"],
    )

    try:
        resp = stub.PCall(req, timeout=10)
        result = {
            "user_id":       resp.user_id,
            "access_token":  resp.access_token,
            "refresh_token": resp.refresh_token,
            "expires_in":    resp.expires_in,
            "profile": {
                "nick_name": resp.profile.nick_name,
                "email":     resp.profile.email,
                "mobile":    resp.profile.mobile,
            },
        }
        print("[+] Login successful!")
        print(json.dumps(result, indent=2))
        return result
    except grpc.RpcError as e:
        print(f"[-] gRPC error: {e.code()} — {e.details()}")
        raise
    finally:
        channel.close()


# ── CLI ───────────────────────────────────────────────────────────────────────

if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser(description="XCThings / Linklemo API client")
    sub = parser.add_subparsers(dest="cmd")

    p_login = sub.add_parser("login", help="Log in and get an access token")
    p_login.add_argument("email",    help="Your account email")
    p_login.add_argument("password", help="Your account password (plain text)")
    p_login.add_argument("--app",    default="linklemo", choices=list(APPS),
                         help="Which app credentials to use")
    p_login.add_argument("--region", default="us", choices=list(REGIONS),
                         help="Server region")
    p_login.add_argument("--country", default="US", help="Country code (e.g. US, DE, GB)")

    p_sign = sub.add_parser("signkey", help="Show what a signkey would look like")
    p_sign.add_argument("--app", default="linklemo", choices=list(APPS))

    args = parser.parse_args()

    if args.cmd == "login":
        login(args.email, args.password, app=args.app,
              region=args.region, country_code=args.country)

    elif args.cmd == "signkey":
        creds    = APPS[args.app]
        req_time = int(time.time())
        sk       = make_client_signkey(creds["client_secret"], req_time)
        print(f"client_id     : {creds['client_id']}")
        print(f"client_secret : {creds['client_secret']}")
        print(f"req_time      : {req_time}")
        print(f"client_signkey: {sk}  (= MD5({creds['client_secret']!r} + {req_time!r})")

    else:
        parser.print_help()
