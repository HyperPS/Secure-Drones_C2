#!/usr/bin/env python3
"""
drone.py - Secure post-quantum drone client (Kyber512 + ML-DSA-44 + AES-GCM)

Compatibility-safe bindings for liboqs-python (handles older and newer binding shapes).
Designed to match the groundstation implementation (keep GS KEM lifecycle, rotation, etc).

This file is a hardened, final version intended to be dropped into your device.
"""

from __future__ import annotations

import argparse
import base64
import hmac
import json
import logging
import os
import signal
import socket
import struct
import sys
import time
from hashlib import sha256
from pathlib import Path
from typing import Any, Dict, Optional, Tuple

# third-party crypto libs
try:
    import oqs
except Exception as e:
    raise RuntimeError("liboqs-python not available: " + str(e))

try:
    from Crypto.Cipher import AES
    from Crypto.Random import get_random_bytes
except Exception as e:
    raise RuntimeError("pycryptodome (Crypto) not installed. Run: pip install pycryptodome")

# optional MAVLink
try:
    from pymavlink import mavutil  # type: ignore
    HAVE_MAV = True
except Exception:
    HAVE_MAV = False

# ---------------------------
# Configuration (compatible with groundstation.py)
# ---------------------------
KEM_ALG = "Kyber512"
SIG_ALG = "ML-DSA-44"

GS_IP = os.getenv("GS_IP", "127.0.0.1")
GS_PORT = int(os.getenv("GS_PORT", "5005"))
DRONE_ID = os.getenv("DRONE_ID", f"DRONE-{int(time.time())%100000}")

KEY_DIR = Path(os.getenv("KEY_DIR", "keys")).resolve()
KEY_DIR.mkdir(parents=True, exist_ok=True)

STATE_FILE = KEY_DIR / "state.json"
DRONE_SIG_PUB = KEY_DIR / "drone_sig_pub.bin"
DRONE_SIG_PRIV = KEY_DIR / "drone_sig_priv.bin"
GS_KEM_PUB = KEY_DIR / "gs_kem_pub.bin"
GS_SIG_PUB = KEY_DIR / "gs_sig_pub.bin"

SESSION_TIMEOUT = int(os.getenv("SESSION_TIMEOUT", "60"))
NONCE_LIMIT = 2**32
MAX_CIPHER_LEN = 1 << 20  # 1 MiB
HANDSHAKE_TIMEOUT = 10
RECONNECT_BACKOFF = 5

# Logging
logging.basicConfig(level=logging.INFO, format="[DRONE] %(asctime)s %(levelname)s: %(message)s")
logger = logging.getLogger("drone")

# ----------------------------
# Safe atomic file write
# ----------------------------

def atomic_write(path: Path, data: bytes) -> None:
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.parent.mkdir(parents=True, exist_ok=True)
    with open(tmp, "wb") as f:
        f.write(data)
        f.flush()
        try:
            os.fsync(f.fileno())
        except Exception:
            # best-effort
            pass
    tmp.replace(path)


def safe_chmod(path: Path, mode: int) -> None:
    try:
        path.chmod(mode)
    except Exception:
        pass

# ---------------------------
# Persistent state helpers
# ---------------------------
DEFAULT_STATE: Dict[str, Any] = {"last_accepted_seq": -1, "last_rotation_ts": 0}


def load_state() -> Dict[str, Any]:
    try:
        raw = STATE_FILE.read_text()
        s = json.loads(raw)
        if not isinstance(s, dict):
            raise ValueError("state file invalid")
        return s
    except Exception:
        s = DEFAULT_STATE.copy()
        try:
            atomic_write(STATE_FILE, json.dumps(s, separators=(",", ":"), sort_keys=True).encode())
            safe_chmod(STATE_FILE, 0o600)
        except Exception:
            logger.debug("Could not write default state file")
        return s


def save_state(state: Dict[str, Any]) -> None:
    atomic_write(STATE_FILE, json.dumps(state, separators=(",", ":"), sort_keys=True).encode())
    safe_chmod(STATE_FILE, 0o600)

# ---------------------------
# socket utility
# ---------------------------

def recv_exact(sock: socket.socket, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("socket closed while receiving")
        buf.extend(chunk)
    return bytes(buf)

# ---------------------------
# liboqs compatibility wrappers
# ---------------------------

def _with_kem(func):
    """Provide a KeyEncapsulation instance `k` to func and ensure cleanup."""
    # try context-manager pattern, otherwise instantiate and cleanup best-effort
    try:
        with oqs.KeyEncapsulation(KEM_ALG) as k:
            return func(k)
    except Exception:
        k = oqs.KeyEncapsulation(KEM_ALG)
        try:
            return func(k)
        finally:
            try:
                if hasattr(k, "free"):
                    k.free()
                elif hasattr(k, "close"):
                    k.close()
            except Exception:
                pass


def _with_sig(func):
    try:
        with oqs.Signature(SIG_ALG) as s:
            return func(s)
    except Exception:
        s = oqs.Signature(SIG_ALG)
        try:
            return func(s)
        finally:
            try:
                if hasattr(s, "free"):
                    s.free()
                elif hasattr(s, "close"):
                    s.close()
            except Exception:
                pass


def kem_encap(gs_kem_pub: bytes) -> Tuple[bytes, bytes]:
    """Encapsulate to GS public key. Returns (ct, shared_secret)."""
    def do(k):
        for meth in ("encap", "encap_secret", "encapsulate", "encapsulate_secret"):
            if hasattr(k, meth):
                res = getattr(k, meth)(gs_kem_pub)
                # some bindings return (ct, ss)
                if isinstance(res, tuple) and len(res) == 2:
                    return res[0], res[1]
                # else returned ct; try to get shared secret attribute
                ct = res
                if hasattr(k, "shared_secret"):
                    return ct, getattr(k, "shared_secret")
                if hasattr(k, "get_shared_secret"):
                    return ct, k.get_shared_secret()
                raise RuntimeError("KEM encapsulation returned ct-only and shared secret not accessible")
        raise RuntimeError("oqs.KeyEncapsulation missing encapsulation method")
    return _with_kem(do)


def kem_decap(kem_priv: bytes, ct: bytes) -> bytes:
    """Decapsulate using private key bytes -> shared secret."""
    def do(k):
        if hasattr(k, "import_secret_key"):
            k.import_secret_key(kem_priv)
        elif hasattr(k, "import_key"):
            k.import_key(kem_priv)
        for meth in ("decap", "decap_secret", "decapsulate", "decapsulate_secret"):
            if hasattr(k, meth):
                res = getattr(k, meth)(ct)
                return res
        if hasattr(k, "shared_secret"):
            return getattr(k, "shared_secret")
        raise RuntimeError("oqs.KeyEncapsulation missing decapsulation method")
    return _with_kem(do)


def sig_keypair() -> Tuple[bytes, bytes]:
    """Return (pub, priv) signature keypair using a temporary Signature object."""
    def do(s):
        # Some bindings return (pub, priv); others return pub and require export
        res = s.generate_keypair()
        if isinstance(res, tuple) and len(res) == 2:
            return res[0], res[1]
        pub = res
        # export private key via possible methods
        if hasattr(s, "export_secret_key"):
            priv = s.export_secret_key()
            return pub, priv
        if hasattr(s, "export_private_key"):
            priv = s.export_private_key()
            return pub, priv
        if hasattr(s, "secret_key"):
            return pub, getattr(s, "secret_key")
        raise RuntimeError("Signature API: cannot obtain private key")
    return _with_sig(do)


def sig_sign(priv: bytes, msg: bytes) -> bytes:
    """
    Robust signing compatible with liboqs-python 0.13-0.15.
    Prefers constructor(secret_key=...), falls back if needed.
    """
    try:
        with oqs.Signature(SIG_ALG, secret_key=priv) as s:
            return s.sign(msg)
    except Exception:
        # fallback
        pass

    def do(s):
        if hasattr(s, "import_secret_key"):
            s.import_secret_key(priv)
        elif hasattr(s, "import_key"):
            s.import_key(priv)
        else:
            raise RuntimeError("Signature API cannot load private key")
        if hasattr(s, "sign"):
            return s.sign(msg)
        if hasattr(s, "sign_message"):
            return s.sign_message(msg)
        raise RuntimeError("Signature API missing sign method")
    return _with_sig(do)


def sig_verify(pub: bytes, msg: bytes, sig: bytes) -> bool:
    """Verify signature using public key bytes (temp object)."""
    def do(s):
        try:
            if hasattr(s, "verify"):
                try:
                    res = s.verify(msg, sig, pub)
                    if isinstance(res, bool):
                        return res
                    return True
                except TypeError:
                    # try alternate ordering
                    res2 = s.verify(sig, msg, pub)
                    if isinstance(res2, bool):
                        return res2
                    return True
            if hasattr(s, "verify_message"):
                res = s.verify_message(msg, sig, pub)
                if isinstance(res, bool):
                    return res
                return True
            return False
        except Exception:
            return False
    return _with_sig(do)

# ---------------------------
# HKDF & AES-GCM helpers (must match GS)
# ---------------------------

def hkdf_extract(salt: bytes, ikm: bytes) -> bytes:
    return hmac.new(salt, ikm, sha256).digest()


def hkdf_expand(prk: bytes, info: bytes, L: int) -> bytes:
    out = b""
    t = b""
    hlen = sha256().digest_size
    n = (L + hlen - 1) // hlen
    for i in range(1, n + 1):
        t = hmac.new(prk, t + info + bytes([i]), sha256).digest()
        out += t
    return out[:L]


def derive_session(shared_secret: bytes, info: bytes = b"PQC-DRONE-SESSION") -> Tuple[bytes, bytes, bytes]:
    prk = hkdf_extract(b"\x00" * 32, shared_secret)
    okm = hkdf_expand(prk, info, 48)
    K = okm[:32]
    nonce_base = okm[32:44]
    sid = okm[44:48]
    return K, nonce_base, sid


def aes_gcm_encrypt(key: bytes, nonce_base: bytes, seq: int, aad: bytes, pt: bytes) -> Tuple[bytes, bytes, bytes]:
    if seq >= NONCE_LIMIT:
        raise RuntimeError("nonce exhausted")
    iv = bytearray(nonce_base)
    iv[-4:] = (seq & 0xFFFFFFFF).to_bytes(4, "big")
    cipher = AES.new(key, AES.MODE_GCM, nonce=bytes(iv))
    cipher.update(aad)
    ct, tag = cipher.encrypt_and_digest(pt)
    return bytes(iv), ct, tag


def aes_gcm_decrypt(key: bytes, iv: bytes, aad: bytes, ct: bytes, tag: bytes) -> bytes:
    cipher = AES.new(key, AES.MODE_GCM, nonce=iv)
    cipher.update(aad)
    return cipher.decrypt_and_verify(ct, tag)

# ---------------------------
# Drone key management
# ---------------------------

def ensure_drone_sig_keys() -> Tuple[bytes, bytes]:
    """Ensure drone signature keypair exists. Return (pub, priv)."""
    if not DRONE_SIG_PRIV.exists() or not DRONE_SIG_PUB.exists():
        pub, priv = sig_keypair()
        atomic_write(DRONE_SIG_PUB, pub)
        atomic_write(DRONE_SIG_PRIV, priv)
        safe_chmod(DRONE_SIG_PUB, 0o600)
        safe_chmod(DRONE_SIG_PRIV, 0o600)
        logger.info("Generated drone signature keypair")
    return DRONE_SIG_PUB.read_bytes(), DRONE_SIG_PRIV.read_bytes()


def load_gs_pubs() -> Tuple[bytes, bytes]:
    """Load ground station public keys. Raises FileNotFoundError if missing."""
    if not GS_KEM_PUB.exists() or not GS_SIG_PUB.exists():
        raise FileNotFoundError("GS public keys missing; provision gs_kem_pub.bin and gs_sig_pub.bin into keys/")
    return GS_KEM_PUB.read_bytes(), GS_SIG_PUB.read_bytes()


def apply_rotation_package(body_json: dict, state: dict) -> bool:
    """
    body_json:
      {"gs_kem_pub": "<base64>", "gs_sig_pub": "<base64>", "ts": <int epoch>}
    """
    try:
        new_kem_b64 = body_json["gs_kem_pub"]
        new_sig_b64 = body_json["gs_sig_pub"]
        ts = int(body_json.get("ts", 0))
    except Exception as e:
        logger.error("Rotation package missing fields: %s", e)
        return False

    if ts <= state.get("last_rotation_ts", 0):
        logger.warning("Rotation package stale")
        return False

    try:
        new_kem = base64.b64decode(new_kem_b64)
        new_sig = base64.b64decode(new_sig_b64)
    except Exception as e:
        logger.error("Rotation base64 decode failed: %s", e)
        return False

    tmp_k = GS_KEM_PUB.with_suffix(".new")
    tmp_s = GS_SIG_PUB.with_suffix(".new")
    atomic_write(tmp_k, new_kem)
    atomic_write(tmp_s, new_sig)
    tmp_k.replace(GS_KEM_PUB)
    tmp_s.replace(GS_SIG_PUB)
    safe_chmod(GS_KEM_PUB, 0o600)
    safe_chmod(GS_SIG_PUB, 0o600)

    state["last_rotation_ts"] = ts
    save_state(state)
    logger.info("Applied rotation package ts=%s", ts)
    return True

# ---------------------------
# Payload parsing
# ---------------------------

def parse_plain_payload(pt: bytes):
    """
    inner plaintext format:
      sid(4) | seq(4) | cmd_type_len(4) | cmd_type | body_len(4) | body | sig_len(4) | sig
    returns (sid, seq, cmd_type, body, sig)
    """
    mv = memoryview(pt)
    off = 0
    min_hdr = 4 + 4 + 4
    if len(mv) < min_hdr:
        raise ValueError("payload too small")
    sid = bytes(mv[off:off+4]); off += 4
    seq = int.from_bytes(bytes(mv[off:off+4]), "big"); off += 4
    ctype_len = int.from_bytes(bytes(mv[off:off+4]), "big"); off += 4
    if ctype_len <= 0 or ctype_len > 256:
        raise ValueError("bad cmd_type_len")
    cmd_type = bytes(mv[off:off+ctype_len]); off += ctype_len
    body_len = int.from_bytes(bytes(mv[off:off+4]), "big"); off += 4
    if body_len < 0 or body_len > MAX_CIPHER_LEN:
        raise ValueError("bad body_len")
    body = bytes(mv[off:off+body_len]); off += body_len
    sig_len = int.from_bytes(bytes(mv[off:off+4]), "big"); off += 4
    if sig_len <= 0 or sig_len > MAX_CIPHER_LEN:
        raise ValueError("bad sig_len")
    sig = bytes(mv[off:off+sig_len]); off += sig_len
    return sid, seq, cmd_type, body, sig

# ---------------------------
# Drone client
# ---------------------------

class DroneClient:
    def __init__(self, gs_ip: str, gs_port: int, drone_id: str):
        self.gs_ip = gs_ip
        self.gs_port = gs_port
        self.drone_id = drone_id.encode()
        self.state = load_state()
        self.drone_pub, self.drone_priv = ensure_drone_sig_keys()
        self.gs_kem_pub = b""
        self.gs_sig_pub = b""
        self.mav = None

        if HAVE_MAV:
            try:
                dev = os.getenv("MAVLINK_DEVICE", "/dev/ttyUSB0")
                baud = int(os.getenv("MAVLINK_BAUD", "57600"))
                self.mav = mavutil.mavlink_connection(dev, baud=baud)
                self.mav.wait_heartbeat(timeout=5)
                logger.info("MAVLink heartbeat received")
            except Exception as e:
                logger.warning("MAVLink unavailable (%s); continuing without MAV", e)
                self.mav = None

        # runtime
        self._sock: Optional[socket.socket] = None
        self._running = False
        self._last_seq_expected = max(self.state.get("last_accepted_seq", -1) + 1, 0)

    def check_provisioning(self) -> bool:
        try:
            self.gs_kem_pub, self.gs_sig_pub = load_gs_pubs()
            logger.info("Loaded GS public keys")
            return True
        except FileNotFoundError as e:
            logger.error("GS public keys missing in %s: %s", KEY_DIR, e)
            return False

    def _build_handshake(self) -> Tuple[bytes, bytes, bytes]:
        ct, shared = kem_encap(self.gs_kem_pub)
        sig = sig_sign(self.drone_priv, ct + self.drone_id)
        return ct, sig, shared

    def connect_handshake(self, timeout: int = HANDSHAKE_TIMEOUT) -> Tuple[socket.socket, bytes, bytes, bytes]:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        try:
            sock.connect((self.gs_ip, self.gs_port))
        except Exception as e:
            sock.close()
            raise ConnectionError(f"connect failed: {e}")
        sock.settimeout(None)

        ct, sig, shared = self._build_handshake()
        try:
            sock.sendall(struct.pack(">I", len(ct)) + ct)
            sock.sendall(struct.pack(">I", len(sig)) + sig)
            sock.sendall(struct.pack(">I", len(self.drone_id)) + self.drone_id)
        except Exception as e:
            sock.close()
            raise ConnectionError(f"handshake send failed: {e}")

        key, nonce_base, sid = derive_session(shared)
        logger.info("Handshake completed, derived sid=%s", sid.hex())
        return sock, key, nonce_base, sid

    def _process_payload(self, sid: bytes, seq: int, pt: bytes, key: bytes) -> bool:
        try:
            sid2, seq2, cmd_type, body, sig = parse_plain_payload(pt)
        except Exception as e:
            logger.error("Payload parse error: %s", e)
            return False

        if sid2 != sid:
            logger.error("Session ID mismatch - possible MITM")
            return False
        if seq2 != seq:
            logger.error("Inner seq mismatch (payload vs header)")
            return False

        signed_msg = sid2 + seq2.to_bytes(4, "big") + cmd_type + body
        if not sig_verify(self.gs_sig_pub, signed_msg, sig):
            logger.error("GS signature verification FAILED for seq=%d", seq)
            return False

        if cmd_type == b"CMD":
            cmd_text = body.decode(errors="ignore")
            logger.info("Accepted CMD seq=%d: %s", seq, cmd_text)
            self._last_seq_expected = seq + 1
            self.state["last_accepted_seq"] = seq
            save_state(self.state)
            self._execute(cmd_text)
            return True

        elif cmd_type == b"ROTATE":
            try:
                body_json = json.loads(body.decode())
            except Exception as e:
                logger.error("Bad rotation JSON: %s", e)
                return False
            applied = apply_rotation_package(body_json, self.state)
            if applied:
                try:
                    self.gs_kem_pub = GS_KEM_PUB.read_bytes()
                    self.gs_sig_pub = GS_SIG_PUB.read_bytes()
                    logger.info("Reloaded GS pubs after rotation")
                except Exception as e:
                    logger.error("Reload after rotation failed: %s", e)
                    return False
                logger.info("Rotation applied at seq=%d", seq)
                self._last_seq_expected = seq + 1
                self.state["last_accepted_seq"] = seq
                save_state(self.state)
                return True
            else:
                logger.error("Rotation rejected")
                return False

        else:
            logger.warning("Unknown cmd_type %r - ignoring", cmd_type)
            self._last_seq_expected = seq + 1
            self.state["last_accepted_seq"] = seq
            save_state(self.state)
            return True

    def run_once(self) -> None:
        if not self.check_provisioning():
            print_provision_instructions()
            return

        sock, key, nonce_base, sid = self.connect_handshake()
        self._sock = sock
        seq_expected = max(self.state.get("last_accepted_seq", -1) + 1, 0)
        logger.info("Ready; expecting seq >= %d", seq_expected)

        try:
            while True:
                hdr = recv_exact(sock, 4)
                seq = struct.unpack(">I", hdr)[0]
                iv = recv_exact(sock, 12)
                ct_len = struct.unpack(">I", recv_exact(sock, 4))[0]
                if ct_len <= 0 or ct_len > MAX_CIPHER_LEN:
                    logger.error("Invalid ciphertext length %d", ct_len)
                    break
                ct = recv_exact(sock, ct_len)
                tag = recv_exact(sock, 16)

                if seq < seq_expected:
                    logger.warning("Replay/out-of-order seq=%d expected>= %d", seq, seq_expected)
                    logger.error("Potential attack - disconnecting for safety")
                    break

                aad = sid + seq.to_bytes(4, "big")
                try:
                    pt = aes_gcm_decrypt(key, iv, aad, ct, tag)
                except Exception as e:
                    logger.error("Decrypt failed: %s", e)
                    break

                cont = self._process_payload(sid, seq, pt, key)
                if not cont:
                    break

        except ConnectionError:
            logger.info("Connection closed by GS")
        finally:
            try:
                sock.close()
            except Exception:
                pass
            logger.info("Exiting run_once loop")
            self._sock = None

    def run_forever(self) -> None:
        self._running = True
        while self._running:
            try:
                logger.info("Attempting connect to GS %s:%d", self.gs_ip, self.gs_port)
                self.run_once()
            except Exception as e:
                logger.exception("Run error: %s", e)
            if not self._running:
                break
            logger.info("Sleeping %ds before reconnect", RECONNECT_BACKOFF)
            time.sleep(RECONNECT_BACKOFF)

    def stop(self) -> None:
        self._running = False
        try:
            if self._sock:
                self._sock.shutdown(socket.SHUT_RDWR)
                self._sock.close()
        except Exception:
            pass

    def _execute(self, cmd_text: str) -> None:
        cmd = cmd_text.strip()
        upcmd = cmd.upper()
        if self.mav:
            try:
                if upcmd == "ARM":
                    self.mav.mav.command_long_send(self.mav.target_system, self.mav.target_component,
                                                   mavutil.mavlink.MAV_CMD_COMPONENT_ARM_DISARM, 0, 1, 0,0,0,0,0,0)
                    logger.info("MAVLink ARM sent")
                elif upcmd == "DISARM":
                    self.mav.mav.command_long_send(self.mav.target_system, self.mav.target_component,
                                                   mavutil.mavlink.MAV_CMD_COMPONENT_ARM_DISARM, 0, 0, 0,0,0,0,0,0,0)
                    logger.info("MAVLink DISARM sent")
                elif upcmd.startswith("TAKEOFF"):
                    parts = upcmd.split()
                    alt = float(parts[1]) if len(parts) > 1 else 10.0
                    self.mav.mav.command_long_send(self.mav.target_system, self.mav.target_component,
                                                   mavutil.mavlink.MAV_CMD_NAV_TAKEOFF, 0, 0,0,0,0,0,0,alt)
                    logger.info("MAVLink TAKEOFF alt=%s", alt)
                else:
                    logger.info("MAVLink: unknown command: %s", cmd)
            except Exception as e:
                logger.error("MAVLink exec error: %s", e)
        else:
            logger.info("EXEC (simulated): %s", cmd)

# ---------------------------
# Provision instructions / CLI helpers
# ---------------------------

def print_provision_instructions() -> None:
    print("\nProvision GS public keys onto the drone device (out-of-band):")
    print("  scp ~/path/to/keys/gs_kem_pub.bin drone@drones.local:~/drone/keys/")
    print("  scp ~/path/to/keys/gs_sig_pub.bin drone@drones.local:~/drone/keys/")
    print("Set secure permissions:")
    print("  chmod 700 keys && chmod 600 keys/*\n")


def show_state() -> None:
    s = load_state()
    print("drone state:", json.dumps(s, indent=2))

# ---------------------------
# Signal handling + CLI
# ---------------------------

def _install_signal_handlers(client: DroneClient):
    def _sigint(signum, frame):
        logger.info("Received signal %s - shutting down", signum)
        client.stop()
    signal.signal(signal.SIGINT, _sigint)
    signal.signal(signal.SIGTERM, _sigint)


def _make_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="drone.py", description="Secure PQC Drone Client")
    p.add_argument("--gs-ip", default=GS_IP, help="Ground station IP")
    p.add_argument("--gs-port", default=GS_PORT, type=int, help="Ground station port")
    p.add_argument("--id", default=DRONE_ID, help="Drone ID (string)")
    p.add_argument("--show-state", action="store_true", help="Display persisted state and exit")
    p.add_argument("--provision-instructions", action="store_true", help="Show provisioning instructions and exit")
    p.add_argument("--once", action="store_true", help="Connect/receive once and exit (no reconnect loop)")
    p.add_argument("--no-mav", action="store_true", help="Disable MAV even if installed")
    return p


def main(argv=None):
    argv = argv if argv is not None else sys.argv[1:]
    parser = _make_parser()
    args = parser.parse_args(argv)

    if args.show_state:
        show_state()
        return
    if args.provision_instructions:
        print_provision_instructions()
        return

    logger.info("Drone starting. ID=%s GS=%s:%d", args.id, args.gs_ip, args.gs_port)

    # quick sanity checks - ensure oqs algorithm availability
    try:
        _ = oqs.KeyEncapsulation(KEM_ALG)
        _ = oqs.Signature(SIG_ALG)
    except Exception as e:
        logger.error("oqs algorithms unavailable: %s", e)
        sys.exit(1)

    client = DroneClient(gs_ip=args.gs_ip, gs_port=args.gs_port, drone_id=args.id)
    if args.no_mav:
        client.mav = None

    _install_signal_handlers(client)
    try:
        if args.once:
            client.run_once()
        else:
            client.run_forever()
    except KeyboardInterrupt:
        logger.info("Interrupted by user")
    except Exception as e:
        logger.exception("Unhandled error: %s", e)
    finally:
        client.stop()


if __name__ == "__main__":
    main()
