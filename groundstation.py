#!/usr/bin/env python3
"""
groundstation.py — Hardened Ground Station for PQC-Drone (Kyber512 + ML-DSA-44 + AES-256-GCM)

Features / behavior:
 - Works with liboqs-python bindings that have different API shapes (0.14.x, 0.15+)
 - Keeps one live oqs.KeyEncapsulation and one live oqs.Signature instance that hold secrets
 - If binding doesn't allow importing private keys, backs up on-disk keys and generates
   fresh in-memory keypairs (public key will change) — safe fallback for older bindings.
 - Robust decapsulation: tries live object first; if that fails attempts to import
   historical private keys (if import is supported) to decapsulate older ciphertexts.
 - On first session establishment the GS **pushes** a rotation package (gs_kem_pub + gs_sig_pub + ts)
   to the drone so the drone will learn the GS public keys. Also automatically sends a rotation
   package whenever GS keys change.
 - Full command formatting that matches drone.py expectations:
       plaintext: sid(4) | seq(4) | cmd_type_len(4) | cmd_type | body_len(4) | body | sig_len(4) | sig
   and signature is calculated over (sid + seq + cmd_type + body).
 - Atomic file writes, safe backups, operator console (list, send, broadcast, provision, revoke, rotate, ...)

Drop-in replacement for your previous groundstation.py; start it and use the operator console.
"""

from __future__ import annotations

import base64
import hmac
import json
import os
import shutil
import socket
import struct
import threading
import time
from hashlib import sha256
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import oqs
from Crypto.Cipher import AES

# -------------------------
# Configuration / constants
# -------------------------
HOST = "0.0.0.0"
PORT = int(os.getenv("PORT", "5005"))

ROOT_DIR = Path(os.getenv("PQC_ROOT", ".")).resolve()
KEY_DIR = (ROOT_DIR / "keys")
KEY_DIR.mkdir(parents=True, exist_ok=True)

DRONE_KEYS_DIR = KEY_DIR / "drones"
DRONE_KEYS_DIR.mkdir(exist_ok=True)

BACKUP_DIR = KEY_DIR / "backups"
BACKUP_DIR.mkdir(exist_ok=True)

STATE_DIR = KEY_DIR / "state"
STATE_DIR.mkdir(parents=True, exist_ok=True)

LOG_FILE = KEY_DIR / "gs.log"
DRONE_STATE_FILE = STATE_DIR / "drone_state.json"

KEM_ALG = "Kyber512"
SIG_ALG = "ML-DSA-44"

SESSION_TIMEOUT = int(os.getenv("SESSION_TIMEOUT", "60"))
MAX_CONNS = 128
MAX_PAYLOAD = 256 * 1024

# -------------------------
# Simple logging (file + stdout)
# -------------------------
def _log(msg: str, *args) -> None:
    line = f"[GS {time.strftime('%Y-%m-%d %H:%M:%S')}] " + (msg % args if args else msg)
    print(line)
    try:
        with open(LOG_FILE, "a") as f:
            f.write(line + "\n")
    except Exception:
        pass

# -------------------------
# Safe file helpers
# -------------------------
def atomic_write(path: Path, data: bytes) -> None:
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.parent.mkdir(parents=True, exist_ok=True)
    with open(tmp, "wb") as f:
        f.write(data)
        f.flush()
        try:
            os.fsync(f.fileno())
        except Exception:
            pass
    tmp.replace(path)


def recv_exact(sock: socket.socket, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("socket closed")
        buf.extend(chunk)
    return bytes(buf)


# -------------------------
# HKDF & AES-GCM helpers (must match drone)
# -------------------------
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
    okm = hkdf_expand(prk, info, 48)  # 32 key + 12 nonce_base + 4 sid
    K = okm[:32]
    nonce_base = okm[32:44]
    sid = okm[44:48]
    return K, nonce_base, sid


def aes_gcm_encrypt(key: bytes, nonce_base: bytes, seq: int, aad: bytes, pt: bytes) -> Tuple[bytes, bytes, bytes]:
    if seq >= 2 ** 32:
        raise RuntimeError("seq exhausted")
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


# -------------------------
# OQS helpers: robust generation/export/import for different binding shapes
# -------------------------
def _safe_generate_kem_pair(kem_obj) -> Tuple[bytes, bytes]:
    """
    Generate a KEM keypair using the live kem_obj that holds secrets.
    Return (pub, priv_bytes) or raise.
    """
    res = kem_obj.generate_keypair()
    if isinstance(res, tuple) and len(res) == 2:
        pub, priv = res
        return bytes(pub), bytes(priv)
    pub = bytes(res)
    for meth in ("export_secret_key", "export_private_key", "export_secret_key_bytes", "export_private_key_bytes"):
        if hasattr(kem_obj, meth):
            priv = getattr(kem_obj, meth)()
            return bytes(pub), bytes(priv)
    if hasattr(kem_obj, "secret_key"):
        try:
            return pub, bytes(getattr(kem_obj, "secret_key"))
        except Exception:
            pass
    raise RuntimeError("Could not export KEM private bytes from live object")


def _safe_generate_sig_pair(sig_obj) -> Tuple[bytes, bytes]:
    res = sig_obj.generate_keypair()
    if isinstance(res, tuple) and len(res) == 2:
        pub, priv = res
        return bytes(pub), bytes(priv)
    pub = bytes(res)
    for meth in ("export_secret_key", "export_private_key", "export_secret_key_bytes", "export_private_key_bytes"):
        if hasattr(sig_obj, meth):
            priv = getattr(sig_obj, meth)()
            return bytes(pub), bytes(priv)
    if hasattr(sig_obj, "secret_key"):
        try:
            return pub, bytes(getattr(sig_obj, "secret_key"))
        except Exception:
            pass
    raise RuntimeError("Could not export Signature private bytes from live object")


def _sig_verify_with_temp(pub: bytes, msg: bytes, sig: bytes) -> bool:
    """
    Verify signature using a temporary Signature object; tolerant to API differences.
    """
    try:
        with oqs.Signature(SIG_ALG) as s:
            # Most common: s.verify(msg, sig, pub)
            if hasattr(s, "verify"):
                try:
                    r = s.verify(msg, sig, pub)
                    if isinstance(r, bool):
                        return r
                    return True
                except TypeError:
                    # some bindings might have different param ordering
                    try:
                        r2 = s.verify(sig, msg, pub)
                        if isinstance(r2, bool):
                            return r2
                        return True
                    except Exception:
                        pass
            if hasattr(s, "verify_message"):
                try:
                    r3 = s.verify_message(msg, sig, pub)
                    if isinstance(r3, bool):
                        return r3
                    return True
                except Exception:
                    pass
    except Exception:
        pass
    return False


# -------------------------
# Session object
# -------------------------
class Session:
    def __init__(self, conn: socket.socket, addr: Tuple[str, int], key: bytes, nonce_base: bytes, sid: bytes, drone_id: str, drone_pub: bytes):
        self.conn = conn
        self.addr = addr
        self.key = key
        self.nonce_base = nonce_base
        self.sid = sid
        self.drone_id = drone_id
        self.drone_pub = drone_pub
        self.created = time.time()
        self.last_seq = -1
        self.lock = threading.RLock()
        self.telemetry: List[Dict[str, Any]] = []
        # flag whether rotation package already pushed to drone in this session
        self.rotation_pushed = False

    def expired(self) -> bool:
        return (time.time() - self.created) > SESSION_TIMEOUT

    def valid_seq(self, seq: int) -> bool:
        if self.expired():
            return False
        if seq <= self.last_seq:
            return False
        self.last_seq = seq
        return True

    def send_command(self, seq: int, cmd_bytes: bytes, sig_obj, cmd_type: bytes = b"CMD") -> None:
        """
        Build correctly formatted plaintext, sign with live sig_obj, encrypt and send.
        Plaintext format (as drone expects):
          sid(4) | seq(4) | cmd_type_len(4) | cmd_type | body_len(4) | body | sig_len(4) | sig
        Signature is computed over (sid + seq + cmd_type + body).
        """
        signed_msg = self.sid + seq.to_bytes(4, "big") + cmd_type + cmd_bytes

        # sign using live signature object
        sig_bytes = None
        if hasattr(sig_obj, "sign"):
            sig_bytes = sig_obj.sign(signed_msg)
        elif hasattr(sig_obj, "sign_message"):
            sig_bytes = sig_obj.sign_message(signed_msg)
        else:
            raise RuntimeError("Signature object lacks signing method")

        payload = (
            self.sid
            + seq.to_bytes(4, "big")
            + len(cmd_type).to_bytes(4, "big")
            + cmd_type
            + len(cmd_bytes).to_bytes(4, "big")
            + cmd_bytes
            + len(sig_bytes).to_bytes(4, "big")
            + bytes(sig_bytes)
        )

        aad = self.sid + seq.to_bytes(4, "big")
        iv, ct, tag = aes_gcm_encrypt(self.key, self.nonce_base, seq, aad, payload)
        pkt = struct.pack(">I", seq) + iv + struct.pack(">I", len(ct)) + ct + tag

        with self.lock:
            self.conn.sendall(pkt)
            # update last_seq to reflect we sent a command (prevents reuse)
            self.last_seq = seq


# -------------------------
# GroundStation server
# -------------------------
class GroundStation:
    def __init__(self, host: str = HOST, port: int = PORT):
        self.host = host
        self.port = port
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind((self.host, self.port))
        self.sock.listen(MAX_CONNS)

        self.sessions: Dict[str, Session] = {}
        self._stop = threading.Event()

        # persistent drone state
        self.drone_state = self._load_drone_state()

        # live OQS objects (hold secrets)
        self.kem = oqs.KeyEncapsulation(KEM_ALG)
        self.sig = oqs.Signature(SIG_ALG)

        # capabilities detection
        self.kem_supports_import = any(hasattr(self.kem, n) for n in ("import_secret_key", "import_key"))
        self.sig_supports_import = any(hasattr(self.sig, n) for n in ("import_secret_key", "import_key"))

        # key file paths
        self.GS_KEM_PUB = KEY_DIR / "gs_kem_pub.bin"
        self.GS_KEM_PRIV = KEY_DIR / "gs_kem_priv.bin"
        self.GS_SIG_PUB = KEY_DIR / "gs_sig_pub.bin"
        self.GS_SIG_PRIV = KEY_DIR / "gs_sig_priv.bin"

        # stored bytes (may or may not be re-importable)
        self.kem_pub: Optional[bytes] = None
        self.kem_priv: Optional[bytes] = None
        self.sig_pub: Optional[bytes] = None
        self.sig_priv: Optional[bytes] = None

        # initialize crypto material
        self._init_crypto()

        _log("GS listening on %s:%d", self.host, self.port)

    def _load_drone_state(self) -> Dict[str, Any]:
        try:
            return json.loads(Path(DRONE_STATE_FILE).read_text())
        except Exception:
            return {}

    def _save_drone_state(self) -> None:
        try:
            atomic_write(Path(DRONE_STATE_FILE), json.dumps(self.drone_state, separators=(",", ":"), sort_keys=True).encode())
        except Exception:
            pass

    # -------------------------
    # Initialization / crypto
    # -------------------------
    def _init_crypto(self) -> None:
        BACKUP_DIR.mkdir(parents=True, exist_ok=True)

        # ---- KEM handling ----
        if self.GS_KEM_PUB.exists() and self.GS_KEM_PRIV.exists():
            on_disk_pub = self.GS_KEM_PUB.read_bytes()
            on_disk_priv = self.GS_KEM_PRIV.read_bytes()
            if self.kem_supports_import:
                try:
                    if hasattr(self.kem, "import_secret_key"):
                        self.kem.import_secret_key(on_disk_priv)
                    elif hasattr(self.kem, "import_key"):
                        self.kem.import_key(on_disk_priv)
                    self.kem_pub = on_disk_pub
                    self.kem_priv = on_disk_priv
                    _log("Loaded GS KEM private into live object (import supported)")
                except Exception as e:
                    _log("Failed to import KEM private into live object despite API: %s", e)
                    self._backup_and_gen_kem(on_disk_pub, on_disk_priv)
            else:
                # cannot import -> backup & generate new live pair (public will change)
                _log("liboqs binding does NOT support importing KEM private keys. Backing up & generating new in-memory KEM pair.")
                self._backup_and_gen_kem(on_disk_pub, on_disk_priv)
        else:
            _log("GS KEM keys missing -> generating new keypair")
            pub, priv = _safe_generate_kem_pair(self.kem)
            atomic_write(self.GS_KEM_PUB, pub)
            atomic_write(self.GS_KEM_PRIV, priv)
            self.kem_pub = pub
            self.kem_priv = priv
            _log("Saved new GS KEM keypair to %s", KEY_DIR)

        # ---- Signature handling ----
        if self.GS_SIG_PUB.exists() and self.GS_SIG_PRIV.exists():
            on_disk_pub = self.GS_SIG_PUB.read_bytes()
            on_disk_priv = self.GS_SIG_PRIV.read_bytes()
            if self.sig_supports_import:
                try:
                    if hasattr(self.sig, "import_secret_key"):
                        self.sig.import_secret_key(on_disk_priv)
                    elif hasattr(self.sig, "import_key"):
                        self.sig.import_key(on_disk_priv)
                    self.sig_pub = on_disk_pub
                    self.sig_priv = on_disk_priv
                    _log("Loaded GS Signature private into live object (import supported)")
                except Exception as e:
                    _log("Failed to import Signature private despite API: %s", e)
                    self._backup_and_gen_sig(on_disk_pub, on_disk_priv)
            else:
                _log("liboqs binding does NOT support importing Signature private keys. Backing up & generating new in-memory signature keypair.")
                self._backup_and_gen_sig(on_disk_pub, on_disk_priv)
        else:
            _log("GS Signature keys missing -> generating new keypair")
            pub, priv = _safe_generate_sig_pair(self.sig)
            atomic_write(self.GS_SIG_PUB, pub)
            atomic_write(self.GS_SIG_PRIV, priv)
            self.sig_pub = pub
            self.sig_priv = priv
            _log("Saved new GS Signature keypair to %s", KEY_DIR)

    def _backup_and_gen_kem(self, old_pub: bytes, old_priv: bytes) -> None:
        ts = time.strftime("%Y%m%d-%H%M%S")
        atomic_write(BACKUP_DIR / f"{self.GS_KEM_PUB.name}.{ts}.bak", old_pub)
        atomic_write(BACKUP_DIR / f"{self.GS_KEM_PRIV.name}.{ts}.bak", old_priv)
        pub, priv = _safe_generate_kem_pair(self.kem)
        atomic_write(self.GS_KEM_PUB, pub)
        atomic_write(self.GS_KEM_PRIV, priv)
        self.kem_pub = pub
        self.kem_priv = priv
        _log("Backed up old KEM keys and generated new in-memory KEM pair (public changed)")

    def _backup_and_gen_sig(self, old_pub: bytes, old_priv: bytes) -> None:
        ts = time.strftime("%Y%m%d-%H%M%S")
        atomic_write(BACKUP_DIR / f"{self.GS_SIG_PUB.name}.{ts}.bak", old_pub)
        atomic_write(BACKUP_DIR / f"{self.GS_SIG_PRIV.name}.{ts}.bak", old_priv)
        pub, priv = _safe_generate_sig_pair(self.sig)
        atomic_write(self.GS_SIG_PUB, pub)
        atomic_write(self.GS_SIG_PRIV, priv)
        self.sig_pub = pub
        self.sig_priv = priv
        _log("Backed up old Signature keys and generated new in-memory signature pair (public changed)")

    # -------------------------
    # KEM decapsulation using live object (robust) + fallback to historical privs
    # -------------------------
    def _try_decap_with_temp_priv(self, priv_bytes: bytes, ct: bytes) -> Optional[bytes]:
        """
        Attempt to import priv_bytes into a temporary KEM object and decapsulate ct.
        This only works if the binding supports import on temporary objects.
        """
        try:
            with oqs.KeyEncapsulation(KEM_ALG) as tk:
                if hasattr(tk, "import_secret_key"):
                    tk.import_secret_key(priv_bytes)
                elif hasattr(tk, "import_key"):
                    tk.import_key(priv_bytes)
                # try common decap method names
                for meth in ("decap", "decap_secret", "decapsulate", "decapsulate_secret"):
                    if hasattr(tk, meth):
                        res = getattr(tk, meth)(ct)
                        if isinstance(res, tuple) and len(res) >= 1:
                            return bytes(res[0])
                        if isinstance(res, (bytes, bytearray)):
                            return bytes(res)
                        # some bindings set attribute
                        if hasattr(tk, "shared_secret"):
                            ss = getattr(tk, "shared_secret")
                            if isinstance(ss, (bytes, bytearray)):
                                return bytes(ss)
                # fallback to attribute
                if hasattr(tk, "shared_secret"):
                    ss = getattr(tk, "shared_secret")
                    if isinstance(ss, (bytes, bytearray)):
                        return bytes(ss)
        except Exception:
            pass
        return None

    def kem_decap_live(self, ct: bytes) -> bytes:
        """
        Decapsulate with the persistent self.kem object when possible. If that fails,
        attempt to use historical private keys from backups (if import is supported).
        """
        # try live object first (most common)
        for meth in ("decap", "decap_secret", "decapsulate", "decapsulate_secret"):
            if hasattr(self.kem, meth):
                try:
                    res = getattr(self.kem, meth)(ct)
                    if isinstance(res, tuple) and len(res) >= 1:
                        return bytes(res[0])
                    if isinstance(res, (bytes, bytearray)):
                        return bytes(res)
                except Exception:
                    # continue to try other methods and fallbacks
                    pass
        # try attribute fallback
        if hasattr(self.kem, "shared_secret"):
            try:
                ss = getattr(self.kem, "shared_secret")
                if isinstance(ss, (bytes, bytearray)):
                    return bytes(ss)
            except Exception:
                pass

        # fallback: if import supported, attempt historical priv files in backups
        if self.kem_supports_import:
            # search backups for *_gs_kem_priv.bin.*.bak or existing GS_KEM_PRIV file
            cand_files: List[Path] = []
            if self.GS_KEM_PRIV.exists():
                cand_files.append(self.GS_KEM_PRIV)
            for p in BACKUP_DIR.glob(f"{self.GS_KEM_PRIV.name}.*.bak"):
                cand_files.append(p)
            for p in cand_files:
                try:
                    priv = p.read_bytes()
                except Exception:
                    continue
                ss = self._try_decap_with_temp_priv(priv, ct)
                if ss:
                    _log("Decapsulation succeeded using imported private from %s", p)
                    return ss

        raise RuntimeError("No compatible KEM decapsulation method succeeded")

    # -------------------------
    # Key rotation: backup & new keys; teardown sessions
    # -------------------------
    def rotate_keys(self, reason: str = "manual") -> None:
        ts = time.strftime("%Y%m%d-%H%M%S")
        _log("Rotating GS keys: %s", reason)
        for p in (self.GS_KEM_PUB, self.GS_KEM_PRIV, self.GS_SIG_PUB, self.GS_SIG_PRIV):
            if p.exists():
                atomic_write(BACKUP_DIR / f"{p.name}.{ts}.bak", p.read_bytes())
                try:
                    p.unlink()
                except Exception:
                    pass
        # recreate live objects (they will hold secrets)
        self.kem = oqs.KeyEncapsulation(KEM_ALG)
        self.sig = oqs.Signature(SIG_ALG)
        pub, priv = _safe_generate_kem_pair(self.kem)
        atomic_write(self.GS_KEM_PUB, pub)
        atomic_write(self.GS_KEM_PRIV, priv)
        pub, priv = _safe_generate_sig_pair(self.sig)
        atomic_write(self.GS_SIG_PUB, pub)
        atomic_write(self.GS_SIG_PRIV, priv)

        # update in-memory pointers
        self.kem_pub = self.GS_KEM_PUB.read_bytes()
        try:
            self.kem_priv = self.GS_KEM_PRIV.read_bytes()
        except Exception:
            self.kem_priv = None
        self.sig_pub = self.GS_SIG_PUB.read_bytes()
        try:
            self.sig_priv = self.GS_SIG_PRIV.read_bytes()
        except Exception:
            self.sig_priv = None

        # teardown sessions to avoid mixing keys and then inform reconnect
        for did, sess in list(self.sessions.items()):
            try:
                sess.conn.shutdown(socket.SHUT_RDWR)
                sess.conn.close()
            except Exception:
                pass
            del self.sessions[did]
        _log("Key rotation complete - backups in %s", BACKUP_DIR)

    # -------------------------
    # Drone provisioning helpers
    # -------------------------
    def list_provisioned_drones(self) -> List[str]:
        return sorted([p.stem for p in DRONE_KEYS_DIR.glob("*.pub")])

    def provision_drone_pubkey(self, file_path: Path, drone_id: str) -> None:
        if not file_path.exists():
            raise FileNotFoundError(str(file_path))
        dest = DRONE_KEYS_DIR / f"{drone_id}.pub"
        atomic_write(dest, file_path.read_bytes())
        _log("Provisioned drone pubkey for %s", drone_id)

    def revoke_drone(self, drone_id: str) -> None:
        p = DRONE_KEYS_DIR / f"{drone_id}.pub"
        if p.exists():
            dest = BACKUP_DIR / f"{p.name}.revoked.{time.strftime('%Y%m%d-%H%M%S')}"
            atomic_write(dest, p.read_bytes())
            p.unlink()
            _log("Revoked %s (moved to backups)", drone_id)
        else:
            _log("No such drone to revoke: %s", drone_id)

    def load_drone_pub(self, drone_id: str) -> Optional[bytes]:
        p = DRONE_KEYS_DIR / f"{drone_id}.pub"
        if not p.exists():
            return None
        return p.read_bytes()

    # -------------------------
    # Prepare rotation package (JSON) to push to drone
    # -------------------------
    def _build_rotation_package(self) -> bytes:
        """
        Returns JSON bytes containing base64-encoded gs_kem_pub and gs_sig_pub and timestamp.
        Drone expects {"gs_kem_pub":"...", "gs_sig_pub":"...", "ts": <int> } as body for ROTATE.
        """
        pkg = {
            "gs_kem_pub": base64.b64encode(self.kem_pub).decode(),
            "gs_sig_pub": base64.b64encode(self.sig_pub).decode(),
            "ts": int(time.time()),
        }
        return json.dumps(pkg, separators=(",", ":")).encode()

    # -------------------------
    # Networking / session handling
    # -------------------------
    def serve_forever(self) -> None:
        t = threading.Thread(target=self._accept_loop, daemon=True)
        t.start()
        _log("Accept loop started")
        try:
            self.operator_console()
        finally:
            _log("Shutting down")
            self._stop.set()
            try:
                self.sock.close()
            except Exception:
                pass

    def _accept_loop(self) -> None:
        while not self._stop.is_set():
            try:
                conn, addr = self.sock.accept()
                _log("Incoming connection from %s:%d", addr[0], addr[1])
                threading.Thread(target=self._handle_connection, args=(conn, addr), daemon=True).start()
            except Exception as e:
                _log("Accept error: %s", e)
                time.sleep(0.3)

    def _handle_connection(self, conn: socket.socket, addr: Tuple[str, int]) -> None:
        peer = f"{addr[0]}:{addr[1]}"
        try:
            # Read handshake framing: len(ct) | ct | len(sig) | sig | len(id) | id
            ct_len = struct.unpack(">I", recv_exact(conn, 4))[0]
            if ct_len <= 0 or ct_len > MAX_PAYLOAD:
                _log("Bad ct_len from %s", peer)
                conn.close()
                return
            ct = recv_exact(conn, ct_len)

            sig_len = struct.unpack(">I", recv_exact(conn, 4))[0]
            if sig_len <= 0 or sig_len > 65536:
                _log("Bad sig_len from %s", peer)
                conn.close()
                return
            sig = recv_exact(conn, sig_len)

            id_len = struct.unpack(">I", recv_exact(conn, 4))[0]
            if id_len <= 0 or id_len > 512:
                _log("Bad id_len from %s", peer)
                conn.close()
                return
            drone_id_b = recv_exact(conn, id_len)
            drone_id = drone_id_b.decode(errors="ignore")

            _log("Handshake from drone=%s peer=%s", drone_id, peer)

            # check provisioning
            drone_pub = self.load_drone_pub(drone_id)
            if drone_pub is None:
                _log("No provisioned pubkey for drone %s. Rejecting", drone_id)
                conn.close()
                return

            # verify drone signature on (ct || drone_id)
            if not _sig_verify_with_temp(drone_pub, ct + drone_id_b, sig):
                _log("Invalid drone signature from %s -> rotate and reject", drone_id)
                # rotate on anomaly
                try:
                    self.rotate_keys("invalid_drone_sig")
                except Exception:
                    pass
                conn.close()
                return

            # decapsulate using the live KEM object, with fallback to historical privs
            try:
                shared = self.kem_decap_live(ct)
            except Exception as e:
                _log("KEM decap failed for %s: %s", drone_id, e)
                conn.close()
                return

            key, nonce_base, sid = derive_session(shared)

            # create and register session
            sess = Session(conn, addr, key, nonce_base, sid, drone_id, drone_pub)
            self.sessions[drone_id] = sess
            _log("Session established with %s sid=%s", drone_id, sid.hex())

            # Immediately push rotation package if drone likely doesn't have current GS pubs
            # We will push rotation once per session; this is safe because it's signed & encrypted.
            try:
                # build rotation body
                rot_body = self._build_rotation_package()
                # send as ROTATE command (seq = sess.last_seq + 1)
                seq = sess.last_seq + 1
                sess.send_command(seq, rot_body, self.sig, cmd_type=b"ROTATE")
                sess.rotation_pushed = True
                _log("Pushed rotation package to %s sid=%s", drone_id, sid.hex())
            except Exception as e:
                _log("Failed to push rotation package to %s: %s", drone_id, e)

            # spawn receiver
            threading.Thread(target=self._session_receiver, args=(sess,), daemon=True).start()

        except Exception as e:
            _log("Handshake/conn error %s: %s", peer, e)
            try:
                conn.close()
            except Exception:
                pass

    def _session_receiver(self, session: Session) -> None:
        conn = session.conn
        drone_id = session.drone_id
        try:
            while True:
                # incoming telemetry frame: t_seq(4) | iv(12) | ct_len(4) | ct | tag(16)
                hdr = recv_exact(conn, 4)
                t_seq = struct.unpack(">I", hdr)[0]
                iv = recv_exact(conn, 12)
                ct_len = struct.unpack(">I", recv_exact(conn, 4))[0]
                if ct_len <= 0 or ct_len > MAX_PAYLOAD:
                    _log("Telemetry ct_len invalid from %s", drone_id)
                    break
                ct = recv_exact(conn, ct_len)
                tag = recv_exact(conn, 16)

                aad = session.sid + t_seq.to_bytes(4, "big") + b"TELEM"
                try:
                    pt = aes_gcm_decrypt(session.key, iv, aad, ct, tag)
                except Exception as e:
                    _log("Telemetry decrypt failed for %s: %s", drone_id, e)
                    # rotate keys on repeated anomalies
                    try:
                        self.rotate_keys("telemetry_decrypt_fail")
                    except Exception:
                        pass
                    break

                # parse telemetry: ts(8) | drone_id_len(4) | drone_id | body_len(4) | body | sig_len(4) | sig
                try:
                    mv = memoryview(pt)
                    off = 0
                    ts = int.from_bytes(bytes(mv[off:off + 8]), "big")
                    off += 8
                    did_len = int.from_bytes(bytes(mv[off:off + 4]), "big")
                    off += 4
                    did = bytes(mv[off:off + did_len])
                    off += did_len
                    body_len = int.from_bytes(bytes(mv[off:off + 4]), "big")
                    off += 4
                    body = bytes(mv[off:off + body_len])
                    off += body_len
                    sig_len = int.from_bytes(bytes(mv[off:off + 4]), "big")
                    off += 4
                    sig = bytes(mv[off:off + sig_len])
                    off += sig_len
                except Exception as e:
                    _log("Telemetry parse failed for %s: %s", drone_id, e)
                    try:
                        self.rotate_keys("telemetry_parse_error")
                    except Exception:
                        pass
                    break

                # verify telemetry signature: drone signs (drone_id || body)
                if not _sig_verify_with_temp(session.drone_pub, did + body, sig):
                    _log("Telemetry signature invalid for %s", drone_id)
                    try:
                        self.rotate_keys("telemetry_sig_fail")
                    except Exception:
                        pass
                    break

                # decode body
                try:
                    body_json = json.loads(body.decode())
                except Exception:
                    body_json = {"raw": body.hex()}

                # persist telemetry in session
                entry = {"ts": ts, "drone_id": did.decode(errors="ignore"), "body": body_json, "recv_at": time.time(), "t_seq": t_seq}
                session.telemetry.append(entry)
                _log("Telemetry from %s: %s", drone_id, body_json)

                # persist last accepted t_seq
                ds = self.drone_state.get(drone_id, {})
                last = ds.get("last_accepted_tseq", -1)
                if t_seq > last:
                    ds["last_accepted_tseq"] = t_seq
                    self.drone_state[drone_id] = ds
                    self._save_drone_state()

        except ConnectionError:
            _log("Connection closed by drone %s", drone_id)
        except Exception as e:
            _log("Session receiver error for %s: %s", drone_id, e)
        finally:
            try:
                conn.close()
            except Exception:
                pass
            if drone_id in self.sessions:
                del self.sessions[drone_id]
                _log("Session removed for %s", drone_id)

    # -------------------------
    # Operator console
    # -------------------------
    def operator_console(self) -> None:
        menu = (
            "Commands:\n"
            "  help\n"
            "  list                          - list sessions & provisioned drones\n"
            "  send <drone_id> <COMMAND>     - send command to drone\n"
            "  broadcast <COMMAND>           - send to all connected drones\n"
            "  provision <drone_id> <pubfile> - provision drone public key\n"
            "  revoke <drone_id>             - revoke drone public key\n"
            "  rotate <reason>               - rotate GS keys (backup & new keys)\n"
            "  show-telemetry <drone_id>     - show last telemetry entries\n"
            "  export-logs <dest_path>       - copy GS log\n"
            "  shutdown                      - gracefully stop server\n"
        )
        print(menu)
        while True:
            try:
                line = input("GS> ").strip()
            except (EOFError, KeyboardInterrupt):
                print()
                break
            if not line:
                continue
            parts = line.split(" ", 2)
            cmd = parts[0].lower()
            try:
                if cmd == "help":
                    print(menu)
                elif cmd == "list":
                    print("Sessions:", list(self.sessions.keys()))
                    print("Provisioned drones:", self.list_provisioned_drones())
                elif cmd == "send":
                    if len(parts) < 3:
                        print("usage: send <drone_id> <COMMAND>")
                        continue
                    drone_id = parts[1]
                    command_text = parts[2]
                    sess = self.sessions.get(drone_id)
                    if not sess:
                        print("No active session for", drone_id)
                    else:
                        seq = sess.last_seq + 1
                        try:
                            sess.send_command(seq, command_text.encode(), self.sig, cmd_type=b"CMD")
                            print("Sent", command_text, "seq", seq, "to", drone_id)
                        except Exception as e:
                            print("Send error:", e)
                elif cmd == "broadcast":
                    if len(parts) < 2:
                        print("usage: broadcast <COMMAND>")
                        continue
                    command_text = parts[1]
                    for did, sess in list(self.sessions.items()):
                        seq = sess.last_seq + 1
                        try:
                            sess.send_command(seq, command_text.encode(), self.sig, cmd_type=b"CMD")
                            print("Sent to", did, "seq", seq)
                        except Exception as e:
                            print("Error sending to", did, e)
                elif cmd == "provision":
                    if len(parts) < 3:
                        print("usage: provision <drone_id> <pubfile>")
                        continue
                    drone_id = parts[1]
                    src = Path(parts[2])
                    if not src.exists():
                        print("file not found:", src)
                        continue
                    self.provision_drone_pubkey(src, drone_id)
                    print("Provisioned", drone_id)
                elif cmd == "revoke":
                    if len(parts) < 2:
                        print("usage: revoke <drone_id>")
                        continue
                    self.revoke_drone(parts[1])
                    print("Revoked", parts[1])
                elif cmd == "rotate":
                    reason = parts[1] if len(parts) >= 2 else "manual"
                    self.rotate_keys(reason)
                    print("Rotation done.")
                elif cmd == "show-telemetry":
                    if len(parts) < 2:
                        print("usage: show-telemetry <drone_id>")
                        continue
                    drone_id = parts[1]
                    sess = self.sessions.get(drone_id)
                    if not sess:
                        print("No session for", drone_id)
                    else:
                        for ent in sess.telemetry[-50:]:
                            print(ent)
                elif cmd == "export-logs":
                    if len(parts) < 2:
                        print("usage: export-logs <dest_path>")
                        continue
                    dest = Path(parts[1])
                    try:
                        shutil.copy2(LOG_FILE, dest)
                        print("Log copied to", dest)
                    except Exception as e:
                        print("Failed to copy log:", e)
                elif cmd == "shutdown":
                    print("Shutting down server")
                    break
                else:
                    print("Unknown command. Type 'help'")
            except Exception as e:
                print("Command error:", e)
        # shutdown
        _log("Server shutting down by operator")
        self._stop.set()
        try:
            self.sock.close()
        except Exception:
            pass


# -------------------------
# Main
# -------------------------
def main() -> None:
    # check OQS algorithms available
    try:
        with oqs.KeyEncapsulation(KEM_ALG):
            pass
        with oqs.Signature(SIG_ALG):
            pass
    except Exception as e:
        _log("oqs algorithms unavailable: %s", e)
        raise SystemExit(1)

    gs = GroundStation(HOST, PORT)
    try:
        gs.serve_forever()
    except KeyboardInterrupt:
        _log("Interrupted by user")
    except Exception as e:
        _log("Unhandled exception: %s", e)
    finally:
        _log("Exiting")


if __name__ == "__main__":
    main()
