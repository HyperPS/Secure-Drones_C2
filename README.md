# Secure Post-Quantum Drone Transport

The **Post-Quantum Secure Command & Control (C2) framework** for drones using **liboqs**, **Kyber (KEM)**, **ML-DSA**, and **AES-256-GCM**.

This project demonstrates a **post-quantum secure transport layer** between a **Ground Station (GS)** and a **Raspberry Pi–based drone**.

**Research prototype only. Do not use it on a real drone or any untrusted network.**

I am not actively working on this project (as of December 2026). Fixes are welcome as pull requests.
 
Issues 1–4 were reproduced on localhost. The rest come from code review.
 
| # | Severity | Issue | Suggested fix |
|---|----------|-------|---------------|
| 1 | Critical | A handshake with a bad signature makes the ground station rotate its keys, so an unauthenticated sender who knows a drone ID can lock out every drone. | Reject and rate-limit. Never rotate keys on unauthenticated input. |
| 2 | Critical | A replayed handshake reuses the AES-GCM key and nonce. | Sign a fresh ground station challenge and mix it into HKDF. |
| 3 | High | A drone cannot reconnect after its first session, because sequence numbers restart at 0 on the ground station but not on the drone. | Keep sequence numbers per session. |
| 4 | High | A ground station restart or key rotation strands provisioned drones. | Reload keys with `secret_key=`. Deliver new public keys under the old key before switching. |
| 5 | High | No forward secrecy: every session is encapsulated to the same long-term Kyber key. | Ephemeral hybrid key exchange (X25519 + ML-KEM). |
| 6 | Safety | `LAND` and `FLY` are not implemented. Only `ARM`, `DISARM` and `TAKEOFF` reach the flight controller. | Implement an explicit command allowlist with limits. |
| 7 | Medium | Private keys and their backups are stored unencrypted. | Restrict permissions, encrypt at rest or use hardware key storage. |
| 8 | Medium | `SESSION_TIMEOUT` is not enforced and there is no timestamp window. | Expire sessions and rekey. |
| 9 | Medium | `revoke` does not close the drone's live session. | Close the session on revoke. |

drone.py does not send telemetry yet. The paper draft and slides describe features that the code does not implement.
---

## ✨ Key Features

- Post-Quantum Key Exchange using **Kyber**
- Post-Quantum Digital Signatures using **ML-DSA**
- **AES-256-GCM** authenticated encryption
- Session Identifier (SID) + monotonic sequence numbers
- Strong replay-attack protection
- Ground Station key rotation support
- Designed for **Raspberry Pi (ARM64 / aarch64)**
- Clean logging and reproducible experiments

---

## 📁 Project Structure

```

Secure-transport/
├── drone.py                  # Drone-side secure client
├── groundstation.py          # Ground Station server
├── keys/
│   ├── gs_kem_pub.bin        # GS KEM public key (copied to drone)
│   ├── gs_sig_pub.bin        # GS signature public key (copied to drone)
│   ├── drone_sig_pub.bin     # Drone signature public key (copied to GS)
├── state/
│   └── state.json            # Persistent session + replay state
├── results/
│   └── pqc_drone.pcap        # Encrypted traffic capture (optional)
└── README.md

````

---

## 🧰 System Requirements

### Drone (Raspberry Pi)

- Raspberry Pi 4 / 5
- Raspberry Pi OS **64-bit**
- Architecture: `aarch64`
- Python **3.11+**
- Network connectivity (Wi-Fi / Ethernet)

### Ground Station

- Kali Linux / Ubuntu / Debian
- Python **3.11+**

---

## 🔧 Install System Dependencies  
(Drone & Ground Station)

```bash
sudo apt update
sudo apt install -y \
  build-essential cmake ninja-build git \
  python3 python3-pip python3-venv \
  libssl-dev tcpdump
````

---

## 🔐 Build & Install liboqs

```bash
cd ~
git clone https://github.com/open-quantum-safe/liboqs.git
cd liboqs
mkdir build && cd build
cmake -GNinja -DCMAKE_INSTALL_PREFIX=$HOME/liboqs-install ..
ninja
ninja install
```

---

## 🧪 Install liboqs-python

```bash
cd ~
git clone https://github.com/open-quantum-safe/liboqs-python.git
cd liboqs-python
pip3 install .
```

---

## 🌍 Environment Variables (MANDATORY)

### Temporary (current shell)

```bash
export LD_LIBRARY_PATH=$HOME/liboqs-install/lib:$LD_LIBRARY_PATH
export C_INCLUDE_PATH=$HOME/liboqs-install/include:$C_INCLUDE_PATH
export LIBRARY_PATH=$HOME/liboqs-install/lib:$LIBRARY_PATH
```

### Persistent (recommended)

```bash
echo 'export LD_LIBRARY_PATH=$HOME/liboqs-install/lib:$LD_LIBRARY_PATH' >> ~/.bashrc
echo 'export C_INCLUDE_PATH=$HOME/liboqs-install/include:$C_INCLUDE_PATH' >> ~/.bashrc
echo 'export LIBRARY_PATH=$HOME/liboqs-install/lib:$LIBRARY_PATH' >> ~/.bashrc
source ~/.bashrc
```

---

## 🔑 Key Generation (Ground Station)

Generate Ground Station keys:

```bash
python3 groundstation.py --gen-keys
```

This creates:

* `keys/gs_kem_pub.bin`
* `keys/gs_sig_pub.bin`
* `keys/gs_sig_priv.bin`

---

## 📡 Copy Keys to Drone

From the Ground Station:

```bash
scp keys/gs_kem_pub.bin drone@<DRONE_IP>:~/Desktop/drone/keys/
scp keys/gs_sig_pub.bin drone@<DRONE_IP>:~/Desktop/drone/keys/
```
```
ROLE=DRONE DRONE_ID=DRONE-001 GS_IP=<GS_IP> python3 drone.py
```
Fix permissions on the drone:

```bash
sudo chown -R drone:drone ~/Desktop/drone
chmod 700 ~/Desktop/drone/keys
chmod 600 ~/Desktop/drone/keys/*.bin
```

---

## 🛰️ Deploy Drone Code

```bash
scp drone.py drone@<DRONE_IP>:~/Desktop/drone/drone.py
```

---

## ▶️ Run Ground Station

```bash
export ROLE=GS
python3 groundstation.py
```

---

## ▶️ Run Drone Client (Raspberry Pi)

```bash
export ROLE=DRONE
export GS_IP=<GROUND_STATION_IP>
python3 drone.py
```

### Expected Output

```text
[DRONE] Handshake completed
[DRONE] Accepted CMD seq=1: ARM
[DRONE] Accepted CMD seq=2: FLY
```
```
GS> send DRONE-001 ARM
GS> send DRONE-001 FLY
GS> send DRONE-001 LAND
GS> send DRONE-001 DISARM

```
---

## 🔄 Ground Station Key Rotation

From the GS console:

```text
GS> rotate
```

✔ New keys applied
✔ Drone automatically re-handshakes
✔ Secure session continues without restart

---

## 📊 Encrypted Traffic Capture (Optional)

For research and verification:

```bash
sudo tcpdump -i wlan0 host <GS_IP> and port 5005 -w pqc_drone.pcap
```

Results:

* No plaintext commands
* Fully encrypted payloads
* PQ-secure handshake visible only as ciphertext

---

## 🔐 Security Guarantees

* **Confidentiality:** AES-256-GCM
* **Integrity:** AEAD + signed commands
* **Authenticity:** ML-DSA signatures
* **Replay Protection:** SID + sequence numbers
* **Forward Secrecy:** KEM-derived session keys
* **Post-Quantum Secure**

---

## 📚 Research Applications

This project is suitable for:

* Post-Quantum Cryptography experiments
* Secure UAV / robotics communication
* Academic papers & protocol evaluations
* Network traffic analysis demonstrations

---

## ⚠️ Disclaimer

This project is intended **strictly for research and educational purposes**.

Do **NOT** deploy on real aircraft or safety-critical systems without proper certification and regulatory approval.

---

## 👤 Author

**Sarvesh Patil**
Offensive Security Researcher
Focus: Post-Quantum Cryptography & Secure Protocol Design

---

## ⭐ Citation

If you use this project in academic research, please cite it appropriately.

```

Just tell me 👍
```
