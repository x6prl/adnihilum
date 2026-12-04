# Ad Nihilum (`adnihilum`)

[![CI](https://github.com/x6prl/adnihilum/actions/workflows/ci.yml/badge.svg)](https://github.com/x6prl/adnihilum/actions/workflows/ci.yml)
[![License: GPL-3.0-or-later](https://img.shields.io/badge/License-GPL--3.0--or--later-blue.svg)](LICENSE)
[![Service](https://img.shields.io/badge/service-adnihilum.net-2ea44f.svg)](https://adnihilum.net/)
[![C](https://img.shields.io/badge/C-C23-555555.svg)](CMakeLists.txt)
[![JavaScript](https://img.shields.io/badge/JavaScript-WebCrypto-f7df1e.svg)](assets/client-shared.js)

`Ad Nihilum` provides ephemeral secret sharing with single-use retrieval and automatic expiration. The client runs in the browser; the server is a small daemon in C that stores blobs in RAM until they are retrieved once or they expire.

## Public service

https://adnihilum.net/ 

## Why Ad Nihilum

Ad Nihilum is for sending a password, token, recovery code, or private note. The browser encrypts the secret before upload, the decryption key stays in the URL fragment, and the server only holds an opaque RAM blob that disappears after one successful read or after the TTL (1 hour).

Use it when you want:

- A link you can paste into a chat with sensitive information.
- Optional password wrapping when the link and a second factor should travel separately.
- One-time retrieval by design, not as a UI convention.

## Features

- Client-side AES-GCM encryption with a fresh 256-bit key, nonce, and salt for every secret (WebCrypto-based).
- HKDF-derived Keyed IDs bound into the AEAD AAD so stored payloads cannot be swapped between identifiers.
- RAM-only blob store with a fixed 1 hour TTL and ~262k entry capacity; blobs vanish immediately after their first successful GET.
- Optional password wrapping that adds a second AES-GCM layer without revealing password usage to the server.
- Server or URL-observer cannot guess whether a password was used or not.
- Client page can be used without downloading it from server, as a standalone `client.html` file.
- Optional Tailscale-aware forwarding when compiled with `-DTAILSCALE=ON`.
- QR code generation and share links in the form `https://host/#<id>/<key>` for easy transfer between devices.

## Screenshots

<img src="screenshots/simple-mobile.png" alt="Simple mobile UI" width="260">

## Build & Run

Install the daemon build dependencies for your distribution:

```bash
# Ubuntu / Debian
sudo apt install build-essential cmake pkg-config libmicrohttpd-dev

# Fedora
sudo dnf install gcc cmake pkgconf-pkg-config libmicrohttpd-devel

# Arch Linux
sudo pacman -S base-devel cmake pkgconf libmicrohttpd
```

```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build -j

# HTTP development mode
./build/adnihilum --http --port 9000

# HTTPS (provide your own cert/key)
./build/adnihilum --port 8443 --cert cert.pem --key key.pem
```

The client UI is served from `client.html`. You can (1) host it statically, (2) keep as a file on user machines or let the bundled server (3) deliver it from the root endpoint.

If you build with `-DASSEMBLED_HTML=ON`, the build also assembles and minifies bundled client assets.
That optional path needs these additional tools:

```bash
# Ubuntu / Debian
sudo apt install python3 nodejs npm
sudo npm install -g uglify-js

# Fedora
sudo dnf install python3 nodejs npm
sudo npm install -g uglify-js

# Arch Linux
sudo pacman -S python nodejs npm
sudo npm install -g uglify-js
```

## Local quick-up using Tailscale

 The fastest way to be UP is to use automatically requested certs from Let's Encrypt. Tailscale claim they do not steal them. You must use either `-DTAILSCALE=ON` build option or `-DDEBOUNCER=OFF`.

```bash
# install Tailscale
curl -fsSL https://tailscale.com/install.sh | sh

# run tailscale daemon, it will give you a link to authenticate
sudo tailscale up
# as from now, you maybe want to change the machine name and obtain fancy tailscale subdomain

# run the funnel, it will give you a link to enable the feature in your account
sudo tailscale funnel --https=443 http://127.0.0.1:8443

# run adnihilum without TLS
./build/adnihilum --http

```

Docs:
- https://tailscale.com/kb/1311/tailscale-funnel
- https://tailscale.com/kb/1153/enabling-https

Alternatively you can use Tor onion-service. Do not pass plaintext data over the Tor network, use HTTPS.

## CMake building options

You can control compile-time features via CMake options.

- `JS_MINIFY` (default `OFF`): use the minified JS assets (`client-shared.min.js`, `client-send.min.js`, `client-receive.min.js`, `client.min.js`).
- `FILELOG` (default `OFF`): write server logs to `adnihilum.log`.
- `SYSLOG` (default `ON`): send logs to the system logger.
- `TRACY_ENABLE` (default `OFF`): pull in Tracy client code and instrument the hot paths.
- `STATISTICS` (default `OFF`): track detailed storage allocator, request, and debouncer counters (dumped to the log on shutdown). Also makes `/status` more verbose.
- `LOCK_MEMORY_TO_RAM` (default `OFF`): call `mlock` on storage buffers to avoid swapping.
- `TAILSCALE` (default `OFF`): trust the `X-Forwarded-For` header from Tailscale funnel.
- `ASSEMBLED_HTML` (default `OFF`): assemble and serve single-file HTML assets.
- `DEBOUNCER` (default `ON`): enable simple per-client request debouncing.
- `SIMD_X86` (default `ON`): compile AVX2/SSE-accelerated code paths.
- `SIMD_ARM` (default `OFF`): compile ARM NEON code paths for capable devices.

Examples:

```bash
# Debug
cmake -S . -B build -DCMAKE_BUILD_TYPE=Debug -DSYSLOG=OFF -DSTATISTICS=ON
cmake --build build -j

# Release
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release -DJS_MINIFY=ON -DSIMD_X86=ON
cmake --build build -j

# Release for Tailscale without debouncer
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release -DJS_MINIFY=ON -DSIMD_X86=ON -DDEBOUNCER=OFF
cmake --build build -j
```

In order to minify javascript, you need uglify-js, which can be installed that way:

```bash
npm install uglify-js -g
```

## Key generation

```bash
openssl req -x509 -newkey rsa:4096 -nodes -keyout key.pem -out cert.pem -days 365 -subj "/CN=localhost"
```

## Android

You can build Ad Nihilum in termux. Download the latest snapshot and unpack it:

```bash
curl -L -o adnihilum.zip https://github.com/x6prl/adnihilum/archive/refs/heads/master.zip
unzip adnihilum.zip
cd adnihilum-master
```

### Dependencies

```bash
pkg install clang libmicrohttpd openssl-tool python
```

### Building and Running

```bash
./tools/build_android.sh
# generate a key and a certificate
openssl req -x509 -newkey rsa:4096 -nodes -keyout key.pem -out cert.pem -days 365 -subj "/CN=localhost"
# now you may run
./adnihilum
# use tail to watch the logfile
tail -f adnihilum.log 
```

## Protocol Overview

1. Generate three random values: key **K**, initialization vector **N**, and salt **S**. K is 256-bit, N is 96-bit, S is 128-bit.
2. Derive **KEYED_ID** from **K** and **S** (HKDF based on SHA-256, info="keyed-id"). **KEYED_ID** is 128 bit. It is not a public storage identifier.
3. Build the additional authenticated data string **aad** — it’s just a string of the form `keyedId=KEYED_ID`.
4. If the user has set a password:
   • Derive **Pk** from the password and **S** (PBKDF2, SHA-256, 800000 iterations). A single salt is used for everything.
   • Encrypt the data with AES-GCM using key **Pk**, IV/nonce **N**, and supplying **aad**.
5. Prepend a two-byte tag to the already encrypted data (if there was a password) or to the original data (if there was no password). The first byte is meaningful — it indicates whether the data are password-encrypted (**0x73**) or not (**0x13**). The second byte is the constant **0x37**.
6. Encrypt the result with AES-GCM again, using the same iv = **N** and the same **aad**. This produces the final ciphertext **ct**.
7. Concatenate bytes to form the **blob = N .. S .. ct**.
8. Send **blob** to the server together with **KEYED_ID**, server answers with a binary 128 bit **BLOB_ID**, which has the same first 64 bits of **KEYED_ID**.
9. The client keeps **K**; **K** is never sent to the server. **Pk** as well; and we try to wipe anything password-related.
10. The client forms a link `origin/receive#BLOB_ID/K`. Here **BLOB_ID** and **K** are base64url strings.
11. When the recipient opens the link:
    • The browser strips everything starting with `#` — this is called `location.hash`.
    • The client app is loaded from the server (which, in my view, is the main hole; however, you can keep the client offline; ideally there should be a standalone client, not an HTML page).
    • The client-side JS checks `location.hash`, and if it contains **BLOB_ID** and **K**, it fetches the data from the server.
    • The server returns **blob** by **BLOB_ID**. Server cannot substitute it: the client will verify first 64 bits of **BLOB_ID** with **KEYED_ID** first using **S** and **K** even before decryption, and then whole **KEYED_ID** via **aad**.
    • It verifies, decrypts, and, if needed, asks for a password and decrypts again.

## License

This project is licensed under the GNU General Public License v3.0 or later (`GPL-3.0-or-later`). See `LICENSE` for the GPLv3 text and the source file SPDX notices for the "or later" grant.

[QRCode.js](https://davidshimjs.github.io/qrcodejs/) is under MIT license.

## TODO

- storage memory encryption, because now it can leak to swap as is IF ulimits unchanged
- replace blk_t.data pointers deref with pointer calculation
- service worker for TOFU?
- additional not-so-fancy web client
- storage duration options
- canary
- "second" password for receiving a blob
- "fake" password for canary?
- link-based one-time-chatty
- images and files
- password strength/generator
- separate client (maybe with quantum-safe crypto?)

## Misc

### Dev tools

- `tools/assemble_html.py` — inlines `client.css`, `qrcode.js`, `client-shared.js`, `client-send.js`, `client-receive.js`, and `client.js` into `assets/client_assembled.html`. Run `python tools/assemble_html.py` whenever you tweak the web client and want the single-file bundle served by the daemon.
- `tools/blob_bench.py` — async load generator for the `/blob` API, useful for quick stress or fault-injection experiments, but not a throughput benchmark.
- `tools/adnihilum_bench.go` — benchmark client written in Go. The timed phases are:
  - `status`: repeated `GET /status`, validating JSON and the expected top-level fields.
  - `write`: repeated `POST /blob/<id>`, timing the write path only; created blobs are cleaned up afterward so the benchmark does not leave garbage in RAM.
  - `e2e`: `POST -> GET exact payload -> second GET expecting 404`, which exercises one-time semantics end to end.

  The benchmark does a small untimed preflight per phase so one cold TCP/TLS setup does not dominate short runs.

```bash
go run ./tools/adnihilum_bench.go --help
```

  Example commands:

```bash
# Remote HTTPS smoke / deployment view
go run ./tools/adnihilum_bench.go \
  --url https://adnihilum.net \
  --parallelism-list 1,4,16,64

# Local HTTP server ceiling
go run ./tools/adnihilum_bench.go \
  --url http://127.0.0.1:8081 \
  --parallelism-list 1,16,64,256

# Local HTTPS vs HTTP (self-signed cert)
go run ./tools/adnihilum_bench.go \
  --url https://127.0.0.1:8443 \
  --insecure \
  --parallelism-list 1,16,64,256

# Explicit sweep to find the plateau
go run ./tools/adnihilum_bench.go \
  --url https://adnihilum.net \
  --phases status,write,e2e \
  --parallelism-list 1,4,16,64,128,256

# Multi-process client to avoid the benchmark becoming the bottleneck
go run ./tools/adnihilum_bench.go \
  --url http://127.0.0.1:8081 \
  --phases status,write \
  --parallelism-list 64,256,512,1000 \
  --processes 4
```
- `tools/build_android.sh` — Termux-friendly build wrapper that uses the system `clang` and links against `libmicrohttpd` from `$PREFIX`. Invoke it inside Termux after installing the listed dependencies.
- `tools/build_tests.sh` — quick compiler shortcut for the linear-probing unit test. Produces `build/lp_test`.
- `tools/minify.sh` — minifies `qrcode.js`, `client-shared.js`, `client-send.js`, `client-receive.js`, and `client.js` into their `.min.js` counterparts using `uglifyjs`. Install the tool globally (`npm install -g uglify-js`) before running the script.

### Comparison to OneTimeSecret

**1) Threat model & trust**

* **OneTimeSecret (OTS):** Browser sends plaintext over TLS; server encrypts at rest and can decrypt again on view. You must trust the server/operator not to read/log.
* **Ad Nihilum:** Browser generates a 32-byte random key `K`, does **AES-GCM** locally, and sends only `N || S || ct` to the server. The server never learns `K`; it can’t decrypt—**zero-knowledge** by default.

**2) Key management & identifiers**

* **OTS:** Single server key (derived from instance secret) encrypts everyone’s data. Exposure of that key compromises all stored secrets.
* **Ad Nihilum:** Fresh, per-secret **random** `K` (256 bits). There’s no global key to steal.

**3) Cipher & integrity binding**

* **OTS:** Typically AES-256-CBC with separate MAC logic in backend libraries; integrity relies on server-side handling and metadata checks.
* **Ad Nihilum:** **AES-GCM** with `aad="id="+ID`, so the ciphertext is **cryptographically bound to the exact ID**; any mismatch or swap (e.g., serving blob under a different path) fails authentication.

**4) Link structure & leakage**

* **OTS:** Share URL is a lookup token; the decryption key lives on the server, so the link alone lets the server (and anyone with server access) recover plaintext.
* **Ad Nihilum:** Share URL is `…/#<ID>/<base64url(K)>`. The **key is in the URL fragment**, which browsers do **not** send to servers over HTTP(S). Even if the path leaks to logs or a preview bot hits it, the bot can’t decrypt without the fragment. However, the fragment can still be recorded locally by the browser itself, for example in history/session-restore data.

**5) Storage semantics**

* **OTS:** Encrypted at rest (often in Redis) with a TTL; decrypted and destroyed on first view (server decides).
* **Ad Nihilum:** **RAM-only** blob store; evicted/expired or deleted immediately after first GET. No disks, no long-term traces, smaller forensic surface.

**6) Code surface & auditability**

* **OTS:** Mature Ruby stack, multiple components; harder for a single reader to audit end-to-end.
* **Ad Nihilum:** Small enough to mentally model. Lower complexity -> fewer hiding spots.

**7) Failure modes**

* **OTS:** If server key is compromised or insiders misbehave, secrets are exposed.
* **Ad Nihilum:** If the server is compromised, attacker can delete or serve stale blobs, but cannot decrypt past blobs without `K`.

<a id="what-adnihilum-does-not-protect-against"></a>
### What Ad Nihilum does **not** protect against

* **Side channels & metadata:** Adversaries can learn **that** a secret was exchanged, when, and its approximate size (ciphertext length) from traffic patterns or logs. Also IP metadata.
* **Post-decrypt mishandling:** Once the recipient’s browser shows plaintext, anything they copy/download/store (or their autosave/history/snapshots) is out of scope.
* **Browser history/session restore:** Browsers may persist the fragment key in local history, “recently closed”, synced history, or session-restore state. Use "private tabs".
* **Browser extensions & injected content:** Over-permissive extensions can access page DOM and the URL fragment; some “productivity” extensions phone home.
* **Rendering in hostile containers:** In-app browsers (e. g. in Telegram) may inject code.
* **Malicious front-end code:** If the served HTML/JS is modified (server compromise, CDN injection, extension injecting scripts), it can read `location.hash` and exfiltrate `K` before/after decryption. Fragment secrecy helps only if the JS is honest.
* **Host/device compromise:** Keyloggers, clipboard snoopers, screen grabbers, MDM/AV hooks, corporate proxies, or a rooted/jailbroken phone will see plaintext or the fragment key.
* **Visibility to local network/middleboxes:** Even with TLS, some enterprise TLS interception boxes (installed root CAs) can see all traffic and hence the page+JS (and thus the fragment).
* **Protocol downgrade / misconfig:** Serving the client over HTTP or allowing old TLS ciphersuites invites active MitM before encryption happens client-side.
* **SWAPing:** The maximum size that may be locked into memory is very small by default for unprivileged users. Running the server by yourself you are responsible for possible swapping of the storage. Please refer to `storage_init` function in `storage.c` and `LOCK_MEMORY_TO_RAM` feature, that is OFF by default.

---

### Technologies / components you **must** trust (or at least account for)

* **Browser engine & JS runtime:** Correct handling of URL fragments, WebCrypto (or crypto libs), TypedArrays, timing side-channels, and CSP enforcement.
* **Your **exact** front-end bytes:** The HTML/JS/CSS as delivered must be the code you intended (no in-flight modification). If hosted, you trust the host + CDN. If local/offline, you trust your distribution channel.
* **Entropy sources:** `window.crypto.getRandomValues()` must be present and healthy.
* **Crypto implementations:** AES-GCM and HKDF must be correct and side-channel-hardened.
* **TLS/PKI stack:** Correct certificate validation, HSTS, no mixed content, sane ciphers. You inherently trust your chosen CA ecosystem.
* **DNS resolution path:** Your resolver/DoH/DoT provider; otherwise DNS poisoning can steer users to a phish before TLS.
* **OS & hardware:** Memory safety, no malicious kernel modules, no compromised firmware (IME/UEFI). On mobile: no skimmers or device admin malware.
* **User environment hygiene:** No invasive extensions, password managers with page-injection shenanigans, “security” tools that inject JS, etc.
* **Operational controls on the server:** Even though the server can’t decrypt, you still rely on it to: store blobs faithfully, not rewrite payloads, delete on first read, and implement rate-limits fairly.
