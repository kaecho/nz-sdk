# nz-sdk TLS 1.3 ECH (Encrypted Client Hello) Specification

> Complete protocol, cryptography, architecture, and verification specification for default-on **TLS 1.3 ECH (RFC 9849 / `0xfe0d`)** using **RFC 9180 HPKE** and **RFC 8484 DoH `HTTPS` (TYPE 65)** records across both the Python (`python/`) and Node.js/TypeScript (`node/`) SDKs.

---

## 1. Motivation & Live Cloudflare ECH Inspection

Standard TLS 1.3 transmits the Server Name Indication (SNI, extension `0x0000`) in cleartext inside `ClientHello`. While omitting SNI (`hide_sni: true`, see [`STEALTH_SPEC.md`](STEALTH_SPEC.md)) works against single-origin VPS deployments, multi-tenant CDNs like **Cloudflare** (e.g., Cloudflare-proxied Nezha dashboards such as `status.818999.xyz:443`) reject SNI-less handshakes with a fatal `handshake_failure` alert because they require SNI to route requests and select the tenant certificate.

**TLS 1.3 Encrypted Client Hello (ECH, RFC 9849)** solves this cleanly:
- The plaintext **ClientHelloOuter** advertises an innocuous public outer SNI (e.g., `cloudflare-ech.com`) and carries an encrypted `ClientHelloInner` inside TLS extension `0xfe0d` (sealed using HPKE under the CDN/server's public key discovered via DoH `HTTPS` TYPE 65 records).
- The CDN edge decrypts `ClientHelloInner`, reads the real SNI (e.g., `status.818999.xyz`), serves the real domain's TLS certificate, and completes TLS 1.3 + ALPN `h2` for gRPC.
- Passive observers only ever see `cloudflare-ech.com` in plaintext — never the real dashboard hostname.

### 1.1 Real Cloudflare DoH `HTTPS` (TYPE 65) Observation

Read-only RFC 8484 DoH `HTTPS` (TYPE 65) queries against `223.5.5.5` for both `status.818999.xyz` and `crypto.cloudflare.com` returned identical Cloudflare edge ECH configurations:

```text
Domain:              status.818999.xyz / crypto.cloudflare.com
SvcPriority:         1, TargetName: "."
SvcParams:           alpn (key 1) = ["h2"], ipv4hint (key 4), ech (key 5, 71 bytes), ipv6hint (key 6)

Decoded ECHConfigList (71 bytes total = 2-byte list length 0x0045 + 69-byte ECHConfig):
  version:             0xfe0d  (RFC 9849 / draft-ietf-tls-esni-18)
  length:              65 (0x0041)
  config_id:           45 (rotates periodically)
  kem_id:              0x0020  (DHKEM(X25519, HKDF-SHA256))
  public_key:          32 bytes (raw X25519 public key)
  cipher_suites:       [(kdf_id=0x0001 HKDF-SHA256, aead_id=0x0001 AES-128-GCM)]
  maximum_name_length: 0
  public_name:         "cloudflare-ech.com"
  extensions:          empty (0x0000)
```

---

## 2. Architecture & Runtime Evaluation

### 2.1 Why a Self-Contained TLS 1.3 + HPKE + ECH Client Inside `LoopbackTLSBridge`

We evaluated third-party libraries vs. an in-process TLS 1.3 + HPKE + ECH client plugged directly into our existing `LoopbackTLSBridge`:

- **Stdlib `ssl` (Python 3.10–3.14 / OpenSSL 3.5) & `node:tls` (Node 18–26 / OpenSSL 3.x–4.1)**: Neither exposes ECH APIs.
- **External HTTP-only wrappers (`curl_cffi`, `aioquic`, BoringSSL bindings)**: Either cannot expose raw bidirectional ALPN `h2` byte streams for gRPC, ship heavy platform-specific native binaries, or break portability / Google Colab compatibility.
- **Self-contained TLS 1.3 (RFC 8446) + HPKE (RFC 9180) + ECH (RFC 9849) client inside `LoopbackTLSBridge`**:
  - Plugs seamlessly into the existing `127.0.0.1:0` loopback bridge (gRPC channel still uses `insecure_channel("127.0.0.1:<port>")` + `grpc.default_authority = <real_host>:<port>`).
  - **Python**: Uses `cryptography>=41.0.0` (only primitives present since `cryptography 40.0`: `X25519`, `ECDH P-256`, `AESGCM`, `ChaCha20Poly1305`, `RSA-PSS`/`ECDSA`/`Ed25519`, `x509`) + stdlib `ssl.create_default_context().get_ca_certs(binary_form=True)`.
    - **Google Colab impact**: Google Colab preinstalls `cryptography` (`43.x` on current runtimes, always `>=41.0`). Specifying `cryptography>=41.0.0` causes **zero** dependency upgrades or conflicts in Colab!
  - **Node.js**: Uses **100% built-in `node:crypto` + `node:tls`** (`generateKeyPairSync`, `diffieHellman`, `createCipheriv`/`createDecipheriv`, `createHmac`, `verify`, `X509Certificate`, `tls.rootCertificates` + `NODE_EXTRA_CA_CERTS`). **ZERO new npm dependencies!**

### 2.2 Empirical Proof (Both Python & Node.js)

Both self-contained prototypes were empirically verified before authoring this spec:
1. **RFC 9180 Appendix A.1.1 HPKE Base mode test vector**: Bit-exact match on `enc`, `shared_secret`, `key`, `base_nonce`, `ct0`, `ct1` in both Python and Node.js.
2. **Live Cloudflare `crypto.cloudflare.com:443` ECH handshake**: Both Python (`cryptography`) and pure zero-dep Node.js (`node:crypto`) completed full TLS 1.3 + ECH handshakes with outer SNI `cloudflare-ech.com`, inner encrypted SNI `crypto.cloudflare.com`, verified `ech accept confirmation` (`accepted=True`), received the `crypto.cloudflare.com` certificate, and got `HTTP/1.1 200 OK` from `/cdn-cgi/trace` reporting **`tls=TLSv1.3`** and **`sni=encrypted`**.
3. **Go 1.27 native `crypto/tls` ECH server**: Confirmed `go1.27.4` supports native server-side ECH (`tls.Config.EncryptedClientHelloKeys`, `SendAsRetry: true`) and reports `ConnectionState().ECHAccepted == true`, `ServerName == "real.panel.test"`, `NegotiatedProtocol == "h2"`.

---

## 3. Smart Stealth Priority Chain & Configuration

### 3.1 New Config Fields, Environment Variables & CLI Flags

Added identically across Python (`nz_sdk`) and Node.js (`nz-sdk`) alongside the 6 fields in [`STEALTH_SPEC.md`](STEALTH_SPEC.md):

| Config Field | Env Var (`NZ_*`) | CLI Flags | Type | Default | Validation |
|---|---|---|---|---|---|
| `ech` | `NZ_ECH` | `--ech` / `--no-ech` | `bool` | **`true`** | Boolean |
| `ech_config` | `NZ_ECH_CONFIG` | `--ech-config <base64>` | `string` | `""` | Empty, OR valid standard base64 decoding to a syntactically valid RFC 9849 `ECHConfigList` with `>= 1` supported `0xfe0d` config |

### 3.2 Precedence & Automatic Mode Selection (when `tls: true`)

Given `server = "<real_host>:<port>"`:

| Priority | Condition | TLS Mechanism | Wire Outer SNI | Wire Inner SNI | Cert Verified Against |
|---|---|---|---|---|---|
| **1** | `ech_config != ""` *(explicit override)* | **TLS 1.3 ECH** | `ech_cfg.public_name` | `real_host` (encrypted) | `real_host` |
| **2** | `sni != ""` *(explicit decoy SNI)* | Stdlib TLS bridge | `sni` | *(none)* | `real_host` |
| **3** | `ech == true` AND non-IP/non-localhost AND DoH `HTTPS` (TYPE 65) yields supported `ECHConfigList` | **TLS 1.3 ECH** | `ech_cfg.public_name` (e.g. `cloudflare-ech.com`) | `real_host` (encrypted) | `real_host` |
| **4** | `hide_sni == true` *(default fallback for non-ECH VPS)* | Stdlib TLS bridge | **Omitted** (`0x0000` absent) | *(none)* | `real_host` |
| **5** | `hide_sni == false` | Stdlib TLS (direct or bridge) | `real_host` (omitted if IP literal) | *(none)* | `real_host` |

**Key ergonomic win**: Out of the box (`doh=true, ech=true, hide_sni=true, sni_fallback=false`), **both** Cloudflare-proxied Nezha panels (automatically upgrade to real TLS 1.3 ECH via DoH TYPE 65!) **and** self-hosted direct VPS panels (automatically fall through to omitted-SNI `hide_sni=true`!) work with zero extra flags and zero plaintext SNI leaks.

### 3.3 ECH Failure & `sni_fallback` Interaction

- When ECH is attempted and fails (e.g., server rejects ECH with empty `retry_configs`, or retry with `retry_configs` also fails):
  - If `sni_fallback == false` *(default — fail-closed)*: **fail the connection** with an actionable error mentioning `--no-ech` / `--sni-fallback` — NEVER silently leak `real_host` in cleartext SNI!
  - If `sni_fallback == true` *(explicit opt-in)*: log a loud `WARNING` and fall back to standard TLS with `servername = real_host` (still enforcing full CA + hostname verification unless `insecure_tls=true`).
- Never fall back on CA trust / expired cert errors when `insecure_tls == false`.

### 3.4 Upstream Wire Isolation

- `ech` and `ech_config` are **SDK-only** keys:
  - Excluded from `to_upstream_dict()` / `toUpstreamConfig()` / `TaskTypeReportConfig` (12).
  - Preserved across `TaskTypeApplyConfig` (13) and `TaskTypeServerTransferApply` (14).
  - Omitted from `save_config()` when equal to defaults (`ech=true, ech_config=""`), preserved when customized.

---

## 4. RFC 9180 HPKE Base Mode Specification

Only **Base mode (`mode = 0x00`)** is required by ECH (RFC 9849 §5).

### 4.1 Supported Cipher Suite Parameters

| Component | ID | Algorithm | Parameters |
|---|---|---|---|
| **KEM** | `0x0020` | `DHKEM(X25519, HKDF-SHA256)` | `Nsecret=32`, `Nenc=32`, `Npk=32`, `Nsk=32`, `Nh=32` |
| **KDF** | `0x0001` | `HKDF-SHA256` | `Nh=32` |
| **KDF** | `0x0002` | `HKDF-SHA384` | `Nh=48` |
| **KDF** | `0x0003` | `HKDF-SHA512` | `Nh=64` |
| **AEAD** | `0x0001` | `AES-128-GCM` | `Nk=16`, `Nn=12`, `Nt=16` |
| **AEAD** | `0x0002` | `AES-256-GCM` | `Nk=32`, `Nn=12`, `Nt=16` |
| **AEAD** | `0x0003` | `ChaCha20Poly1305` | `Nk=32`, `Nn=12`, `Nt=16` |

*(Reject `AEAD = 0xFFFF` export-only suites during ECHConfig selection.)*

### 4.2 Exact Algorithms (RFC 9180 §4 & §5.1)

```text
LabeledExtract(suite_id, salt, label, ikm):
    labeled_ikm = "HPKE-v1" || suite_id || label || ikm
    return HKDF-Extract(salt, labeled_ikm)
    # Note: empty salt -> Nh zero bytes

LabeledExpand(suite_id, prk, label, info, L):
    labeled_info = uint16_be(L) || "HPKE-v1" || suite_id || label || info
    return HKDF-Expand(prk, labeled_info, L)

# 1. DHKEM(X25519, HKDF-SHA256) Encap(pkR):
kem_suite_id = "KEM" || uint16_be(0x0020)
skE, pkE     = GenerateX25519KeyPair()          # enc = raw 32-byte pkE
dh           = X25519(skE, pkR)                 # reject all-zero shared secret!
kem_context  = enc || pkR                       # 64 bytes
eae_prk      = LabeledExtract(kem_suite_id, "", "eae_prk", dh)
shared_secret = LabeledExpand(kem_suite_id, eae_prk, "shared_secret", kem_context, 32)

# 2. KeyScheduleBase(shared_secret, info):
hpke_suite_id = "HPKE" || uint16_be(0x0020) || uint16_be(kdf_id) || uint16_be(aead_id)
psk_id_hash   = LabeledExtract(hpke_suite_id, "", "psk_id_hash", "")
info_hash     = LabeledExtract(hpke_suite_id, "", "info_hash", info)
ks_context    = 0x00 || psk_id_hash || info_hash
secret        = LabeledExtract(hpke_suite_id, shared_secret, "secret", "")
key           = LabeledExpand(hpke_suite_id, secret, "key", ks_context, Nk)
base_nonce    = LabeledExpand(hpke_suite_id, secret, "base_nonce", ks_context, Nn)
seq           = 0  # uint64

# 3. ContextS.Seal(aad, pt):
nonce = base_nonce XOR uint96_be(seq)           # 12 bytes
ct    = AEAD-Seal(key, nonce, aad, pt)          # ciphertext || 16-byte tag
seq  += 1
return ct
```

> **Node.js `node:crypto` X25519 DER Prefix Gotcha**:
> `crypto.createPublicKey`/`createPrivateKey` require RFC 8410 DER wrappers around raw 32-byte X25519 keys. Use **OID `1.3.101.110` (`2b 65 6e`)**, NOT Ed25519 (`2b 65 70`):
> - X25519 SPKI prefix (12 bytes): `302a300506032b656e032100` + 32-byte raw pubkey
> - X25519 PKCS#8 prefix (16 bytes): `302e020100300506032b656e04220420` + 32-byte raw privkey

### 4.3 Official RFC 9180 Appendix A.1.1 Unit Test Vector

Both Python and Node unit test suites MUST assert bit-exact agreement with this verified vector (`mode=0`, `kem_id=0x0020`, `kdf_id=0x0001`, `aead_id=0x0001`):

```text
ikmE          = 7268600d403fce431561aef583ee1613527cff655c1343f29812e66706df3234
pkRm          = 3948cfe0ad1ddb695d780e59077195da6c56506b027329794ab02bca80815c4d
info          = 4f6465206f6e2061204772656369616e2055726e
# DeriveKeyPair(ikmE):
#   dkp_prk = LabeledExtract("KEM\x00\x20", "", "dkp_prk", ikmE)
#   skE     = LabeledExpand("KEM\x00\x20", dkp_prk, "sk", "", 32)
enc           = 37fda3567bdbd628e88668c3c8d7e97d1d1253b6d4ea6d44c150f741f1bf4431
shared_secret = fe0e18c9f024ce43799ae393c7e8fe8fce9d218875e8227b0187c04e7d2ea1fc
key           = 4531685d41d65f03dc48f6b8302c05b0
base_nonce    = 56d890e5accaaf011cff4b7d

plaintext     = 4265617574792069732074727574682c20747275746820626561757479 ("Beauty is truth, truth beauty")
seq=0 aad     = 436f756e742d30 ("Count-0")
seq=0 ct      = f938558b5d72f1a23810b4be2ab4f84331acc02fc97babc53a52ae8218a355a96d8770ac83d07bea87e13c512a
seq=1 aad     = 436f756e742d31 ("Count-1")
seq=1 ct      = af2d7e9ac9ae7e270f46ba1f975be53c09f8d875bdc8535458c2494e8a6eab251c03d0c22a56b8ca42c2063b84
```

---

## 5. RFC 8446 TLS 1.3 + RFC 9849 ECH Client Specification

### 5.1 ECHConfigList Parsing & Selection (RFC 9849 §4)

```text
ECHConfigList:
    uint16_be total_len
    ECHConfig configs[total_len bytes]

ECHConfig:
    uint16_be version                 # Must be 0xfe0d; skip unknown versions cleanly
    uint16_be length
    # raw_config = 4-byte (version||length) + length-byte contents (used in HPKE info!)
    ECHConfigContents:
        uint8     config_id
        uint16_be kem_id              # 0x0020 (X25519)
        uint16_be public_key_len
        opaque    public_key[public_key_len]
        uint16_be cipher_suites_len   # multiple of 4
        (uint16_be kdf_id, uint16_be aead_id)[]
        uint8     maximum_name_length
        uint8     public_name_len
        opaque    public_name[public_name_len]  # valid ASCII DNS name
        uint16_be extensions_len
        (uint16_be ext_type, uint16_be ext_len, opaque ext_data)[]
```

Selection rules (`pick_ech_config`, matching Go `crypto/tls/ech.go`):
1. Iterate configs in order; skip any config where:
   - `version != 0xfe0d`, OR
   - `public_name` is not a valid DNS hostname, OR
   - Any extension has its mandatory high bit set (`ext_type & 0x8000 != 0`), OR
   - `kem_id != 0x0020` (or `len(public_key) != 32`), OR
   - No `(kdf_id, aead_id)` suite is in our supported set (`kdf_id in {1,2,3}`, `aead_id in {1,2,3}`).
2. Pick the first valid config and its first supported `(kdf_id, aead_id)` pair.
3. HPKE info string: `info = b"tls ech\x00" + raw_config` (exact 8-byte ASCII prefix including NUL + full 4-byte-headered `ECHConfig`).

### 5.2 Supported TLS 1.3 Cipher Suites, Groups & Signature Schemes

| Category | Offered Values (in preference order) |
|---|---|
| **Cipher Suites** | `0x1301` `TLS_AES_128_GCM_SHA256`, `0x1302` `TLS_AES_256_GCM_SHA384`, `0x1303` `TLS_CHACHA20_POLY1305_SHA256` |
| **Supported Groups (`0x000a`)** | `0x001d` `x25519` (initial `key_share`), `0x0017` `secp256r1` (HRR fallback) |
| **Signature Algorithms (`0x000d`)** | `0x0403` `ecdsa_secp256r1_sha256`, `0x0503` `ecdsa_secp384r1_sha384`, `0x0603` `ecdsa_secp521r1_sha512`, `0x0804` `rsa_pss_rsae_sha256`, `0x0805` `rsa_pss_rsae_sha384`, `0x0806` `rsa_pss_rsae_sha512`, `0x0807` `ed25519` |
| **ALPN (`0x0010`)** | `["h2"]` (configurable for unit tests, e.g. `["http/1.1"]` against trace endpoints) |
| **Supported Versions (`0x002b`)** | `[0x0304]` (TLS 1.3 **only** — RFC 9849 §5.1 forbids offering TLS <= 1.2 in `ClientHelloInner`!) |

### 5.3 Constructing `ClientHelloInner`, `EncodedClientHelloInner` & `ClientHelloOuter`

1. Generate three independent 32-byte random values:
   - `inner_random = rand(32)`
   - `outer_random = rand(32)`
   - `legacy_session_id = rand(32)` (middlebox compat; shared between `ClientHelloOuter` and reconstructed `ClientHelloInner`!)
2. **Extensions for `ClientHelloInner`**:
   - `server_name (0x0000)` = `real_host` (omitted if `real_host` is an IP literal)
   - `supported_groups (0x000a)`, `signature_algorithms (0x000d)`, `alpn (0x0010)`, `supported_versions (0x002b) = [0x0304]`, `key_share (0x0033)`
   - `encrypted_client_hello (0xfe0d)` = `0x01` (1 byte indicating `ECHClientHelloType.inner`)
   - *(Optional: `ech_outer_extensions (0xfd00)` compression is NOT required for wire compatibility; sending full extensions inside `ClientHelloInner` is valid per RFC 9849 §5.1 and simpler & less error-prone!)*
3. **`ClientHelloInner` (for inner transcript)**:
   - Full TLS handshake message: `0x01 || uint24_be(len(body)) || body` **WITH** `legacy_session_id` (32 bytes).
4. **`EncodedClientHelloInner` (plaintext sealed by HPKE)**:
   - Same `ClientHelloInner` body **WITHOUT** the 4-byte handshake header (`0x01 || uint24`) AND with **empty `legacy_session_id` (`0x00`)**!
   - Append RFC 9849 §6.1.3 zero-byte padding (verified against Go `crypto/tls/ech.go:209-217`):
     ```python
     if real_host:  # inner SNI present
         pad_len = max(0, max_name_length - len(real_host.encode("ascii")))
     else:
         pad_len = max_name_length + 9
     pad_len += 31 - ((len(encoded_body) + pad_len - 1) % 32)
     encoded_inner = encoded_body + (b"\x00" * pad_len)
     ```
     *(Resulting `len(encoded_inner)` is always a multiple of 32 bytes.)*
5. **Outer ECH Extension (`0xfe0d`) format**:
   ```text
   0x00                     # ECHClientHelloType.outer
   uint16_be(kdf_id)
   uint16_be(aead_id)
   uint8(config_id)
   uint16_be(len(enc)) || enc        # 32 bytes on CH1; 0 bytes (empty!) on CH2 after HRR!
   uint16_be(len(payload)) || payload
   ```
6. **`ClientHelloOuterAAD` & Sealing**:
   - Build `ClientHelloOuter` extensions using `server_name (0x0000) = ech_cfg.public_name`, the same TLS 1.3 extensions, and the outer `0xfe0d` extension with `payload = b"\x00" * (len(encoded_inner) + 16)`.
   - `outer_aad` = `ClientHelloOuter` body **WITHOUT** the 4-byte handshake header (still includes 32-byte `legacy_session_id`).
   - `ciphertext = hpke_sender.seal(outer_aad, encoded_inner)` (`len == len(encoded_inner) + 16`).
   - Replace zeroed payload with `ciphertext` to form the final `ClientHelloOuter` handshake message (`0x01 || uint24_be(len) || body`).
   - Send `ClientHelloOuter` in a TLS Plaintext record (`0x16 0x03 0x01 || uint16_be(len) || outer_ch_full`).
7. **Initialize Dual Transcripts**:
   - `outer_transcript = [outer_ch_full]`
   - `inner_transcript = [inner_ch_full]`

### 5.4 ServerHello, HelloRetryRequest & ECH Acceptance Confirmation

Read handshake record(s) (ignoring any `ChangeCipherSpec 0x14` records) to obtain `ServerHello` (`sh_raw`, starting with 4-byte `0x02 || uint24_be(len)`).
- Validate: `legacy_version == 0x0303`, `supported_versions (0x002b) == 0x0304`, `legacy_session_id` matches sent `session_id`, `compression_method == 0`, and selected `cipher_suite` is one of `{0x1301, 0x1302, 0x1303}`.
- Select transcript hash `H`: `SHA-384` (`Nh=48`) for `0x1302`; `SHA-256` (`Nh=32`) for `0x1301` & `0x1303`.

#### Case A: HelloRetryRequest (`sh_random == cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c`)
1. Replace both transcripts with synthetic `message_hash` (RFC 8446 §4.4.1):
   - `outer_transcript = [0xfe || uint24(Nh) || H(outer_ch_full)]`
   - `inner_transcript = [0xfe || uint24(Nh) || H(inner_ch_full)]`
2. Check HRR ECH acceptance (RFC 9849 §7.2.1):
   - If HRR contains `0xfe0d` extension (must be exact 8 bytes `hrr_ech_conf`):
     - Build `hrr_zeroed` by replacing those 8 bytes in `sh_raw` with `b"\x00" * 8`.
     - `prk = HKDF-Extract(H, "", inner_random)`
     - `expected = TLS13-Expand-Label(H, prk, "hrr ech accept confirmation", H(inner_transcript || hrr_zeroed), 8)`
     - `hrr_ech_accepted = constant_time_eq(expected, hrr_ech_conf)`
3. Append original `sh_raw` to both `outer_transcript` and `inner_transcript`.
4. Send dummy `ChangeCipherSpec` (`14 03 03 00 01 01`).
5. Update `key_share` (e.g., generate P-256 `secp256r1` key pair if HRR selected `0x0017`) and/or `cookie (0x002c)`.
6. If `hrr_ech_accepted`:
   - Rebuild `ClientHelloInner2` and `EncodedClientHelloInner2`; seal using the **SAME `hpke_sender`** (sequence number `1`!) with **`enc = b""`** (0 bytes!) in the outer `0xfe0d` extension.
   - Append `ClientHelloInner2` to `inner_transcript` and `ClientHelloOuter2` to `outer_transcript`; send `ClientHelloOuter2`.
7. Read the real `ServerHello` and proceed to Case B!

#### Case B: Regular `ServerHello` ECH Acceptance Check (RFC 9849 §7.2)
1. Construct `sh_conf = sh_raw[:30] + (b"\x00" * 8) + sh_raw[38:]` (zeroing the last 8 bytes of the 32-byte `ServerHello.random`, which occupy handshake message bytes `[30:38]`: `4-byte header + 2-byte version + 24 bytes`).
2. Compute:
   ```text
   prk      = HKDF-Extract(H, "", inner_random)
   expected = TLS13-Expand-Label(H, prk, "ech accept confirmation", H(inner_transcript || sh_conf), 8)
   ech_accepted = constant_time_eq(expected, sh_raw[30:38])
   ```
3. **Select active transcript & expected certificate host**:
   - If `ech_accepted == True`:
     - Verify `ServerHello` did NOT include an `0xfe0d` extension (fatal `unsupported_extension`).
     - `active_transcript = inner_transcript + [sh_raw]`
     - `expected_cert_host = real_host`
   - If `ech_accepted == False`:
     - `active_transcript = outer_transcript + [sh_raw]`
     - `expected_cert_host = ech_cfg.public_name` (we MUST authenticate the outer server before trusting any `retry_configs`!)

### 5.5 TLS 1.3 Key Schedule, Handshake Verification & Record Layer (RFC 8446 §7)

```text
TLS13-Expand-Label(H, secret, label, context, length):
    full_label = "tls13 " || label
    hkdf_label = uint16_be(length) || uint8(len(full_label)) || full_label
                 || uint8(len(context)) || context
    return HKDF-Expand(H, secret, hkdf_label, length)

# Shared secret from key_share (X25519 or P-256 ECDHE):
early_secret       = HKDF-Extract(H, 0^Nh, 0^Nh)
derived1           = TLS13-Expand-Label(H, early_secret, "derived", H(""), Nh)
handshake_secret   = HKDF-Extract(H, derived1, shared_dhe)

ch_sh_hash         = H(active_transcript)   # ClientHello..ServerHello
client_hs_secret   = TLS13-Expand-Label(H, handshake_secret, "c hs traffic", ch_sh_hash, Nh)
server_hs_secret   = TLS13-Expand-Label(H, handshake_secret, "s hs traffic", ch_sh_hash, Nh)

# Traffic keys from any traffic secret S:
key = TLS13-Expand-Label(H, S, "key", "", key_len)   # 16 for AES-128, 32 for AES-256/ChaCha20
iv  = TLS13-Expand-Label(H, S, "iv",  "", 12)
```

Read and process encrypted handshake messages (decrypting under `server_hs_secret`, stripping trailing zero padding to obtain inner content type `0x16`):
1. **`EncryptedExtensions (0x08)`**:
   - Parse ALPN (`0x0010`) and verify negotiated protocol matches offered ALPN (if present).
   - If `ech_accepted == False` and extension `0xfe0d` is present: extract `retry_configs` (`ECHConfigList` bytes).
   - If `ech_accepted == True` and extension `0xfe0d` is present: abort with `unsupported_extension`.
   - Append to `active_transcript`.
2. **`Certificate (0x0b)`**:
   - Parse `certificate_request_context` (must be empty) and `certificate_list` entries `[leaf_der, *intermediate_ders]`.
   - When `insecure_tls == False` (or ALWAYS when `ech_accepted == False` and `retry_configs` will be trusted!):
     - **Python**: Verify chain + expiry + `expected_cert_host` via `cryptography.x509.verification.PolicyBuilder` (`>=42.0`, using `Store(ca_certs)` loaded from custom `root_certificates` or `ssl.create_default_context().get_ca_certs(binary_form=True)`), falling back on `cryptography 41.x` to `verify_directly_issued_by` chain walk + `BasicConstraints(ca=True)` + validity dates + `_x509.verify_cert_hostname`.
     - **Node.js**: Verify chain + expiry + `expected_cert_host` via pure `node:crypto.X509Certificate` (`checkIssued` + `verify(issuer.publicKey)` + `ca === true` + `validFromDate`/`validToDate` + `checkHost`/`checkIP`) against `rootCertificates` (or `tls.rootCertificates` + `NODE_EXTRA_CA_CERTS`).
   - Append to `active_transcript`.
3. **`CertificateVerify (0x0f)`**:
   - Parse `uint16_be(scheme)` + `uint16_be(sig_len) || sig`.
   - Construct signed content: `b"\x20" * 64 + b"TLS 1.3, server CertificateVerify\x00" + H(active_transcript)` (transcript BEFORE appending `CertificateVerify`!).
   - Verify signature using `leaf`'s public key according to `scheme` (`ecdsa_secp256r1_sha256`, `ecdsa_secp384r1_sha384`, `ecdsa_secp521r1_sha512`, `rsa_pss_rsae_sha256/384/512` with `salt_length = digest_size`, `ed25519`).
   - Append to `active_transcript`.
4. **`Finished (0x14)`**:
   - `server_fin_key = TLS13-Expand-Label(H, server_hs_secret, "finished", "", Nh)`
   - `expected_verify = HMAC(H, server_fin_key, H(active_transcript))` (transcript BEFORE appending `Finished`!).
   - Constant-time compare with `msg[4:]`; abort on mismatch.
   - Append to `active_transcript`.
5. **Derive Application Traffic Keys & Send Client Finished**:
   - `sf_hash = H(active_transcript)` (ClientHello..Server Finished).
   - `derived2 = TLS13-Expand-Label(H, handshake_secret, "derived", H(""), Nh)`
   - `master_secret = HKDF-Extract(H, derived2, 0^Nh)`
   - `client_app_secret = TLS13-Expand-Label(H, master_secret, "c ap traffic", sf_hash, Nh)`
   - `server_app_secret = TLS13-Expand-Label(H, master_secret, "s ap traffic", sf_hash, Nh)`
   - Send dummy `ChangeCipherSpec` (`14 03 03 00 01 01`) + encrypted Client `Finished` (`0x14 || uint24(Nh) || HMAC(H, client_fin_key, sf_hash)`) under `client_hs_secret`.
6. **Handle ECH Rejection (if `ech_accepted == False`)**:
   - Send encrypted fatal alert `ech_required` (`0x02 0x79`, inner content type `0x15`), close TCP socket, and return `ECHRejectionError(retry_configs=retry_configs)`.
   - Caller retries **at most once** with `retry_configs` (and updates ECH cache).
7. **Application Data Streaming (if `ech_accepted == True`)**:
   - **Write path**: Split outgoing application bytes into chunks `<= 16,384` bytes (`0x4000`), append inner type `0x17`, encrypt with `client_app_key`/`iv`/`seq++` using 5-byte AAD `17 03 03 || uint16_be(len(pt) + 16)`.
   - **Read path**: Decrypt records under `server_app_key`/`iv`/`seq++`, strip trailing zero padding, dispatch on inner type:
     - `0x17` (application_data): forward plaintext bytes to local loopback socket.
     - `0x16` (post-handshake): buffer handshake frames; ignore `NewSessionTicket (0x04)`; handle `KeyUpdate (0x18)` by rotating `server_app_secret` via `"traffic upd"` (`seq = 0`) and, if `request_update == 1`, replying with `KeyUpdate(0)` and rotating `client_app_secret` (`seq = 0`).
     - `0x15` (alert): `description == 0` (`close_notify`) → clean EOF; fatal alert → raise TLS error.
   - **Clean close**: Best-effort send encrypted `close_notify` (`\x01\x00`, inner type `0x15`) before closing TCP socket.

---

## 6. Verification Contract

### 6.1 Unit & Local Integration Tests (`python/tests/` & `node/tests/`)
1. **HPKE RFC 9180 Appendix A.1.1 Vector**: Exact match on `enc`, `shared_secret`, `key`, `base_nonce`, `ct0`, `ct1` for `AES-128-GCM`, plus round-trip tests for `AES-256-GCM` and `ChaCha20Poly1305` and `HKDF-SHA384`/`SHA512`.
2. **ECHConfigList Codec & Padding**: Parse real Cloudflare 71-byte `ECHConfigList`, skip unknown versions & mandatory unknown extensions & `0xFFFF` export-only AEAD, verify `EncodedClientHelloInner` padding is always a multiple of 32 bytes for `max_name_length=0` and `max_name_length=64`.
3. **TLS 1.3 Certificate Chain + `CertificateVerify` Security**:
   - Valid CA + matching real SAN succeeds; untrusted CA fails; wrong SAN fails; expired cert fails; tampered `CertificateVerify` signature fails; tampered `Finished` MAC fails.
   - Verify RSA-PSS, ECDSA P-256, and Ed25519 server certs.
4. **TLS 1.3 Record Fragmentation & Post-Handshake**:
   - Payload > 16 KiB (e.g. 64 KiB) splits cleanly across multiple `<= 16384`-byte records.
   - Incoming `NewSessionTicket` is ignored; `KeyUpdate` rotates keys seamlessly.
5. **Config & Upstream Isolation**:
   - Defaults: `ech=True`, `ech_config=""`.
   - `NZ_ECH`, `NZ_ECH_CONFIG`, `--ech`/`--no-ech`, `--ech-config` parsing & base64/wire validation.
   - `to_upstream_dict()` / `ReportConfig` contains zero ECH keys; `ApplyConfig` preserves `ech` & `ech_config`.

### 6.2 Go 1.27 Wire-Interop Harness (`tests/interop/`)
Extend `tests/interop/` using Go 1.27's native `crypto/tls` ECH server (`tls.Config.EncryptedClientHelloKeys`):
1. **`Stealth.ECH.Accepted` (DoH `HTTPS` TYPE 65 + Real TLS 1.3 ECH + gRPC)**:
   - Mock DoH server answers `A 127.0.0.1` AND `HTTPS` (TYPE 65, SvcParam key `5`) containing the Go server's `ECHConfigList` (`public_name = "public.ech.test"`).
   - Go gRPC server configured with `MinVersion: tls.VersionTLS13`, `NextProtos: []string{"h2"}`, `EncryptedClientHelloKeys` (`SendAsRetry: true`), serving `real.panel.test` cert when `chi.ServerName == "real.panel.test"` and `public.ech.test` cert otherwise.
   - Raw TCP ClientHello sniffer positioned in front of the Go server asserts:
     - Plaintext outer ClientHello SNI == **`"public.ech.test"`** (NEVER `"real.panel.test"`!).
     - Plaintext outer ClientHello contains extension **`0xfe0d`**.
   - Go server TLS state asserts:
     - `tlsState.ECHAccepted == true`
     - `tlsState.ServerName == "real.panel.test"`
     - `tlsState.NegotiatedProtocol == "h2"`
   - Full `ReportSystemInfo2` + `ReportSystemState` RPCs succeed with `:authority == "real.panel.test:<port>"`.
2. **`Stealth.ECH.RetryConfigs` (Stale ECH Key Recovery)**:
   - Mock DoH initially serves a **stale** ECH key (`config_id=1`, different keypair, same `public_name = "public.ech.test"`).
   - Go server rejects ECH on attempt #1, serves valid `public.ech.test` cert + fresh `retry_configs` (`config_id=2`) in `EncryptedExtensions`.
   - Assert client verifies `public.ech.test` cert, retries automatically with `config_id=2`, and succeeds with `ECHAccepted == true` and `ServerName == "real.panel.test"`!
3. **`Stealth.ECH.ExplicitConfig` (`--ech-config <base64>`)**:
   - Mock DoH serves `A 127.0.0.1` only (no `HTTPS` RR); agent configured with `--ech-config <b64>` completes ECH with `ECHAccepted == true`.
4. **`Stealth.ECH.RejectBadRealCert`**:
   - Server accepts ECH for `real.panel.test` but serves a cert for `wrong.panel.test` (`insecure_tls=false`); assert agent rejects connection and never sends `ReportSystemInfo2`.
5. **Backward Compatibility**:
   - All existing 25/25 checks (17 core + 1 TLS + 7 stealth omitted-SNI/decoy/DoH checks where DoH returns no `HTTPS` ECH record) remain 100% green!
