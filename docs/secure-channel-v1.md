# Inno-Mart Box Secure Channel, version 1

Public specification of the encrypted channel between the Inno-Mart mobile app ("client") and Inno-Mart Box ("server").

This document is published for anyone to read. It may be copied, quoted, translated, implemented and redistributed without restriction or permission.

## 1. Summary

The channel protects business data (products, stock, receipts, customers) while it travels between a store employee's phone and the store's own server. Over the internet it runs inside HTTPS and adds end-to-end protection between the two endpoints. On the store's local network it runs over plain HTTP and is itself the protection.

The protocol defines no cryptographic algorithm of its own. It combines published standard algorithms:

| Purpose | Algorithm | Standard |
|---|---|---|
| Key agreement | ECDH, curve P-256 | NIST SP 800-56A, FIPS 186 / SP 800-186 (curve) |
| Client signature | ECDSA, curve P-256, SHA-256 | FIPS 186 |
| Key derivation | HKDF with HMAC-SHA-256 | RFC 5869, RFC 2104 |
| Encryption and integrity | AES-256-GCM, 16-byte tag | FIPS 197, NIST SP 800-38D |
| Hash | SHA-256 | FIPS 180-4 |
| License and certificate tokens | JWT signed with RS256 | RFC 7519, RFC 7518 |

## 2. Notation

- `||` is byte concatenation. Strings are ASCII without a terminating zero; JSON and tokens are UTF-8. Integers are big-endian.
- A P-256 public key is 65 bytes: `04 || X || Y`.
- `ECDH(A, B)` is the 32-byte X coordinate of the shared point. Received public keys must be checked to be valid points on the curve.
- An ECDSA signature is 64 bytes: `r || s`.
- `GCM(key, nonce, aad, plain)` is the ciphertext followed by the 16-byte tag.
- `HMAC(key, data)` is HMAC-SHA-256.
- `Expand(prk, info) = HMAC(prk, info || 01)`, the first 32-byte block of HKDF-Expand.
- Binary values inside JSON are base64url without padding.

## 3. Keys

| Key | Type | Lifetime |
|---|---|---|
| `DK`, client device key | ECDSA P-256, private part held in the Secure Enclave (iOS) or Android Keystore and never exported | long-term |
| `BK`, server key | ECDH P-256 | long-term |
| `E`, client ephemeral key | ECDH P-256 | one session |
| `F`, server ephemeral key | ECDH P-256 | one session |

The client must obtain an authentic copy of `BK`, or of its SHA-256 hash, before it relies on the channel. The properties in section 6 hold only if this copy is authentic. The protocol supports:

- a pairing QR code shown by the server, which contains the hash;
- for a phone that already has an access token: an HMAC-SHA-256 proof, keyed with that token, over a random nonce and `BK`. The token itself is not sent for this;
- a certificate for `BK` signed by the license service. The client uses it in addition to the HMAC proof when `BK` differs from the hash it already has.

The pairing procedure itself belongs to the applications and is outside this document.

## 4. Opening a session

The client sends `hello`; the server answers with `reply`.

```
hello = 01 || E || GCM(k_hello, nonce = 12 zero bytes, aad = 01 || E, hello_json)
reply = 02 || F || GCM(k_reply, nonce = 12 zero bytes, aad = 02 || F, reply_json)
```

Key schedule:

```
salt    = SHA256("innomart-box/1" || BK || E)
PRK0    = HMAC(salt, ECDH(E, BK))
k_hello = Expand(PRK0, "hello")

th      = SHA256(hello || 02 || F)
PRK1    = HMAC(PRK0, ECDH(E, F))
k_reply = Expand(PRK1, "reply" || th)
k_up    = Expand(PRK1, "up"    || th)
k_down  = Expand(PRK1, "down"  || th)
```

`k_hello` and `k_reply` each encrypt exactly one message, so the fixed nonce is never reused with the same key. Both sides must generate a new ephemeral key for every session.

`hello_json` carries an access token (empty if the phone has none yet), an optional license token and an optional signature:

```
sig = ECDSA(DK, "innomart-box-hello/1" || BK || E || SHA256(token))
```

`reply_json` carries a 16-byte random session identifier `sid` (as hexadecimal text), the session lifetime in seconds (at most 3600), the server time, whether the client signature was verified, whether the server requires it, and the server certificate if there is one. If the session is refused, `reply_json` carries an error object instead. An error sent outside the encryption is not authenticated, and the client does not treat it as the server's decision.

## 5. Messages in a session

Every message travels as the body of one HTTP POST request or of its response.

```
request  = 03 || sid || n || GCM(k_up,   nonce = 00000000 || n, aad = 03 || sid || n, plain)
response = 04 || sid || n || GCM(k_down, nonce = 00000000 || n, aad = 04 || sid || n, plain)
plain    = flags (1 byte) || header length (4 bytes) || header JSON || body
```

- `n` is an 8-byte request counter that starts at 1. The client never reuses a value within a session. A response carries the `n` of its request.
- The server accepts each `n` once. It tracks the last 1024 values so that requests may arrive out of order, and rejects repeated or older values.
- Bit 0 of `flags` means that the body is compressed with gzip. Headers are never compressed. Bodies of sign-in, pairing and device management requests and responses are not compressed.
- The header JSON of a request holds the method, target and headers of the inner HTTP request. The header JSON of a response holds its status and headers.

Separate keys for each direction prevent a message from being reflected to its sender.

## 6. Security properties and limits

- **Confidentiality and integrity:** AES-256-GCM protects every message after the public header fields.
- **Forward secrecy:** session keys depend on `ECDH(E, F)`. Later disclosure of `BK` does not reveal recorded session messages. `hello` depends on `BK` only, so it does not have this property.
- **Server authentication:** apart from the client itself, only the holder of the private part of `BK` can derive `k_hello` and the later keys.
- **Client authentication:** the server checks the access token and, when present, the signature. The signature binds the device key to this server, this ephemeral key and this token.
- **Replay:** a replayed request is rejected by its counter. A replayed `hello` may open a new session, but it gives the sender no keys, because the private part of `E` is not known to them.

An observer can still see message sizes, timing and frequency. The protocol does not protect data on a compromised phone or server.

Security relies on the secrecy of the private keys and tokens, not on the secrecy of this document.

## 7. Version history

- Version 1: first published version.
