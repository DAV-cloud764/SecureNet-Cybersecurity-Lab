# SecureNet Laboratory Work Log

This log summarizes the work performed during the SecureNet implementation and testing sessions. It records verified outcomes, not every terminal command entered.

## 2026-11-27 — Network and UDP foundation

- Created two VMware host-only networks: VMnet2 (`192.168.10.0/24`) and VMnet3 (`192.168.20.0/24`).
- Configured Kali Linux with `eth0` (`192.168.10.2/24`) and `eth1` (`192.168.20.1/24`).
- Enabled IPv4 forwarding on Kali.
- Configured Ubuntu Server `ens33` as `192.168.20.10/24` with gateway `192.168.20.1`.
- Added a persistent Windows route for `192.168.20.0/24` via `192.168.10.2`.
- Verified reachability using ping and traceroute.
- Implemented initial UDP communication between Windows and Ubuntu.

## 2026-11-27 — Structured messages and sequence monitoring

- Changed the application message format to JSON.
- Added `client_id`, `sequence`, `sent_at`, and `message` fields.
- Added UTC sender and receiver timestamp recording.
- Implemented application-level sequence tracking for ordered messages, duplicates, gaps, and late arrivals.

## 2026-11-27 — CRC-32

- Added CRC-32 calculation using Python `zlib.crc32` over canonical JSON.
- Tested a valid message: calculated and received CRC values matched.
- Deliberately modified a message after CRC calculation and observed `CRC_MISMATCH`.
- Sent a valid message again and observed successful CRC verification.

## 2026-11-28 — HMAC-SHA256 integration

- Generated a 32-byte shared secret and configured it through `SECURENET_HMAC_KEY` environment variables on Windows and Ubuntu.
- Added HMAC-SHA256 calculation to the Windows client.
- Added HMAC verification to the Ubuntu server using `hmac.compare_digest`.
- Corrected server packet parsing to distinguish the application payload, CRC field, and HMAC field.
- Enforced verification order: HMAC, CRC-32, then sequence tracking.
- Verified a valid authenticated message.
- Deliberately modified an HMAC and observed `HMAC_INVALID` and `AUTHENTICATION_FAILED`.
- Reused sequence 4 with a valid HMAC and observed `IN_ORDER`, confirming the rejected packet did not advance sequence state.
- Deliberately corrupted a message after CRC calculation while keeping HMAC valid; observed `HMAC_VALID` and `CRC_MISMATCH`.
- Re-sent sequence 5 correctly and observed `IN_ORDER`.
- Tested duplicate sequence 5, missing sequence 6 by sending sequence 7, late arrival of sequence 6, and normal sequence 8 after gap filling.

## 2026-11-28 — Clock synchronization diagnostics

- Windows Time status showed it was not synchronized and was using `Local CMOS Clock`.
- `w32tm /stripchart` could reach `time.windows.com`, but the Windows Time service had not completed synchronization.
- Ubuntu `systemd-timesyncd` was active but unsynchronized with zero NTP packets received.
- Ubuntu could not reach the public internet through the current Kali routing configuration.
- Decision: retain UTC timestamp recording, document NTP synchronization as an uncompleted enhancement, and do not interpret timestamp differences as one-way network latency.
