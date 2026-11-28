# SecureNet Architecture

## Network configuration

| System | Interface | Address | Purpose |
|---|---|---:|---|
| Windows 11 host | VMware Network Adapter VMnet2 | `192.168.10.1/24` | UDP client host and route origin |
| Kali Linux | `eth0` | `192.168.10.2/24` | Router interface on Network A |
| Kali Linux | `eth1` | `192.168.20.1/24` | Router interface on Network B |
| Ubuntu Server | `ens33` | `192.168.20.10/24` | UDP server |

- VMnet2: host-only, `192.168.10.0/24`.
- VMnet3: host-only/private segment, `192.168.20.0/24`; no host virtual adapter.
- Kali IPv4 forwarding was enabled.
- Windows persistent route: `192.168.20.0/24` via `192.168.10.2`.
- Ubuntu default route: via `192.168.20.1`.

## Application message fields

| Field | Description |
|---|---|
| `client_id` | Application client identifier; not a secret and not authentication by itself |
| `sequence` | Application-level sequence number |
| `sent_at` | Sender's UTC timestamp |
| `message` | Application message text |
| `crc32` | Eight-character hexadecimal CRC-32 value |
| `hmac_sha256` | 64-character hexadecimal HMAC-SHA256 value |

## Server verification order

1. Decode and validate JSON structure and required fields.
2. Validate the format of CRC and HMAC fields.
3. Recompute HMAC-SHA256 over the application payload plus CRC-32.
4. Compare the received and calculated HMAC using `hmac.compare_digest`.
5. Reject the packet if authentication fails.
6. Recompute CRC-32 and reject a mismatch.
7. Update per-client sequence-number tracking only after both checks pass.
8. Return a JSON acknowledgement.

This ordering ensures a packet with an invalid HMAC or CRC does not advance the sequence tracker.
