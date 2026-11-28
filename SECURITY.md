# Security Notes

## Secret management

The HMAC shared secret is a credential. Do not commit it, paste it into issue reports, or include it in screenshots. Store it locally using an appropriate secret manager or secure environment configuration. If it is ever committed or disclosed, treat it as compromised and rotate it on both endpoints.

## What the mechanisms provide

- HMAC-SHA256: message authentication and integrity for data covered by the MAC.
- CRC-32: error detection for accidental or simulated changes; it is not cryptographic authentication.
- UDP: connectionless datagram transport; delivery, ordering, and duplicate suppression are not guaranteed by UDP itself.

## Known limitations

- No encryption is implemented; use a secure transport such as an appropriately configured TLS-based design if confidentiality is required.
- The current sequence state is in memory and resets when the server restarts.
- No persistent anti-replay store, key rotation protocol, per-client key derivation, or automated reliable-UDP retransmission mechanism is implemented.
- Clock synchronization was not verified in the lab.
