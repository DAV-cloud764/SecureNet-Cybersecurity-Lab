# SecureNet — Authenticated UDP Communication and Error Detection

SecureNet is a practical Cyber Security laboratory project demonstrating application-layer authentication, error detection, timestamp recording, and sequence-number monitoring across two separate IPv4 networks.

## Project objectives

- Establish communication between a Windows 11 client and an Ubuntu Server across two VMware host-only networks.
- Route traffic between the networks through a Kali Linux virtual machine.
- Exchange structured JSON messages over UDP.
- Record sender and receiver timestamps in UTC.
- Detect message changes using CRC-32.
- Authenticate messages using HMAC-SHA256 and a shared 256-bit secret.
- Detect in-order, duplicate, missing, and late-arriving sequence numbers.

## Lab topology

```text
Windows 11 host
VMware Network Adapter VMnet2
192.168.10.1/24
       |
       | VMnet2 — 192.168.10.0/24
       |
Kali Linux router
eth0: 192.168.10.2/24
eth1: 192.168.20.1/24
IPv4 forwarding enabled
       |
       | VMnet3 — 192.168.20.0/24
       |
Ubuntu Server
ens33: 192.168.20.10/24
UDP server port: 5005
```

Windows uses a route to `192.168.20.0/24` via `192.168.10.2`. Ubuntu uses `192.168.20.1` as its default gateway for the lab topology.

## Repository layout

```text
SecureNet/
├── client/
│   └── client_crc.py
├── server/
│   └── server_crc.py
├── docs/
│   ├── ARCHITECTURE.md
│   ├── LAB_LOG.md
│   ├── SETUP.md
│   ├── TEST_RESULTS.md
│   └── SecureNet_Technical_Implementation_Report.docx
├── evidence/
│   └── README.md
├── .env.example
├── .gitignore
├── README.md
├── requirements.txt
└── SECURITY.md
```

The `client/` and `server/` folders are placeholders in this documentation pack. Copy the actual tested Python source files from the Windows and Ubuntu lab systems into those folders before committing.

## Message processing

The client builds a JSON payload containing `client_id`, `sequence`, `sent_at`, and `message`.

1. The client calculates CRC-32 over the canonical JSON representation of the original payload.
2. The client adds the `crc32` field to the packet.
3. The client calculates HMAC-SHA256 over the payload plus the CRC-32 field.
4. The client adds the `hmac_sha256` field and transmits the JSON packet by UDP.
5. The server validates packet structure, verifies HMAC-SHA256, verifies CRC-32, and only then updates sequence-number state.
6. The server sends a JSON acknowledgement to the client.

The HMAC covers `client_id`, `sequence`, `sent_at`, `message`, and `crc32`. The `hmac_sha256` field itself is excluded from the HMAC input.

## Requirements

- Windows 11 host
- VMware Workstation
- Kali Linux VM configured as an IPv4 router
- Ubuntu Server VM
- Python 3 on Windows and Ubuntu
- Git

The application uses Python standard-library modules; no third-party package installation is required for the described client/server implementation.

## Configuration and execution

See [docs/SETUP.md](docs/SETUP.md) for IP configuration, secret-key handling, and run commands.

## Experimental results

See [docs/TEST_RESULTS.md](docs/TEST_RESULTS.md) for the observed CRC, HMAC, and sequence-number results. The activity timeline is recorded in [docs/LAB_LOG.md](docs/LAB_LOG.md).

## Important limitations

- HMAC-SHA256 provides message authentication and integrity, not confidentiality. The UDP payload is not encrypted.
- CRC-32 is an error-detection checksum, not a cryptographic authentication mechanism.
- The shared HMAC key must remain secret and must never be committed to this repository.
- Sequence-number state is held in server memory and is reset when the server restarts.
- The application sends acknowledgements but does not implement a complete reliable-UDP retransmission protocol.
- NTP synchronization was not established during the recorded lab tests. UTC timestamps are recorded, but sender/receiver timestamp differences must not be interpreted as verified one-way network latency.

## Report

The editable Word report is available at [`docs/SecureNet_Technical_Implementation_Report.docx`](docs/SecureNet_Technical_Implementation_Report.docx).
