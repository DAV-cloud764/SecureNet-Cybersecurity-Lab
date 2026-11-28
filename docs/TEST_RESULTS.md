# SecureNet Test Results

Tests were performed between Windows 11 (`192.168.10.1` host adapter) and Ubuntu Server (`192.168.20.10`) over UDP port `5005`, routed through Kali Linux.

## Observed tests

| Test | Input/action | CRC result | HMAC result | Sequence result | Observation |
|---|---|---|---|---|---|
| 1 | Valid message, sequence 1 | `CRC_VALID` | `HMAC_VALID` | `IN_ORDER` | Accepted |
| 2 | Invalid HMAC, sequence 1 | Not used to update state | `HMAC_INVALID` | Not processed | Authentication failure returned |
| 3 | Valid message, sequence 2 | `CRC_VALID` | `HMAC_VALID` | `IN_ORDER` | Accepted |
| 4A | Invalid HMAC, sequence 4 | Not used to update state | `HMAC_INVALID` | Not processed | Rejected |
| 4B | Valid message, sequence 4 | `CRC_VALID` | `HMAC_VALID` | `IN_ORDER` | Accepted as next expected sequence |
| 5A | Message changed after CRC calculation, sequence 5 | `CRC_MISMATCH` | `HMAC_VALID` | Not processed | Controlled corruption detected |
| 5B | Correct message, sequence 5 | `CRC_VALID` | `HMAC_VALID` | `IN_ORDER` | Accepted |
| 6A | Repeated sequence 5 | `CRC_VALID` | `HMAC_VALID` | `DUPLICATE` | Duplicate detected |
| 6B | Sequence 7 sent while 6 was outstanding | `CRC_VALID` | `HMAC_VALID` | `MISSING SEQUENCES: [6]` | Gap detected |
| 6C | Sequence 6 arrived after sequence 7 | `CRC_VALID` | `HMAC_VALID` | `LATE_ARRIVAL_GAP_FILLED` | Gap filled |
| 6D | Sequence 8 after gap filling | `CRC_VALID` | `HMAC_VALID` | `IN_ORDER` | Normal processing resumed |

## Interpretation

- The invalid-HMAC test at sequence 4 followed by a valid sequence-4 message provides direct evidence that the authentication failure did not advance sequence state.
- The sequence-5 corruption test produced `HMAC_VALID` and `CRC_MISMATCH` because the client deliberately changed the message after calculating CRC-32, then generated a valid HMAC over the modified packet. This was a controlled application-level corruption simulation, not physical network corruption.
- The valid sequence-5 message was subsequently accepted as `IN_ORDER`, showing that the CRC-rejected packet did not advance sequence state.
- A gap report identifies a missing sequence at the time of receipt; it does not prove permanent packet loss.
- Re-running the client with the same sequence number creates a new message with a new timestamp and HMAC. It is a manual same-sequence re-submission, not an automatic byte-for-byte UDP retransmission.

## Timestamp limitation

Windows reported `Leap Indicator: 3 (not synchronized)` and `Source: Local CMOS Clock`. Ubuntu reported `System clock synchronized: no`, and its NTP service had received zero packets. Ubuntu could not reach `1.1.1.1` through Kali. UTC timestamps were recorded, but sender/receiver differences are not treated as verified one-way network latency.

## Evidence handling

When adding screenshots to `evidence/`, redact the HMAC secret and avoid publishing full secrets or other private credentials. The HMAC output itself is not the shared secret, but the repository does not need to store full signatures to prove test results.
