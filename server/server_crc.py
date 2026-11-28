import hashlib
import hmac
import json
import os
import socket
import zlib

from datetime import datetime, timezone


# Server configuration
HOST = "0.0.0.0"
PORT = 5005

# Sequence tracking
expected_by_client = {}
seen_by_client = {}

# Original application payload fields
REQUIRED_FIELDS = {
    "client_id",
    "sequence",
    "sent_at",
    "message"
}

# Complete packet fields
PACKET_FIELDS = REQUIRED_FIELDS | {
    "crc32",
    "hmac_sha256"
}


def utc_now():
    return datetime.now(timezone.utc).isoformat(
        timespec="milliseconds"
    )


def load_hmac_key():
    key_hex = os.getenv("SECURENET_HMAC_KEY")

    if not key_hex:
        raise SystemExit(
            "ERROR: SECURENET_HMAC_KEY is not set."
        )

    try:
        key = bytes.fromhex(key_hex)
    except ValueError:
        raise SystemExit(
            "ERROR: HMAC key must be hexadecimal."
        )

    if len(key) != 32:
        raise SystemExit(
            "ERROR: HMAC key must be exactly 32 bytes."
        )

    return key


def calculate_crc(payload):
    canonical = json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False
    )

    checksum = zlib.crc32(
        canonical.encode("utf-8")
    )

    return f"{checksum & 0xffffffff:08x}"


def calculate_hmac(packet_data, key):
    canonical = json.dumps(
        packet_data,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False
    )

    return hmac.new(
        key,
        canonical.encode("utf-8"),
        hashlib.sha256
    ).hexdigest()


def send_ack(sock, peer, acknowledgement):
    response = json.dumps(
        acknowledgement
    ).encode("utf-8")

    sock.sendto(response, peer)


def main():

    hmac_key = load_hmac_key()

    sock = socket.socket(
        socket.AF_INET,
        socket.SOCK_DGRAM
    )

    sock.bind((HOST, PORT))

    print("=" * 55)
    print("SECURENET - CRC-32 + HMAC-SHA256 SERVER")
    print("=" * 55)
    print("Listening on UDP port:", PORT)

    try:

        while True:

            data, peer = sock.recvfrom(4096)
            received_at = utc_now()

            try:

                # 1. Decode incoming JSON packet
                packet = json.loads(
                    data.decode("utf-8")
                )

                if not isinstance(packet, dict):
                    raise ValueError(
                        "Invalid packet structure"
                    )

                # 2. Validate complete packet fields
                if set(packet) != PACKET_FIELDS:
                    raise ValueError(
                        "Invalid packet fields"
                    )

                # 3. Extract application payload
                payload = {
                    key: packet[key]
                    for key in REQUIRED_FIELDS
                }

                client_id = payload["client_id"]
                sequence = payload["sequence"]
                sent_at = payload["sent_at"]
                message = payload["message"]

                # 4. Validate application data
                if not isinstance(client_id, str) or not client_id:
                    raise ValueError("Invalid client ID")

                if type(sequence) is not int or sequence < 1:
                    raise ValueError("Invalid sequence number")

                if not isinstance(sent_at, str):
                    raise ValueError("Invalid timestamp")

                timestamp = datetime.fromisoformat(
                    sent_at.replace("Z", "+00:00")
                )

                if timestamp.tzinfo is None:
                    raise ValueError(
                        "Timestamp needs timezone"
                    )

                if not isinstance(message, str):
                    raise ValueError("Invalid message")

                # 5. Validate CRC and HMAC formats
                received_crc = packet["crc32"]
                received_hmac = packet["hmac_sha256"]

                if (
                    not isinstance(received_crc, str)
                    or len(received_crc) != 8
                    or any(
                        c not in "0123456789abcdefABCDEF"
                        for c in received_crc
                    )
                ):
                    raise ValueError(
                        "Invalid CRC-32 format"
                    )

                if (
                    not isinstance(received_hmac, str)
                    or len(received_hmac) != 64
                    or any(
                        c not in "0123456789abcdefABCDEF"
                        for c in received_hmac
                    )
                ):
                    raise ValueError(
                        "Invalid HMAC format"
                    )

                # 6. Verify HMAC-SHA256 first
                # Include original payload and CRC-32.
                # Exclude only the HMAC field itself.

                authenticated_data = {
                    key: value
                    for key, value in packet.items()
                    if key != "hmac_sha256"
                }

                calculated_hmac = calculate_hmac(
                    authenticated_data,
                    hmac_key
                )

                hmac_valid = hmac.compare_digest(
                    received_hmac.lower(),
                    calculated_hmac
                )

                if not hmac_valid:

                    print("\nHMAC VERIFICATION FAILED")
                    print("Client:", client_id)
                    print("Sequence:", sequence)

                    acknowledgement = {
                        "client_id": client_id,
                        "sequence": sequence,
                        "hmac_status": "HMAC_INVALID",
                        "status": "AUTHENTICATION_FAILED",
                        "received_at": received_at
                    }

                    send_ack(
                        sock,
                        peer,
                        acknowledgement
                    )

                    continue

                print("\nHMAC STATUS: HMAC_VALID")

                # 7. Verify CRC-32
                calculated_crc = calculate_crc(
                    payload
                )

                crc_valid = (
                    received_crc.lower() == calculated_crc
                )

                if not crc_valid:

                    print("CRC VERIFICATION FAILED")
                    print("Received CRC:", received_crc)
                    print("Calculated CRC:", calculated_crc)

                    acknowledgement = {
                        "client_id": client_id,
                        "sequence": sequence,
                        "crc_status": "CRC_MISMATCH",
                        "hmac_status": "HMAC_VALID",
                        "status": "CRC_MISMATCH",
                        "received_at": received_at
                    }

                    send_ack(
                        sock,
                        peer,
                        acknowledgement
                    )

                    continue

                print("CRC STATUS: CRC_VALID")

                # 8. Sequence-number detection
                # Only authenticated and CRC-valid packets
                # are allowed to update sequence tracking.

                client_seen = seen_by_client.setdefault(
                    client_id,
                    set()
                )

                next_expected = expected_by_client.get(
                    client_id,
                    1
                )

                if sequence in client_seen:

                    status = "DUPLICATE"

                else:

                    if sequence > next_expected:

                        missing = list(
                            range(next_expected, sequence)
                        )

                        status = (
                            f"MISSING SEQUENCES: {missing}"
                        )

                    elif sequence == next_expected:

                        if any(
                            number > sequence
                            for number in client_seen
                        ):
                            status = "LATE_ARRIVAL_GAP_FILLED"

                        else:
                            status = "IN_ORDER"

                    else:

                        status = "OUT_OF_ORDER"

                    client_seen.add(sequence)

                    while next_expected in client_seen:
                        next_expected += 1

                    expected_by_client[client_id] = (
                        next_expected
                    )

                # 9. Display verification results
                print("Client ID:", client_id)
                print("Sequence:", sequence)
                print("Message:", message)
                print("Sequence status:", status)
                print("Received at:", received_at)

                # 10. Send successful acknowledgement
                acknowledgement = {
                    "client_id": client_id,
                    "sequence": sequence,
                    "crc_status": "CRC_VALID",
                    "hmac_status": "HMAC_VALID",
                    "sequence_status": status,
                    "crc32": calculated_crc,
                    "received_at": received_at
                }

                send_ack(
                    sock,
                    peer,
                    acknowledgement
                )

            except (
                UnicodeDecodeError,
                json.JSONDecodeError,
                KeyError,
                TypeError,
                ValueError
            ) as error:

                print(
                    "\nRejected invalid packet:",
                    error
                )

                # Return a rejection instead of leaving
                # the client waiting for a timeout.
                acknowledgement = {
                    "status": "INVALID_PACKET",
                    "error": str(error),
                    "received_at": received_at
                }

                send_ack(
                    sock,
                    peer,
                    acknowledgement
                )

    except KeyboardInterrupt:

        print("\nSecureNet server stopping.")

    finally:

        sock.close()


if __name__ == "__main__":
    main()
