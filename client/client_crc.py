
import hashlib
import hmac
import os
import socket
import json
import zlib
from datetime import datetime, timezone

# Ubuntu server configuration
SERVER_IP = "192.168.20.10"
SERVER_PORT = 5005

CLIENT_ID = "windows11-lab"


def calculate_crc(payload):
    """Calculate CRC-32 from a canonical JSON payload."""

    canonical = json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False
    )

    checksum = zlib.crc32(canonical.encode("utf-8"))
    return f"{checksum & 0xffffffff:08x}"


def load_hmac_key():
    key_hex = os.getenv("SECURENET_HMAC_KEY")

    if not key_hex:
        raise SystemExit("ERROR: SECURENET_HMAC_KEY is not set.")

    try:
        key = bytes.fromhex(key_hex)
    except ValueError:
        raise SystemExit("ERROR: HMAC key must be hexadecimal.")

    if len(key) != 32:
        raise SystemExit("ERROR: HMAC key must be exactly 32 bytes.")

    return key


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


def main():
    hmac_key = load_hmac_key()

    print("=" * 50)
    print("       SECURENET - CRC-32 + HMAC-SHA256 CLIENT")
    print("=" * 50)

    try:
        sequence = int(input("Enter sequence number: "))

        if sequence < 1:
            print("Sequence number must be positive.")
            return

    except ValueError:
        print("Invalid sequence number.")
        return

    message = input("Enter your message: ")

    # Generate UTC transmission timestamp
    sent_at = datetime.now(timezone.utc).isoformat(
        timespec="milliseconds"
    )

    # Construct the original message payload
    payload = {
        "client_id": CLIENT_ID,
        "sequence": sequence,
        "sent_at": sent_at,
        "message": message
    }

    # Calculate CRC before transmission
    crc_value = calculate_crc(payload)

    # Add CRC to the transmitted packet
    packet = dict(payload)
    packet["crc32"] = crc_value

    # Optional controlled corruption experiment
    tamper = input(
        "Simulate message corruption? (y/N): "
    ).strip().lower()

    if tamper == "y":
        packet["message"] += " [CORRUPTED]"
        print("Message modified after CRC calculation.")

    # Authenticate the packet, including its CRC-32 value
    hmac_value = calculate_hmac(packet, hmac_key)
    packet["hmac_sha256"] = hmac_value

    # Optional authentication-failure experiment
    tamper_hmac = input(
        "Simulate invalid HMAC signature? (y/N): "
    ).strip().lower()

    if tamper_hmac == "y":
        replacement = "0" if hmac_value[0] != "0" else "1"
        packet["hmac_sha256"] = replacement + hmac_value[1:]
        print("HMAC signature deliberately modified.")

    encoded_packet = json.dumps(packet).encode("utf-8")

    # Create UDP socket
    with socket.socket(
        socket.AF_INET,
        socket.SOCK_DGRAM
    ) as client:

        client.settimeout(5)

        try:
            client.sendto(
                encoded_packet,
                (SERVER_IP, SERVER_PORT)
            )

            print("\nMESSAGE TRANSMITTED")
            print("-" * 40)
            print("Destination:", SERVER_IP)
            print("Sequence:", sequence)
            print("Message:", packet["message"])
            print("CRC-32:", crc_value)
            print("HMAC-SHA256:", packet["hmac_sha256"])
            print("Sent at (UTC):", sent_at)

            # Wait for server verification
            response, server_address = client.recvfrom(4096)

            acknowledgement = json.loads(
                response.decode("utf-8")
            )

            print("\nSERVER VERIFICATION")
            print("-" * 40)
            print("Server:", server_address)

            for key, value in acknowledgement.items():
                print(f"{key}: {value}")

        except socket.timeout:
            print("ERROR: Server did not respond.")

        except (OSError, json.JSONDecodeError) as error:
            print("Communication error:", error)


if __name__ == "__main__":
    main()
