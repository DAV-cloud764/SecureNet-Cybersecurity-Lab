# SecureNet Setup and Run Guide

## 1. Network checks

From Windows PowerShell:

```powershell
ping 192.168.20.10
tracert -d 192.168.20.10
```

The expected route traverses Kali (`192.168.10.2`) before reaching Ubuntu (`192.168.20.10`).

From Ubuntu:

```bash
ip -br -4 addr
ip route
ping -c 4 192.168.20.1
```

## 2. Configure the shared HMAC key

Generate a 32-byte key on one trusted system:

```bash
python3 -c "import secrets; print(secrets.token_hex(32))"
```

Transfer the key securely to the other lab endpoint. Do not put the key in source code, README files, screenshots, terminal logs, or Git history.

Ubuntu shell:

```bash
export SECURENET_HMAC_KEY='YOUR_64_HEX_CHARACTER_KEY'
python3 -c "import os; k=os.getenv('SECURENET_HMAC_KEY'); print('Key loaded:', bool(k), '| Length:', len(k) if k else 0)"
```

Windows PowerShell:

```powershell
$env:SECURENET_HMAC_KEY = "YOUR_64_HEX_CHARACTER_KEY"
python -c "import os; k=os.getenv('SECURENET_HMAC_KEY'); print('Key loaded:', bool(k), '| Length:', len(k) if k else 0)"
```

Both endpoints should report `Key loaded: True | Length: 64`. The commands above set the variable only for the current shell session. Set it again after opening a new terminal or restarting the machine.

## 3. Start the Ubuntu server

```bash
cd ~/SecureNet
python3 -m py_compile server_crc.py
python3 server_crc.py
```

Keep the server process running while testing.

## 4. Run the Windows client

```powershell
Set-Location "$HOME\SecureNet"
python -m py_compile .\client_crc.py
python .\client_crc.py
```

Follow the prompts for a sequence number, message text, controlled message corruption, and controlled HMAC invalidation.

## 5. Safety checks before publishing

- Confirm that no actual HMAC key appears in source files or documentation.
- Do not commit `.env` files, key files, private credentials, or unredacted secret-bearing terminal output.
- Keep only the actual tested source files in `client/` and `server/`.
- Ensure screenshots do not reveal the shared secret.
