# Cannibus secure demo

## Start locally

Set the required environment variable in PowerShell:

```powershell
$env:ADMIN_PASSWORD = "replace-with-a-long-random-password"
node server.js
```

Open `http://127.0.0.1:8765/`.

## Secret management

- Never add payment API keys, private keys, or passwords to `index.html` or browser local storage.
- Store production secrets in server environment variables or a secret manager.
- Use HTTPS and set `HTTPS=1` before deploying.
- The demo stores only public merchant configuration in server memory. It does not provide real gateway payment processing.
