# SMTP Relay on Windows (native services)

This is the **native Windows** packaging of SMTP Relay. Instead of Docker, it
installs two background **Windows services** from a single installer:

| Service | What it does | Listens on |
|---------|--------------|-----------|
| `smtp-relay-relay` | Accepts SMTP and forwards mail to Microsoft 365 (Graph API) | TCP **2525** |
| `smtp-relay-ui` | Admin web panel (uvicorn) | **https://127.0.0.1:8000**, also from the LAN (private IPs only) |

There is **no nginx** in this build: uvicorn serves the panel directly over
**HTTPS**, with a self-signed certificate the service creates on first start
(see [HTTPS for the admin panel](#https-for-the-admin-panel)). The panel is
reachable from the machine itself and from the LAN, but rejects any client
whose IP is not loopback or private. The relay and the UI talk only through a
shared SQLite database — exactly like the Docker deployment.

> The Docker deployment is unchanged and fully supported. This is an
> alternative for sites that prefer not to run Docker on Windows.

---

## Install

1. Download `smtp-relay-setup.exe` from the project Releases page.
2. Run it (you will be prompted for Administrator rights).
3. Follow the wizard. On a **first install** it asks for the **SMTP port**
   (default `2525` — use `25` for the standard SMTP port) and the **web panel
   port** (default `8000`). The installer checks each port is free and won't let
   you continue if one is already in use.
4. At the end the installer prints a **temporary admin password** and also saves
   it to `C:\ProgramData\smtp-relay\FIRST-LOGIN.txt`.
5. Open the panel at the web port you chose (default **https://127.0.0.1:8000**;
   the browser warns about the self-signed certificate the first time),
   log in as `admin` with that password. You will be required to change the
   password and enrol two-factor authentication (TOTP) on first login.
6. In the panel, configure your Microsoft 365 (Entra ID) application and your
   SMTP accounts — same as the Docker version.

> **Re-running the installer** over an existing install only **updates** the
> program files; your data, configuration and ports are kept (the port page is
> skipped). To change the ports later, edit `C:\ProgramData\smtp-relay\config.env`
> (`SMTP_LISTEN_PORT` / `SMTP_UI_PORT`) and restart the services, or uninstall
> and reinstall.

> The installer is currently **not code-signed**, so Windows SmartScreen may
> show an "unknown publisher" warning. Choose *More info → Run anyway*.

---

## Where things live

```
C:\Program Files\smtp-relay\        <- application (installed by the wizard)
    app\smtp-relay.exe              <- the actual program
    smtp-relay-relay.exe / .xml     <- WinSW service wrapper + config
    smtp-relay-ui.exe    / .xml
    install.ps1 / uninstall.ps1

C:\ProgramData\smtp-relay\          <- your data (keep backed up, holds secrets)
    config.env                      <- ENCRYPTION_KEY, SECRET_KEY, optional knobs
    data\relay.db                   <- the database
    data\archive\                   <- sent-mail archive (.eml)
    logs\relay\ , logs\ui\          <- service logs
    FIRST-LOGIN.txt                 <- temporary admin password (delete after use)
```

**Do not change `ENCRYPTION_KEY` after first start** — every encrypted secret
(such as the Microsoft 365 client secret) would become unreadable.

---

## Manage the services

The installer creates a **Start Menu group "SMTP Relay"** with shortcuts:
*Admin Panel*, *Start / Stop / Restart SMTP Relay*, *SMTP Relay Status*,
*Data and Logs folder*, and *Uninstall*. The start/stop/restart shortcuts ask
for Administrator rights (UAC prompt) automatically.

You can also use **Services** (`services.msc`) — look for *SMTP Relay - Relay*
and *SMTP Relay - Web UI* (service names `smtp-relay-relay` and
`smtp-relay-ui`) — or an elevated PowerShell:

```powershell
Get-Service smtp-relay-*            # status
Restart-Service smtp-relay-ui      # restart the panel
Restart-Service smtp-relay-relay   # restart the relay
```

Both start automatically at boot and restart on failure.

### System tray icon

A **tray icon** starts automatically at logon and shows the service status:
green = both running, orange = only one, grey = stopped (light/dark to match the
Windows theme). Click it for quick actions: *Open admin panel*, *Open config /
logs folder*, *Start / Stop / Restart services* (a UAC prompt appears for those).
You can also launch it manually from *Start Menu → SMTP Relay → SMTP Relay Tray
icon*.

### Troubleshooting

The installer writes a full log to `C:\ProgramData\smtp-relay\install-log.txt`.
Each service also logs to `C:\ProgramData\smtp-relay\logs\relay\` and
`...\logs\ui\`. If the panel shows `ERR_CONNECTION_REFUSED`, the UI service is
not running — open *SMTP Relay Status* (or `Get-Service smtp-relay-*`) and check
those logs.

Service logs **rotate automatically** (WinSW, roll-by-size): each `.out.log` /
`.err.log` is capped at 10 MB and the 8 most recent files are kept, so they
never grow without bound. The logs and `install-log.txt` are readable; only
`config.env` and the `data\` subfolder are restricted to administrators.

### Reset the admin password

If the admin password (or the TOTP device) is lost, use *Start Menu → SMTP
Relay → **Reset admin password*** (it asks for Administrator rights, then
prompts for a new password). Equivalent from an elevated prompt:

```powershell
& "C:\Program Files\smtp-relay\app\smtp-relay.exe" reset-admin
```

This sets a new password and clears TOTP; on the next login the admin must
change the password again and re-enrol TOTP. (Under the hood this is the same
`ADMIN_RESET` mechanism as the Docker build — you no longer have to edit
`config.env` by hand.)

---

## Configuration

Edit `C:\ProgramData\smtp-relay\config.env` and restart the services. Common
options (all optional, with safe defaults) are documented inline in the file:
the SMTP listen host/port, the message size limit, the UI port, and the
database/archive locations. Values set here override the built-in defaults.

---

## Uninstall

Use *Add or remove programs* → **SMTP Relay** → Uninstall. This stops and
removes both services and the firewall rule. Your data directory
(`C:\ProgramData\smtp-relay`) is **kept** by default so you don't lose the
database or keys. To remove it too, run from an elevated PowerShell:

```powershell
& "C:\Program Files\smtp-relay\uninstall.ps1" -RemoveData
```

---

## HTTPS for the admin panel

When the panel is reachable from the LAN (the default) it is served over
HTTPS, so the password, the TOTP code and the session cookie never cross the
network in clear.

- **Certificate.** On first start the UI service creates a self-signed
  certificate valid for the computer name, its FQDN, its IP addresses,
  `localhost` and `127.0.0.1`, and renews it automatically 30 days before it
  expires (after about 27 months).
- **Browser warning.** Browsers do not know that certificate and warn the first
  time. Either continue to the site, or import
  `C:\ProgramData\smtp-relay\panel-certificate.crt` into *Trusted Root
  Certification Authorities* on the PCs that open the panel (on a domain, a GPO
  can do it) to remove the warning. A renewed certificate must be imported
  again.
- **Your own certificate.** Set `SMTP_UI_TLS_CERT_FILE` and
  `SMTP_UI_TLS_KEY_FILE` in `config.env` to PEM files (for example from your
  internal CA) and restart the UI service.
- **Upgrading from an HTTP version.** The installer switches the Start-Menu,
  desktop and tray shortcuts to `https://` automatically. Bookmarks saved in
  browsers on other PCs still say `http://` and must be changed to `https://`
  by hand: the old address now returns a connection error.
- **Turning HTTPS off** (`SMTP_UI_TLS=0`) is possible but not recommended
  while LAN access is on.

## Security notes

- The two services run as **LocalSystem**. The installer locks the sensitive
  parts of the data directory to **SYSTEM and Administrators only**: `config.env`
  (the encryption/session keys) and the `data\` subfolder (the database and the
  mail archive). The directory root, the `logs\` folder and `install-log.txt`
  stay readable. The services' working directory is the admin-only program
  folder, so a standard user cannot plant a DLL in it.
- The web panel is served over **HTTPS** and is reachable from the LAN, but
  answers only clients with a loopback or private IP. Set `SMTP_UI_ALLOW_LAN=0`
  in `config.env` to keep it on this machine only. Its private key lives in
  `C:\ProgramData\smtp-relay\tls`, locked to SYSTEM and Administrators.
- The SMTP port and the web panel port are opened in the firewall, restricted
  to the Private and Domain profiles. **Never expose the relay directly to the
  internet** (open relays get abused).
- The application-level protections are identical to the Docker build: admin
  password + TOTP, login throttling, security headers, and secrets encrypted
  at rest.

---

## Building the installer yourself

You normally don't need to: the installer is built automatically by the
`Windows build` GitHub Actions workflow on a Windows runner and attached to
each release. To build locally on a Windows machine with Python 3.12 and
[Inno Setup 6](https://jrsoftware.org/isdl.php):

```powershell
pip install -r windows\requirements.txt
pyinstaller --noconfirm windows\smtp-relay.spec
# stage dist\smtp-relay\* into staging\app\, add WinSW + the windows\ assets,
# then:
iscc /DMyAppVersion=1.0.0 /DStageDir=<abs path to staging> windows\smtp-relay.iss
```

(The CI workflow `.github/workflows/windows-build.yml` performs exactly these
steps and is the reference.)
