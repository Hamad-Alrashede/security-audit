# ShieldCheck — Local Security Audit

A simple, read-only security audit for your own machine, served as a local web app.
It answers one question: **"Is this machine safe?"** — with a score, a findings log,
and a plain explanation for every check.

## Why this app?

We download and use lots of apps on our systems every day — and some of those apps,
knowingly or not, can open or expose security issues on our machines. A simple app
might leave a port listening on every interface, disable the firewall, install
unpatched software, or add itself to startup without us ever noticing.

ShieldCheck gives you a quick, honest picture of your machine's security posture:
it checks the firewall, full-disk encryption, pending updates, network exposure,
user accounts, and running processes — then scores how safe your machine is and
tells you exactly what to fix, in plain language.

Everything runs on your machine on `127.0.0.1`. The app does **not** install,
modify, or delete anything, and it does **not** send data anywhere.

## Quick start

```bash
cd security-audit
python3 -m venv .venv
source .venv/bin/activate        # or: .venv\Scripts\activate on Windows
pip install -r requirements.txt
python app.py
```

Then open <http://127.0.0.1:5050> in your browser.

- **Re-run scan** — runs every check again
- **Download PDF report** — saves a formatted PDF report of the last scan
- **JSON** — saves the raw JSON report

You can also run the audit headlessly:

```bash
python audit.py          # prints the whole report as JSON
```

And generate the PDF report from the command line:

```bash
curl -s -X POST http://127.0.0.1:5050/api/report.pdf \
  -H "Content-Type: application/json" --data-binary @report.json -o report.pdf
```

## What it checks

| Category | Checks |
|---|---|
| System | Firewall, full-disk encryption (FileVault / BitLocker / LUKS), SIP, Gatekeeper, antivirus presence, running as admin |
| Updates | Pending OS/package updates (macOS, Windows Update history, apt/dnf) |
| Network | Listening ports (flags services exposed to the LAN), SSH/Telnet/SMB/RDP/VNC exposure, Wi-Fi security type |
| Accounts | Auto-login, guest account, blank passwords, UID-0 accounts, password policy |
| Processes | Known miner/malware process names, high-CPU processes, startup/login items |

Every check returns **Pass / Warn / Fail / Skipped** with a human-readable
explanation and a severity tag. Checks that would need admin rights are skipped
with a note — the app intentionally never asks for or uses elevated privileges.

## Scoring

Each check is weighted equally: Pass = 100, Warn = 60, Fail = 0. Skipped checks
are excluded from the score.

- 90+ **Hardened** · 75+ **Good** · 60+ **Fair** · below **Fair → Exposed**

## Platform support

- **macOS** — full coverage (SIP, FileVault, Application Firewall, Gatekeeper, Wi-Fi, login items)
- **Windows** — firewall, BitLocker, update history, accounts, Wi-Fi, Defender/AV, startup entries
- **Linux** — ufw/firewalld/iptables, LUKS, apt/dnf updates, GDM/LightDM auto-login, shadow checks, AppArmor/SELinux/ClamAV

Windows and Linux code paths are written but can only be verified when run on
those systems.

## Privacy & safety

- Binds to `127.0.0.1` only — not reachable from the network
- Read-only commands (`lsof`, `ps`, `netstat`, `defaults read`, …) — nothing is changed
- No telemetry, no logins, no third-party requests (fonts load from Google Fonts if online)
- Reports are generated in memory and only saved if you click **Download PDF report**

## Disclaimer

ShieldCheck is a heuristic posture check, not a commercial endpoint scanner.
A good score does not guarantee a machine is uncompromised, and a warning may
be a false positive for your setup. Use it as a starting point for review.

## License

[MIT](LICENSE) — free to use, modify, and share.
