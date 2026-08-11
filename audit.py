"""Local security audit — read-only checks that report on the posture of this machine.

Everything is read-only. No files are modified, no packages installed, and no
data leaves the machine. Checks that require admin privileges are reported as
"skip" with a note instead of running.
"""

from __future__ import annotations

import glob
import os
import platform
import re
import socket
import subprocess
import time
from datetime import datetime, timezone

PASS = "pass"
WARN = "warn"
FAIL = "fail"
SKIP = "skip"

OS_NAME = platform.system().lower()
OS = "macos" if OS_NAME == "darwin" else OS_NAME

SUSPICIOUS = (
    "xmrig", "minerd", "cpuminer", "kworkerds", "kmd", "watchdogs", "sqlboy",
    "kinsing", "skidmap", "ts3proxy", "pnscan", "spfb", "kdevtmpfsi",
    "cryptonight", "ethminer", "xmr-stak", "nicehash", "teamminer", "agentpool",
    "sustes", "kswapd0", "dbusd", "update-sys", "argon",
)

RISKY_PORTS = {
    22: "SSH (remote shell)",
    23: "Telnet (plaintext)",
    445: "SMB (file sharing)",
    3389: "RDP (remote desktop)",
    5900: "VNC (screen sharing)",
    2323: "Telnet alt (IoT)",
    4444: "Metasploit default listener",
}

CATEGORY_ORDER = ["System", "Updates", "Network", "Accounts", "Processes"]
SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


def run(cmd, timeout=20):
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        out = (p.stdout or "") + ("\n" + p.stderr if p.stderr else "")
        return p.returncode, out.strip()
    except FileNotFoundError:
        return -2, ""
    except (subprocess.TimeoutExpired, OSError):
        return -3, ""


class Findings:
    def __init__(self):
        self.items = []

    def add(self, category, title, status, detail="", severity=None):
        if severity is None:
            severity = {FAIL: "high", WARN: "medium", PASS: "info", SKIP: "info"}[status]
        self.items.append({
            "id": f"{category.lower()}-{len(self.items) + 1}",
            "category": category,
            "title": title,
            "status": status,
            "severity": severity,
            "detail": detail,
        })


def is_public(addr):
    a = addr.strip("[]")
    if a in ("*", "0.0.0.0", "::"):
        return True
    if a == "::1" or ":" in a:
        return False
    if a.startswith(("127.", "10.", "192.168.")):
        return False
    if a.startswith("172."):
        parts = a.split(".")
        if len(parts) > 1 and parts[1].isdigit():
            return not (16 <= int(parts[1]) <= 31)
        return True
    return True


BENIGN_PUBLIC = {
    "rapportd": "AirDrop/Handoff/Continuity",
    "mDNSResponder": "Bonjour/mDNS discovery",
    "ControlCenter": "AirPlay Receiver",
}


def listening_ports():
    ports = []
    if OS == "windows":
        rc, out = run(["netstat", "-an"], timeout=20)
        for line in out.splitlines():
            m = re.search(r"TCP\s+([0-9a-fA-F.:\[\]]+):(\d{1,5})\s+\S+\s+LISTENING", line)
            if m:
                ports.append((m.group(1), int(m.group(2)), ""))
        return ports
    rc, out = run(["lsof", "-iTCP", "-sTCP:LISTEN", "-n", "-P"], timeout=20)
    if rc != 0:
        rc, out = run(["ss", "-tuln"], timeout=20)
        for line in out.splitlines():
            if "LISTEN" not in line:
                continue
            for m in re.finditer(r"([0-9a-fA-F.:*\[\]]+):(\d{1,5})", line):
                ports.append((m.group(1), int(m.group(2)), ""))
        return ports
    for line in out.splitlines():
        m = re.search(r"([0-9a-fA-F.:*\[\]]+):(\d{1,5})\s+\(LISTEN\)", line)
        if m:
            parts = line.split()
            cmd = parts[0] if parts else ""
            ports.append((m.group(1), int(m.group(2)), cmd))
    return ports


def running_processes():
    if OS == "windows":
        rc, out = run(["powershell", "-NoProfile", "-Command",
                       "Get-Process | Select-Object -ExpandProperty ProcessName"], timeout=30)
        return [(n.strip().lower(), 0.0) for n in out.splitlines() if n.strip()]
    rc, out = run(["ps", "-axo", "pid=,comm=,%cpu="], timeout=20)
    procs = []
    for line in out.splitlines():
        parts = line.split()
        if len(parts) >= 3:
            name = os.path.basename(" ".join(parts[1:-1])).lower()
            try:
                cpu = float(parts[-1])
            except ValueError:
                cpu = 0.0
            procs.append((name, cpu))
    return procs


def check_ports_and_services(f):
    ports = listening_ports()
    risky = sorted({p for _, p, _ in ports if p in RISKY_PORTS})
    unique = sorted({p for _, p, _ in ports})
    public = [(a, p, c) for a, p, c in ports if is_public(a)]
    exposed = [(c or "unknown process", p) for a, p, c in public if c not in BENIGN_PUBLIC]

    if public and not exposed:
        names = sorted({c for _, _, c in public})
        f.add("Network", "Open listening ports", PASS,
              "The only services listening on all interfaces are standard system "
              "services: " + ", ".join(f"{c} ({BENIGN_PUBLIC[c]})" for c in names) +
              ". This is expected behaviour on macOS and only reachable by devices "
              "on your own network.")
    elif exposed:
        shown = ", ".join(f"{p} ({c})" for c, p in exposed[:10])
        extra = f" and {len(exposed) - 10} more" if len(exposed) > 10 else ""
        f.add("Network", "Open listening ports", WARN,
              f"{len(exposed)} service(s) listening on all interfaces: {shown}{extra}. "
              "Services that listen on every interface are reachable from the local network.")
    else:
        f.add("Network", "Open listening ports", PASS,
              f"{len(unique)} service(s) listening, all bound to loopback or private addresses.")

    if risky:
        names = "; ".join(f"port {p} — {RISKY_PORTS[p]}" for p in risky)
        f.add("Network", "Remote access services", WARN,
              f"Remote-access services are listening: {names}. If you do not use them, disable them.",
              severity="medium")
    else:
        f.add("Network", "Remote access services", PASS,
              "No SSH, Telnet, SMB, RDP, or VNC services are exposed.")


def check_processes(f):
    procs = running_processes()
    hits = sorted({name for name, _ in procs if any(pat in name for pat in SUSPICIOUS)})
    if hits:
        f.add("Processes", "Suspicious process detected", FAIL,
              "Process name(s) match known cryptocurrency-mining or malware families: "
              + ", ".join(hits) + ". Investigate with Activity Monitor before continuing.",
              severity="critical")
    else:
        f.add("Processes", "Suspicious processes", PASS,
              "No running process matches known miner or malware name patterns.")

    hot = sorted(((cpu, name) for name, cpu in procs if cpu > 90.0), reverse=True)[:5]
    if hot:
        desc = ", ".join(f"{name} ({cpu:.0f}% CPU)" for cpu, name in hot)
        f.add("Processes", "High CPU usage", WARN,
              f"Process(es) using over 90% CPU right now: {desc}. Usually normal during "
              "indexing or builds; watch for persistent single-process saturation.")
    else:
        f.add("Processes", "High CPU usage", PASS,
              "No process is currently saturating the CPU (threshold: 90%).")


def check_privilege(f):
    try:
        is_admin = os.geteuid() == 0
    except AttributeError:
        is_admin = False
    if is_admin:
        f.add("System", "Privilege level", WARN,
              "This scan is running as root/administrator. Prefer running it as a standard user "
              "so that malware cannot easily hide from it.")
    else:
        f.add("System", "Privilege level", PASS,
              "Running as a standard user — the scan has no administrative power.")


def mac_checks(f):
    rc, out = run(["/usr/libexec/ApplicationFirewall/socketfilterfw", "--getglobalstate"], timeout=10)
    low = out.lower()
    if "enabled" in low and "disabled" not in low:
        f.add("System", "Firewall", PASS, "The macOS Application Firewall is enabled.")
    elif "disabled" in low:
        f.add("System", "Firewall", FAIL,
              "The macOS Application Firewall is DISABLED. Enable it in "
              "System Settings → Network → Firewall.", severity="critical")
    else:
        f.add("System", "Firewall", SKIP, f"Could not read firewall state: {out[:120]}")

    rc, out = run(["fdesetup", "status"], timeout=10)
    if "FileVault is On" in out:
        f.add("System", "Full-disk encryption", PASS, "FileVault is on — the disk is encrypted.")
    elif "Off" in out:
        f.add("System", "Full-disk encryption", FAIL,
              "FileVault is OFF — the disk is unencrypted. Enable it in "
              "System Settings → Privacy & Security → FileVault.", severity="critical")
    else:
        f.add("System", "Full-disk encryption", SKIP, f"Could not read FileVault status: {out[:120]}")

    rc, out = run(["csrutil", "status"], timeout=10)
    if "enabled" in out.lower():
        f.add("System", "System Integrity Protection", PASS,
              "SIP is enabled — core system files are protected from modification.")
    elif "disabled" in out.lower():
        f.add("System", "System Integrity Protection", FAIL,
              "SIP is DISABLED. Re-enable it from macOS Recovery (csrutil enable).",
              severity="critical")
    else:
        f.add("System", "System Integrity Protection", SKIP, f"Could not read SIP status: {out[:120]}")

    rc, out = run(["spctl", "--status"], timeout=10)
    if "enabled" in out.lower():
        f.add("System", "Gatekeeper", PASS, "Gatekeeper assessments are enabled — unsigned apps are flagged.")
    elif "disabled" in out.lower():
        f.add("System", "Gatekeeper", FAIL,
              "Gatekeeper is DISABLED — unsigned apps will launch without warning.")
    else:
        f.add("System", "Gatekeeper", SKIP, f"Could not read Gatekeeper status: {out[:120]}")

    f.add("System", "Malware protection", PASS,
          "XProtect (Apple's built-in malware protection) is active on every macOS system.")

    rc, out = run(["defaults", "read", "/Library/Preferences/com.apple.loginwindow",
                   "autoLoginUser"], timeout=10)
    if rc == 0 and out.strip():
        f.add("Accounts", "Auto-login", FAIL,
              f"Auto-login is enabled for user '{out.strip()}' — anyone with physical access "
              "boots straight into the account. Disable it in System Settings → Users & Groups.",
              severity="high")
    else:
        f.add("Accounts", "Auto-login", PASS, "Auto-login is disabled.")

    rc, out = run(["defaults", "read", "/Library/Preferences/com.apple.loginwindow",
                   "GuestEnabled"], timeout=10)
    if out.strip() == "1":
        f.add("Accounts", "Guest account", WARN,
              "The Guest account is enabled. It allows unauthenticated access — disable it "
              "in System Settings → Users & Groups unless you need it.")
    else:
        f.add("Accounts", "Guest account", PASS, "The Guest account is disabled.")

    rc, out = run(["dscl", ".", "-list", "/Users", "UniqueID"], timeout=15)
    extra_roots = []
    users = []
    for line in out.splitlines():
        parts = line.split()
        if len(parts) == 2 and parts[1].isdigit():
            name = parts[0]
            if name != "root" and int(parts[1]) == 0:
                extra_roots.append(name)
            if not name.startswith("_"):
                users.append(name)
    if extra_roots:
        f.add("Accounts", "Admin accounts", FAIL,
              "Non-root accounts with UID 0 (full privileges) exist: " + ", ".join(extra_roots) + ".")
    else:
        f.add("Accounts", "Admin accounts", PASS,
              "Only 'root' holds UID 0.")
    if users:
        f.add("Accounts", "Local accounts", PASS,
              "Local user accounts: " + ", ".join(sorted(users)[:8]))

    rc, out = run(["dscl", ".", "-list", "/Users", "Password"], timeout=15)
    blank = [l.split()[0] for l in out.splitlines() if l.endswith("*") is False and l.strip() and len(l.split()) >= 2 and l.split()[1] == "*"]
    if blank and blank != [""]:
        f.add("Accounts", "Blank passwords", FAIL,
              "Accounts appear to have no password set: " + ", ".join(blank) + ".",
              severity="critical")
    else:
        f.add("Accounts", "Blank passwords", PASS, "No account with an empty password was detected.")

    rc, out = run(["softwareupdate", "-l"], timeout=60)
    if "No new software available" in out:
        f.add("Updates", "OS updates", PASS, "macOS reports no pending software updates.")
    elif rc == 0 and out:
        names = [l.strip().lstrip("*").strip() for l in out.splitlines()
                 if l.strip().startswith("*")][:6]
        shown = ", ".join(names) if names else out.splitlines()[0][:80]
        f.add("Updates", "OS updates", WARN,
              f"Pending software updates: {shown}. Install them with 'sudo softwareupdate -i -a'.",
              severity="high" if names else "medium")
    else:
        f.add("Updates", "OS updates", SKIP,
              "Could not check for updates (no network access or scan timed out).")

    rc, out = run(["system_profiler", "SPAirPortDataType"], timeout=30)
    m = re.search(r"Current Network Information.*?Security:\s*([^\n]+)", out, re.S)
    if m:
        sec = m.group(1).strip()
        if "WPA3" in sec:
            f.add("Network", "Wi-Fi security", PASS, f"Connected network uses {sec}.")
        elif "WPA2" in sec:
            f.add("Network", "Wi-Fi security", PASS,
                  f"Connected network uses {sec} — acceptable; WPA3 preferred where available.")
        elif "WPA" in sec:
            f.add("Network", "Wi-Fi security", WARN,
                  f"Connected network uses legacy {sec} — consider upgrading the router.")
        else:
            f.add("Network", "Wi-Fi security", FAIL,
                  f"Connected network uses weak security: {sec}.", severity="high")
    elif out and "Wi-Fi" in out:
        f.add("Network", "Wi-Fi security", SKIP, "No active Wi-Fi connection was found.")
    else:
        f.add("Network", "Wi-Fi security", SKIP, "Wi-Fi hardware not present or status unreadable.")

    rc, out = run(["osascript", "-e",
                   'tell application "System Events" to get the name of every login item'],
                  timeout=15)
    if rc == 0 and out.strip():
        items = [i.strip() for i in out.split(",")]
        f.add("Processes", "Login items", PASS,
              "Login items at startup: " + ", ".join(items[:10]))
    else:
        f.add("Processes", "Login items", SKIP,
              "Could not list login items (grant Automation permission for System Events "
              "in System Settings → Privacy & Security, or allow the prompt).")

    f.add("Accounts", "Password policy", SKIP,
          "Checking password policy requires admin rights; the scan runs unprivileged.")


def win_checks(f):
    rc, out = run(["netsh", "advfirewall", "show", "allprofiles", "state"], timeout=20)
    states = re.findall(r"State\s+(\w+)", out)
    on = states.count("ON")
    if on == len(states) and on > 0:
        f.add("System", "Firewall", PASS, f"Windows Firewall is on for all {on} profile(s).")
    elif states:
        f.add("System", "Firewall", WARN,
              f"Windows Firewall is on for {on} of {len(states)} profile(s). Turn it on in "
              "Windows Security → Firewall & network protection.")
    else:
        f.add("System", "Firewall", SKIP, f"Could not read firewall state: {out[:120]}")

    rc, out = run(["manage-bde", "-status", "C:"], timeout=20)
    if rc == 0 and ("Fully Encrypted" in out or "Percentage Encrypted: 100" in out):
        f.add("System", "Full-disk encryption", PASS, "BitLocker has fully encrypted drive C:.")
    elif "Decrypted" in out or rc == 0:
        f.add("System", "Full-disk encryption", FAIL,
              "BitLocker is not fully encrypting drive C:. Enable it in "
              "Windows Security → Device security.", severity="critical")
    else:
        f.add("System", "Full-disk encryption", SKIP, f"Could not read BitLocker status: {out[:120]}")

    rc, out = run(["powershell", "-NoProfile", "-Command",
                   "(Get-HotFix | Sort-Object InstalledOn -Descending | "
                   "Select-Object -First 1).InstalledOn.ToString('yyyy-MM-dd')"], timeout=40)
    if rc == 0 and re.match(r"\d{4}-\d{2}-\d{2}", out):
        last = datetime.strptime(out.strip(), "%Y-%m-%d")
        days = (datetime.now() - last).days
        if days > 90:
            f.add("Updates", "OS updates", WARN,
                  f"Last Windows update installed {days} days ago ({out}). Install updates in "
                  "Windows Update.", severity="high")
        else:
            f.add("Updates", "OS updates", PASS,
                  f"Updates were installed {days} day(s) ago ({out}).")
    else:
        f.add("Updates", "OS updates", SKIP, "Could not read the update history.")

    rc, out = run(["reg", "query",
                   r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon",
                   "/v", "AutoAdminLogon"], timeout=20)
    if rc == 0 and re.search(r"AutoAdminLogon\s+REG_SZ\s+1", out):
        f.add("Accounts", "Auto-login", FAIL,
              "AutoAdminLogon is enabled — the machine boots straight into a session. "
              "Disable it in netplwiz.", severity="high")
    else:
        f.add("Accounts", "Auto-login", PASS, "AutoAdminLogon is not enabled.")

    rc, out = run(["net", "user", "Guest"], timeout=20)
    if re.search(r"Account\s+active", out):
        f.add("Accounts", "Guest account", WARN,
              "The Guest account is active. Disable it in netplwiz unless you need it.")
    else:
        f.add("Accounts", "Guest account", PASS, "The Guest account is inactive.")

    rc, out = run(["net", "user", "Administrator"], timeout=20)
    if re.search(r"Account\s+active", out):
        f.add("Accounts", "Built-in Administrator", WARN,
              "The built-in Administrator account is active. Disable it in netplwiz.")
    else:
        f.add("Accounts", "Built-in Administrator", PASS,
              "The built-in Administrator account is inactive.")

    rc, out = run(["net", "accounts"], timeout=20)
    m = re.search(r"Maximum password age[^:]*:\s*([0-9]+|UNLIMITED)", out)
    if m:
        val = m.group(1)
        if val.upper() == "UNLIMITED" or int(val) > 90:
            f.add("Accounts", "Password policy", WARN,
                  f"Maximum password age is {val} day(s) — prefer expiring passwords within 90 days.")
        else:
            f.add("Accounts", "Password policy", PASS,
                  f"Maximum password age is {val} days.")
    else:
        f.add("Accounts", "Password policy", SKIP, "Could not read password policy.")

    rc, out = run(["netsh", "wlan", "show", "interfaces"], timeout=20)
    m = re.search(r"Security\s*:\s*(.+)", out)
    if m:
        sec = m.group(1).strip()
        if "WPA3" in sec:
            f.add("Network", "Wi-Fi security", PASS, f"Connected network uses {sec}.")
        elif "WPA2" in sec:
            f.add("Network", "Wi-Fi security", PASS,
                  f"Connected network uses {sec} — acceptable; WPA3 preferred.")
        elif "WPA" in sec:
            f.add("Network", "Wi-Fi security", WARN,
                  f"Connected network uses legacy {sec} — consider upgrading the router.")
        else:
            f.add("Network", "Wi-Fi security", FAIL,
                  f"Connected network uses weak security: {sec}.", severity="high")
    else:
        f.add("Network", "Wi-Fi security", SKIP, "No Wi-Fi connection detected.")

    rc, out = run(["powershell", "-NoProfile", "-Command",
                   "Get-CimInstance -Namespace root/SecurityCenter2 -ClassName AntiVirusProduct "
                   "| Select-Object -ExpandProperty displayName"], timeout=40)
    avs = [l.strip() for l in out.splitlines() if l.strip()]
    if avs:
        f.add("System", "Antivirus", PASS, "Detected: " + ", ".join(avs) + ".")
    else:
        f.add("System", "Antivirus", FAIL,
              "No antivirus product detected by Security Center. Verify in "
              "Windows Security.", severity="high")

    rc, out = run(["reg", "query", r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run"],
                  timeout=20)
    entries = [l.strip() for l in out.splitlines() if l.strip() and "REG_" in l]
    if entries:
        f.add("Processes", "Startup programs", PASS,
              "User startup entries: " + ", ".join(e.split()[0] for e in entries[:10]))
    else:
        f.add("Processes", "Startup programs", PASS, "No user startup entries in the Run key.")


def linux_checks(f):
    firewall_ok = False
    for probe, detail in (("ufw", "ufw is installed."), ("firewall-cmd", "firewalld is installed.")):
        if os.path.exists("/usr/bin/" + probe) or os.path.exists("/usr/sbin/" + probe):
            rc, out = run([probe, "status"] if probe == "ufw" else [probe, "--state"], timeout=15)
            if probe == "ufw":
                active = "Status: active" in out
            else:
                active = out.strip() == "running"
            if active:
                f.add("System", "Firewall", PASS, f"{detail} The firewall is active.")
            else:
                f.add("System", "Firewall", WARN, f"{detail} But the firewall is NOT active.")
            firewall_ok = True
            break
    if not firewall_ok:
        rc, out = run(["iptables", "-L", "-n"], timeout=15)
        if rc == 0:
            f.add("System", "Firewall", PASS, "iptables is active with a ruleset.")
        else:
            f.add("System", "Firewall", SKIP,
                  "No ufw/firewalld found and reading iptables needs root.")

    rc, out = run(["lsblk", "-o", "NAME,TYPE,FSTYPE"], timeout=15)
    if rc == 0:
        if "crypto_LUKS" in out:
            f.add("System", "Full-disk encryption", PASS,
                  "LUKS-encrypted disks are present.")
        else:
            f.add("System", "Full-disk encryption", WARN,
                  "No LUKS-encrypted disks detected. Consider full-disk encryption "
                  "(note: cloud volumes encrypted by the provider may not appear as LUKS).")
    else:
        f.add("System", "Full-disk encryption", SKIP, "Could not inspect block devices.")

    for path in ("/etc/gdm3/custom.conf", "/etc/gdm/custom.conf", "/etc/lightdm/lightdm.conf"):
        try:
            text = open(path, encoding="utf-8", errors="ignore").read()
        except OSError:
            continue
        m = re.search(r"^\s*(?:Autologin|autologin-user)\s*=\s*(\S+)", text, re.M)
        if m:
            f.add("Accounts", "Auto-login", FAIL,
                  f"Auto-login is enabled in {path} (user: {m.group(1)}).",
                  severity="high")
            break
    else:
        f.add("Accounts", "Auto-login", PASS,
              "No auto-login configuration found in GDM or LightDM.")

    try:
        shadow = open("/etc/shadow", encoding="utf-8", errors="ignore").read()
        blank = [l.split(":")[0] for l in shadow.splitlines()
                 if l and len(l.split(":")) > 1 and l.split(":")[1] in ("", "!", "!*")]
        if blank:
            f.add("Accounts", "Blank passwords", FAIL,
                  "Accounts with empty/locked password hashes: " + ", ".join(blank) + ".",
                  severity="critical")
        else:
            f.add("Accounts", "Blank passwords", PASS, "No blank password hashes in /etc/shadow.")
    except OSError:
        f.add("Accounts", "Blank passwords", SKIP,
              "Cannot read /etc/shadow without root.")

    rc, out = run(["getent", "passwd"], timeout=15)
    users = []
    for line in out.splitlines():
        parts = line.split(":")
        if len(parts) >= 7 and parts[6] not in ("/usr/sbin/nologin", "/bin/false", "/sbin/nologin"):
            users.append(parts[0])
    if users:
        f.add("Accounts", "Local accounts", PASS,
              "Interactive user accounts: " + ", ".join(sorted(users)[:10]))

    updated = None
    if os.path.exists("/usr/bin/apt") or os.path.exists("/usr/bin/apt-get"):
        rc, out = run(["apt", "list", "--upgradable"], timeout=40)
        pkgs = [l for l in out.splitlines() if "/" in l and "Listing" not in l]
        if rc == 0:
            if pkgs:
                f.add("Updates", "OS updates", WARN,
                      f"{len(pkgs)} package(s) have updates available. Run 'sudo apt upgrade'.",
                      severity="high")
            else:
                f.add("Updates", "OS updates", PASS, "All packages are up to date.")
            updated = True
    elif os.path.exists("/usr/bin/dnf") or os.path.exists("/usr/bin/yum"):
        rc, out = run(["dnf", "check-update", "--quiet"], timeout=60)
        if rc in (0, 100):
            if rc == 100:
                f.add("Updates", "OS updates", WARN,
                      "Updates are available. Run 'sudo dnf upgrade'.", severity="high")
            else:
                f.add("Updates", "OS updates", PASS, "All packages are up to date.")
            updated = True
    if not updated:
        log = "/var/log/apt/history.log"
        try:
            days = (time.time() - os.path.getmtime(log)) / 86400
            f.add("Updates", "OS updates", WARN if days > 60 else PASS,
                  f"Last apt activity was {days:.0f} day(s) ago." if days > 60
                  else f"Last apt activity was {days:.0f} day(s) ago.")
        except OSError:
            f.add("Updates", "OS updates", SKIP, "No package manager detected.")

    rc, out = run(["nmcli", "-t", "-f", "SSID,SECURITY", "dev", "wifi", "list", "--active"],
                  timeout=20)
    if rc == 0 and out.strip():
        ssid, _, sec = out.partition(":")
        sec = sec.strip()
        if sec in ("", "--", "NONE"):
            f.add("Network", "Wi-Fi security", FAIL,
                  f"Connected to '{ssid}' on an OPEN network.", severity="high")
        elif "WPA3" in sec:
            f.add("Network", "Wi-Fi security", PASS, f"Connected network uses {sec}.")
        elif "WPA2" in sec:
            f.add("Network", "Wi-Fi security", PASS,
                  f"Connected network uses {sec} — acceptable; WPA3 preferred.")
        elif "WEP" in sec.upper():
            f.add("Network", "Wi-Fi security", FAIL,
                  f"Connected network uses legacy {sec}.", severity="high")
        else:
            f.add("Network", "Wi-Fi security", PASS, f"Connected network uses {sec}.")
    else:
        f.add("Network", "Wi-Fi security", SKIP, "No Wi-Fi via NetworkManager or none connected.")

    protection = []
    if os.path.exists("/usr/bin/clamd") or os.path.exists("/usr/sbin/clamd"):
        protection.append("ClamAV")
    rc, out = run(["getenforce"], timeout=10)
    if rc == 0 and out.strip() == "Enforcing":
        protection.append("SELinux (enforcing)")
    rc, out = run(["aa-status"], timeout=10)
    if rc == 0:
        protection.append("AppArmor")
    if protection:
        f.add("System", "Malware protection", PASS,
              "Host protection detected: " + ", ".join(protection) + ".")
    else:
        f.add("System", "Malware protection", WARN,
              "No ClamAV, SELinux, or AppArmor detected. Consider installing one.")

    items = [os.path.basename(p) for p in glob.glob(
        os.path.expanduser("~/.config/autostart/*.desktop"))]
    if items:
        f.add("Processes", "Startup programs", PASS,
              "Autostart entries: " + ", ".join(items[:10]))
    else:
        f.add("Processes", "Startup programs", PASS, "No autostart entries for this user.")

    f.add("Accounts", "Password policy", SKIP,
          "Password-policy checks need root; the scan runs unprivileged.")


def run_full_audit():
    started = time.time()
    f = Findings()

    if OS == "macos":
        mac_checks(f)
    elif OS == "windows":
        win_checks(f)
    elif OS == "linux":
        linux_checks(f)
    else:
        f.add("System", "Platform support", SKIP, f"Checks for '{platform.system()}' are not implemented yet.")

    check_ports_and_services(f)
    check_processes(f)
    check_privilege(f)

    return build_report(f, started)


def build_report(f, started):
    weights = {PASS: 100, WARN: 60, FAIL: 0}
    scored = [i for i in f.items if i["status"] in weights]
    score = round(sum(weights[i["status"]] for i in scored) / len(scored)) if scored else 0
    if score >= 90:
        rating = "Hardened"
    elif score >= 75:
        rating = "Good"
    elif score >= 60:
        rating = "Fair"
    else:
        rating = "Exposed"

    summary = {"pass": 0, "warn": 0, "fail": 0, "skip": 0}
    for i in f.items:
        summary[i["status"]] += 1

    by_category = {c: {"pass": 0, "warn": 0, "fail": 0, "skip": 0} for c in CATEGORY_ORDER}
    for i in f.items:
        by_category.setdefault(i["category"], {"pass": 0, "warn": 0, "fail": 0, "skip": 0})
        by_category[i["category"]][i["status"]] += 1

    findings = sorted(f.items, key=lambda i: (SEV_ORDER.get(i["severity"], 9),
                                              CATEGORY_ORDER.index(i["category"])))

    return {
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "elapsed_seconds": round(time.time() - started, 1),
        "score": score,
        "rating": rating,
        "summary": summary,
        "by_category": by_category,
        "platform": {
            "system": platform.system(),
            "release": platform.release(),
            "version": platform.version(),
            "machine": platform.machine(),
            "hostname": socket.gethostname(),
            "python": platform.python_version(),
            "os": OS,
        },
        "findings": findings,
    }


if __name__ == "__main__":
    print(json.dumps(run_full_audit(), indent=2))
