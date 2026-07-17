"""
network_interface.py — Live network interface detection for Cyber Sentinel XDR.

Provides detect_active_interface(), a never-cached function that returns the
adapter currently carrying this host's LAN traffic, its IPv4 address, and (on
Windows) the Npcap/WinPcap device GUID path needed by Suricata's -i flag.

Callers should invoke this fresh on every /start-monitoring (for Suricata) and
inside each isolate_host SOAR call (for netsh) so NIC changes and
Wi-Fi <-> Ethernet switches are picked up without a backend restart.

No circular imports: this module does NOT import backend.py or config.py.
"""

import logging
import socket
import subprocess
import sys
from typing import Optional

logger = logging.getLogger(__name__)

# Last-known-good Npcap GUID for the Intel I219-LM Ethernet adapter on the
# reference deployment machine.  Used as a fallback ONLY when live GUID
# resolution fails (PowerShell unavailable, adapter not found, timeout, etc.).
FALLBACK_CAPTURE_GUID_PATH = r"\Device\NPF_{4D36FB8C-D175-4A23-9F74-28578AA4D1C5}"

# Loopback interface names to always skip (lowercase comparison)
_LOOPBACK_NAMES = frozenset({"lo", "loopback"})

# Windows-only: suppress console window on subprocess calls
_NO_WIN = getattr(subprocess, "CREATE_NO_WINDOW", 0)


def _probe_local_ip() -> str:
    """UDP-probe to determine primary LAN IP without sending real traffic."""
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]
        s.close()
        return ip
    except Exception:
        return "127.0.0.1"


def _resolve_guid_via_powershell(friendly_name: str) -> Optional[str]:
    """
    Ask Windows for the Npcap/WinPcap device GUID of a named adapter.

    Runs: (Get-NetAdapter -Name '<friendly_name>' -ErrorAction Stop).InterfaceGuid

    Returns the full "\\Device\\NPF_{GUID}" string on success, None on any
    failure (PowerShell missing, adapter not found, timeout, non-Windows).
    """
    if sys.platform != "win32":
        return None
    try:
        result = subprocess.run(
            [
                "powershell.exe",
                "-NonInteractive",
                "-NoProfile",
                "-Command",
                f"(Get-NetAdapter -Name '{friendly_name}' -ErrorAction Stop).InterfaceGuid",
            ],
            capture_output=True,
            text=True,
            timeout=10,
            creationflags=_NO_WIN,
        )
        raw = result.stdout.strip()
        if not raw:
            logger.debug(
                "[iface] PowerShell GUID query for %r returned empty output (stderr: %s)",
                friendly_name,
                result.stderr.strip()[:200],
            )
            return None
        # PowerShell returns the GUID surrounded by braces, e.g. {4D36FB8C-...}
        guid = raw.strip("{}")
        capture_path = rf"\Device\NPF_{{{guid}}}"
        logger.debug("[iface] Resolved GUID for %r -> %s", friendly_name, capture_path)
        return capture_path
    except subprocess.TimeoutExpired:
        logger.warning(
            "[iface] PowerShell GUID query timed out for adapter %r", friendly_name
        )
        return None
    except Exception as exc:
        logger.warning(
            "[iface] PowerShell GUID query failed for %r: %s", friendly_name, exc
        )
        return None


def _priority_fallback_name() -> str:
    """
    Return the best-guess active adapter name when IP-match is unavailable.

    Uses the same priority order as endpoint_agent/identity.py so behaviour
    is consistent across the project:
      1. Any UP non-loopback adapter whose name contains "Ethernet"
      2. Any UP non-loopback adapter whose name contains "Wi-Fi" or "wifi"
      3. Any UP non-loopback adapter whose name contains "Wireless"
      4. First UP non-loopback adapter alphabetically
      5. Hard fallback: "Ethernet"
    """
    try:
        import psutil

        stats = psutil.net_if_stats()
    except Exception as exc:
        logger.warning(
            "[iface] net_if_stats() failed: %s — hard-falling back to 'Ethernet'", exc
        )
        return "Ethernet"

    candidates = [
        name
        for name, st in stats.items()
        if st.isup
        and name.lower() not in _LOOPBACK_NAMES
        and not name.lower().startswith("loopback")
    ]

    if not candidates:
        return "Ethernet"

    for name in candidates:
        if "ethernet" in name.lower():
            return name
    for name in candidates:
        if "wi-fi" in name.lower() or "wifi" in name.lower():
            return name
    for name in candidates:
        if "wireless" in name.lower():
            return name
    return sorted(candidates)[0]


def detect_active_interface(local_ip: Optional[str] = None) -> dict:
    """
    Return the network adapter currently carrying this host's LAN traffic.

    Never cached — callers should invoke fresh whenever they need the current
    interface so a live Wi-Fi <-> Ethernet switch or NIC change is picked up
    without a backend restart.

    Parameters
    ----------
    local_ip : str | None
        The host's primary LAN IP.  If omitted (or None / "127.0.0.1"), a UDP
        probe to 8.8.8.8:80 is performed internally.  Pass backend.py's
        already-computed _local_ip to avoid a duplicate probe.

    Returns
    -------
    dict with keys:
        friendly_name     str        OS adapter name, e.g. "Ethernet", "Wi-Fi 2"
        ip                str        Matched IPv4 address (or probed/supplied value)
        capture_guid_path str|None   Npcap "\\Device\\NPF_{GUID}" string for
                                     Suricata -i flag; None on non-Windows or when
                                     the PowerShell GUID lookup fails.

    The function never raises — all errors are logged and graceful defaults
    are returned instead.
    """
    # Ensure we have a usable LAN IP to match against
    if not local_ip or local_ip == "127.0.0.1":
        local_ip = _probe_local_ip()

    friendly_name: Optional[str] = None

    # -----------------------------------------------------------------------
    # Primary method: find the adapter whose IPv4 address equals local_ip.
    # This is the only fully reliable way to know which adapter is actually
    # carrying traffic right now — being administratively UP is insufficient
    # (e.g. Ethernet enabled but cable unplugged stays UP on many drivers;
    # VMware/Hyper-V/VPN virtual adapters are also UP without carrying traffic).
    # -----------------------------------------------------------------------
    try:
        import psutil

        addrs = psutil.net_if_addrs()
        stats = psutil.net_if_stats()

        for name, addr_list in addrs.items():
            if name.lower() in _LOOPBACK_NAMES or name.lower().startswith("loopback"):
                continue
            st = stats.get(name)
            if st is not None and not st.isup:
                continue  # skip administratively-down adapters
            for addr in addr_list:
                if addr.family == socket.AF_INET and addr.address == local_ip:
                    friendly_name = name
                    logger.debug(
                        "[iface] Matched adapter %r via IP ownership (%s)",
                        name,
                        local_ip,
                    )
                    break
            if friendly_name:
                break

    except Exception as exc:
        logger.warning(
            "[iface] IP-match scan failed: %s — will try priority fallback", exc
        )

    # -----------------------------------------------------------------------
    # Fallback: no adapter owned the IP (edge case — VPN/tunnel/DHCP flux).
    # Use the same priority heuristic as endpoint_agent/identity.py.
    # -----------------------------------------------------------------------
    if friendly_name is None:
        friendly_name = _priority_fallback_name()
        logger.debug(
            "[iface] IP-match found nothing for %s — priority fallback chose %r",
            local_ip,
            friendly_name,
        )

    # -----------------------------------------------------------------------
    # Resolve the Npcap/WinPcap device GUID (Windows only).
    # Required for Suricata -i flag; NOT needed for netsh SOAR actions which
    # accept friendly names directly.
    # -----------------------------------------------------------------------
    capture_guid_path: Optional[str] = None
    if sys.platform == "win32":
        capture_guid_path = _resolve_guid_via_powershell(friendly_name)
        if capture_guid_path is None:
            logger.warning(
                "[iface] GUID resolution failed for %r — Suricata capture will use "
                "the fallback GUID (%s). Verify that Npcap is installed and that "
                "Get-NetAdapter recognises the adapter name.",
                friendly_name,
                FALLBACK_CAPTURE_GUID_PATH,
            )

    return {
        "friendly_name": friendly_name,
        "ip": local_ip,
        "capture_guid_path": capture_guid_path,
    }
