"""
Read a monomi --json results file and pull out its CVEs, keeping where each
one was found (IP + hostnames). MONOMI is Nullx33's recon tool; its --ports
option looks up open ports and CVEs per IP in Shodan InternetDB.
"""

import json


def load(path: str) -> tuple[str, list[str], dict[str, list[dict]]]:
    """Return (target, cve_ids, found_on).

    found_on maps each CVE to where MONOMI saw it:
    {'CVE-2023-44487': [{'ip': '34.246.45.89', 'hosts': ['app.example.com']}], ...}
    Since v0.14.0 each entry also carries the server's version_confidence
    (MONOMI v1.36+: confirmed / distro_build / unverifiable, with why) when
    the scan has one, for the RCE lead tiers (leads.py).
    CDN edge IPs are skipped: their CVEs belong to the CDN, not the target.
    So are IPs MONOMI labels "not_own" (v1.23.1): someone else's server, such
    as third-party hosting or a shared front door, whose CVEs belong to that
    service. A scan from before MONOMI v1.23.1 has no such label, so only its
    CDN edges are skipped.
    """
    try:
        with open(path, encoding="utf-8") as f:
            data = json.load(f)
    except OSError as e:
        raise ValueError(f"Couldn't read {path}: {e.strerror}")
    except json.JSONDecodeError:
        raise ValueError(f"{path} isn't valid JSON (expected a monomi --json file)")

    exposure = data.get("exposure") if isinstance(data, dict) else None
    if not exposure:
        raise ValueError(f"{path} has no port/CVE data. Run MONOMI with --ports --json to create one.")

    found_on = {}
    for ip, d in exposure.get("ips", {}).items():
        if d.get("shared_edge") or d.get("not_own"):
            continue
        for cve in d.get("vulns", []):
            entry = {"ip": ip, "hosts": d.get("hosts", [])}
            if isinstance(d.get("version_confidence"), dict):      # MONOMI v1.36+
                entry["version_confidence"] = d["version_confidence"]
            if isinstance(d.get("host_mismatch"), dict):           # MONOMI v1.36.2+
                entry["host_mismatch"] = d["host_mismatch"]
            found_on.setdefault(cve.upper(), []).append(entry)
    return data.get("target", "unknown target"), list(found_on), found_on
