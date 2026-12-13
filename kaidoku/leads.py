"""
RCE leads (v0.14.0): which CVEs are worth testing by hand, set by code.

Three facts per CVE, each from public data or a MONOMI scan:

  rce       is it remote code execution? (rce_flag below)
  exploit   is there exploit code? (sources/exploits.py: active, public, none, unknown)
  version   does the server's version really match? (MONOMI v1.36's
            version_confidence: confirmed, distro_build, unverifiable; or
            not_checked when the CVE didn't come from a MONOMI scan; doubtful
            (v0.14.1) when the confirmed server's software doesn't fit its
            name, MONOMI v1.36.2's host_mismatch: a likely stale record)

and one tier from them (doc "RCE leads: passive upgrade design", decided 2026-12-12):

  rce_lead      rce, exploit active or public, version confirmed (or not checked).
                Also promoted: rce, no exploit known, EPSS 0.10 or more, version
                confirmed (or not checked): "promoted on EPSS"
  rce_watch     rce, but no exploit known, or a version that can't be confirmed
  other         everything else, ranked as before (KEV, EPSS, CVSS)
  distro_build  every server it was seen on is a distro build: the version is
                usually backported (fixed). Shown in a collapsed group, never a lead

A tier is a label for what to test by hand first, never a verdict: an RCE lead
says "worth testing by hand", never "vulnerable".
"""

import re

RCE_CWES = {"CWE-78": "OS command injection", "CWE-77": "command injection", "CWE-94": "code injection",
            "CWE-95": "eval injection", "CWE-502": "deserialization of untrusted data",
            "CWE-1336": "template injection", "CWE-917": "expression language injection",
            "CWE-434": "dangerous file upload"}
RCE_WORDS = re.compile(r"\b(remote|arbitrary|execute)\b[^.]{0,60}\b(code|command)s?\b[^.]{0,40}\bexecut|"
                       r"\bremote code execution\b|\bexecute arbitrary (code|commands)\b|\bRCE\b", re.I)
EPSS_PROMOTE = 0.10
TIER_ORDER = {"rce_lead": 0, "rce_watch": 1, "other": 2, "distro_build": 3}
LABELS = {"rce_lead": "RCE LEAD", "rce_watch": "RCE watch", "other": "other", "distro_build": "distro build"}


def rce_flag(record: dict) -> dict:
    """{"rce": bool, "why": str, "total_impact": bool}. total_impact (AV:N with
    C, I and A all High) never sets the flag on its own: it only orders flagged
    CVEs."""
    vector = ((record.get("cvss") or {}).get("vector") or "").upper()
    total = "AV:N" in vector and all(f"{k}:H" in vector for k in ("C", "I", "A"))
    for cwe in record.get("cwes") or []:
        if cwe in RCE_CWES:
            return {"rce": True, "why": f"{cwe} ({RCE_CWES[cwe]})", "total_impact": total}
    if RCE_WORDS.search(record.get("description") or ""):
        return {"rce": True, "why": "the description names remote code or command execution", "total_impact": total}
    return {"rce": False, "why": "", "total_impact": total}


def _doubted(level: dict, mismatch: dict | None) -> dict:
    """v0.14.1: a confirmed server whose Shodan software doesn't fit its name
    (MONOMI v1.36.2 host_mismatch: a web app on a Kafka broker) is doubtful:
    the record is likely old, so its version may not be this server's."""
    if level.get("level") == "confirmed" and isinstance(mismatch, dict) and mismatch.get("why"):
        return {"level": "doubtful", "why": mismatch["why"], "distro": None}
    return level


def version_of(found_on: list | None) -> dict:
    """{"level", "why"} for a CVE, from the servers MONOMI saw it on. The best
    server decides: one confirmed server makes it confirmed; it's distro_build
    only when every server is. No MONOMI data: not_checked."""
    levels = [_doubted((f or {}).get("version_confidence") or {}, (f or {}).get("host_mismatch"))
              for f in found_on or []]
    known = [lv for lv in levels if lv.get("level")]
    if not found_on:
        return {"level": "not_checked", "why": "not from a MONOMI scan, so the server's version wasn't checked"}
    if not known:
        return {"level": "unverifiable", "why": "the MONOMI scan has no version_confidence (MONOMI before v1.36)"}
    for want in ("confirmed", "unverifiable", "doubtful", "distro_build"):
        hit = next((lv for lv in known if lv["level"] == want), None)
        if hit and (want != "distro_build" or all(lv["level"] == "distro_build" for lv in known)):
            return {"level": want, "why": hit.get("why") or "", "distro": hit.get("distro")}
    return {"level": "unverifiable", "why": ""}


def tier(rce: dict, exploit: dict, version: dict, epss: dict | None) -> dict:
    """{"tier", "label", "why"}: the rules in the module notes, in one place."""
    v, e = version.get("level"), exploit.get("exploit")
    prob = (epss or {}).get("probability") or 0
    ok_version = v in ("confirmed", "not_checked")
    version_words = "version not checked (not from a MONOMI scan)" if v == "not_checked" else "version matches"
    if v == "distro_build":
        return {"tier": "distro_build", "label": LABELS["distro_build"],
                "why": f"seen only on distro builds ({version.get('distro') or 'backported'}): the version is "
                       "usually backported, so it's likely already fixed"}
    if not rce.get("rce"):
        return {"tier": "other", "label": LABELS["other"], "why": ""}
    if e in ("active", "public") and ok_version:
        how = "exploited in the wild" if e == "active" else "exploit code is public"
        return {"tier": "rce_lead", "label": LABELS["rce_lead"],
                "why": f"RCE lead: {how}, {version_words}. Worth testing by hand."}
    if e == "none" and ok_version and prob >= EPSS_PROMOTE:
        return {"tier": "rce_lead", "label": LABELS["rce_lead"],
                "why": f"RCE lead (promoted on EPSS {prob:.0%}): no exploit code known yet, but EPSS is "
                       f"{EPSS_PROMOTE:.0%} or more, {version_words}. Worth testing by hand."}
    if v == "doubtful":
        reason = "the software may not be on this server (Shodan's record for it looks old)"
    elif not ok_version:
        reason = "the server's version can't be confirmed"
    elif e == "unknown":
        reason = "exploit status unknown (a source couldn't be read)"
    else:
        reason = "no exploit code known"
    return {"tier": "rce_watch", "label": LABELS["rce_watch"], "why": f"RCE CVE, not yet a strong lead: {reason}"}


def apply(result: dict, exploit: dict) -> dict:
    """Add rce, exploit, version and tier to one lookup result, and return it."""
    rce = rce_flag(result["cve"])
    version = version_of(result.get("found_on"))
    result.update({"rce": rce, "exploit": exploit, "version_confidence": version,
                   "tier": tier(rce, exploit, version, result.get("epss"))})
    return result


def assess(result: dict, indexes: dict, statuses: dict, get=None) -> dict:
    """The whole step for one lookup result: exploit maturity (Vulnrichment
    asked only when it could change the answer: not for a CVE already in KEV,
    nor one seen only on distro builds), then rce, version and tier."""
    from kaidoku.sources import exploits
    record = result["cve"]
    skip = record.get("kev") or version_of(result.get("found_on")).get("level") == "distro_build"
    vr = (None, True) if skip else exploits.vulnrichment(record.get("id") or "", get=get)
    return apply(result, exploits.maturity(record.get("id") or "", record.get("kev"), indexes, statuses, vr))


def index_lines(statuses: dict) -> list:
    """One line per exploit index that wasn't fresh, for the terminal and API
    warnings: what was used instead, or that it couldn't be read."""
    from kaidoku.sources import exploits
    out = []
    for name, st in statuses.items():
        label = exploits.INDEXES[name]["label"]
        if st == "stale":
            out.append(f"Couldn't refresh the {label} index, so using the last saved copy")
        elif str(st).startswith("unavailable"):
            out.append(f"{label} index {st}: CVEs it would have matched show as 'exploit status unknown'")
    return out
