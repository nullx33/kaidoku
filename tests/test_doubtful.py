"""v0.14.1: follow-ups from the Corporate Tools run.

- A CVE whose only "confirmed" server is one MONOMI v1.36.2 flagged with
  host_mismatch (Odoo and Django in Shodan's data for a host named like a
  Kafka broker) is "doubtful": the record is likely old, so it never makes an
  RCE lead, and the run says so.
- Distro-build CVEs get no progress line of their own (214 lines scrolled the
  table away on that run), unless --all.
- The Tier column says "other" instead of "-".
"""

import json
from types import SimpleNamespace

from kaidoku import cli, leads, monomi_import, ui
from kaidoku.sources import nvd

CONF = {"level": "confirmed", "why": "a versioned product (cpe:/a:odoo:odoo:13.0) and no distro build marker"}
DISTRO = {"level": "distro_build", "why": "RHEL 8 versions", "distro": "Red Hat Enterprise Linux 8 (or a rebuild)"}
STALE = {"role": "message broker", "software": ["Django", "Odoo"],
         "why": "named like a message broker (core-kafka-broker-payments-0.corp.test), but Shodan shows web app "
                "software (Django, Odoo): its record for this IP may be old"}
RCE = {"rce": True, "why": "CWE-94"}


def kafka(**extra):
    return {"ip": "3.135.160.45", "hosts": ["core-kafka-broker-payments-0.corp.test"],
            "version_confidence": CONF, **extra}


def ats():
    return {"ip": "18.188.202.130", "hosts": ["ats-api.corp.test"], "version_confidence": DISTRO}


# --- doubtful -----------------------------------------------------------------

def test_a_mismatched_server_makes_the_version_doubtful():
    got = leads.version_of([kafka(host_mismatch=STALE)])
    assert got["level"] == "doubtful" and got["why"].startswith("named like a message broker")


def test_seen_on_a_distro_build_and_a_doubtful_server_is_doubtful_not_hidden():
    # The Python CVEs on that run: ats-api (RHEL 8) and the kafka IP
    assert leads.version_of([ats(), kafka(host_mismatch=STALE)])["level"] == "doubtful"


def test_one_trustworthy_server_still_wins():
    other = {"ip": "1.2.3.4", "hosts": ["www.corp.test"], "version_confidence": CONF}
    assert leads.version_of([kafka(host_mismatch=STALE), other])["level"] == "confirmed"
    assert leads.version_of([kafka()])["level"] == "confirmed"                   # no mismatch, no doubt


def test_a_doubtful_rce_with_public_code_is_only_watch():
    got = leads.tier(RCE, {"exploit": "public"}, {"level": "doubtful"}, {"probability": 0.9})
    assert got["tier"] == "rce_watch"
    assert "may not be on this server" in got["why"]
    # and without the doubt it would have been a lead
    assert leads.tier(RCE, {"exploit": "public"}, CONF, None)["tier"] == "rce_lead"


def test_monomi_import_carries_the_mismatch(tmp_path):
    scan = {"target": "corp.test", "exposure": {"ips": {
        "3.135.160.45": {"vulns": ["CVE-2020-29396"], "hosts": ["core-kafka-broker-payments-0.corp.test"],
                         "version_confidence": CONF, "host_mismatch": STALE}}}}
    p = tmp_path / "scan.json"
    p.write_text(json.dumps(scan))
    _, _, found = monomi_import.load(str(p))
    assert found["CVE-2020-29396"][0]["host_mismatch"]["role"] == "message broker"


# --- the terminal ---------------------------------------------------------------

def run_lookup(monkeypatch, capsys, found_on, show_all=False):
    record = {"id": "CVE-2099-0001", "cwes": ["CWE-22"], "description": "", "cvss": {"score": 7.5},
              "affected": [], "status": "Analyzed"}
    monkeypatch.setattr(nvd, "collect", lambda cve: dict(record))
    args = SimpleNamespace(all=show_all, exclusions_list=None, ai=False, context=None)
    result = cli.lookup("CVE-2099-0001", None, {}, None, args, show_card=False, found_on=found_on)
    return result, capsys.readouterr().out


def test_distro_build_cves_get_no_progress_line(monkeypatch, capsys):
    result, out = run_lookup(monkeypatch, capsys, [ats()])
    assert result["tier"]["tier"] == "distro_build" and "CVE-2099-0001" not in out
    result, out = run_lookup(monkeypatch, capsys, [ats()], show_all=True)
    assert "CVE-2099-0001" in out and "distro build" in out


def test_other_cves_get_a_line_without_a_label(monkeypatch, capsys):
    result, out = run_lookup(monkeypatch, capsys, [kafka()])
    assert result["tier"]["label"] == "other"
    assert "CVE-2099-0001" in out and "other" not in out


def row(cve_id, tier_name):
    return {"cve": {"id": cve_id, "cvss": {"score": 5.0}}, "epss": None,
            "verdict": {"level": "medium", "label": "SCHEDULE"},
            "tier": {"tier": tier_name, "label": leads.LABELS[tier_name]}, "found_on": []}


def test_the_tier_column_says_other(capsys):
    ui.summary_table([row("CVE-2099-0001", "rce_watch"), row("CVE-2099-0002", "other")], [])
    line = next(x for x in capsys.readouterr().out.splitlines() if "CVE-2099-0002" in x)
    assert " other " in line


def test_no_tier_column_when_every_cve_is_other(capsys):
    ui.summary_table([row("CVE-2099-0001", "other")], [])
    out = capsys.readouterr().out
    assert "Tier" not in out and " other " not in out
