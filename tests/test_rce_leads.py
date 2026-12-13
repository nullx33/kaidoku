"""v0.14.0: RCE leads. KAIDOKU flags remote code execution, reads exploit
metadata (CISA KEV and Vulnrichment, Metasploit, nuclei, Exploit-DB) and MONOMI
v1.36's version_confidence, and sets one tier per CVE: RCE lead, RCE watch,
other, distro build. Feed parsers run on small saved samples, never the live
feeds; nothing here reaches the network."""

import json
import os

import pytest
import requests

from kaidoku import api, leads, monomi_import, triage, ui
from kaidoku.sources import epss, exploits, kev, nvd
from kaidoku.sources.exploits import load_index as REAL_LOAD_INDEX
from kaidoku.sources.exploits import vulnrichment as REAL_VULNRICHMENT   # conftest stubs it per test

FIX = os.path.join(os.path.dirname(__file__), "fixtures", "exploits")
LOG4J, APACHE = "CVE-2021-44228", "CVE-2021-41773"


def fixture(name):
    with open(os.path.join(FIX, name), encoding="utf-8") as f:
        return f.read()


class Reply:
    def __init__(self, text="", status=200):
        self.text, self.status_code = text, status

    def raise_for_status(self):
        if self.status_code >= 400:
            raise requests.HTTPError(f"HTTP {self.status_code}")

    def json(self):
        return json.loads(self.text)


# --- parsing the feeds (saved real samples) -----------------------------------

def test_metasploit_counts_exploit_modules_only():
    idx = exploits.parse_metasploit(fixture("msf_sample.json"))
    assert any("log4shell" in m for m in idx[LOG4J]) and all(m.startswith("exploit/") for m in idx[LOG4J])
    assert "CVE-2007-4387" not in idx               # only an auxiliary module references it: not exploit code


def test_nuclei_templates_by_cve():
    idx = exploits.parse_nuclei(fixture("nuclei_sample.json") + "\nnot json\n")
    assert LOG4J in idx and APACHE in idx and idx["CVE-2000-0114"] == ["http/cves/2000/CVE-2000-0114.yaml"]


def test_exploitdb_codes_column_with_several_cves():
    idx = exploits.parse_exploitdb(fixture("exploitdb_sample.csv"))
    assert idx[APACHE] == ["50383"] and idx[LOG4J] == ["50592"] and idx["CVE-2021-45046"] == ["50592"]
    assert not any(k.startswith("OSVDB") for k in idx)


def test_an_exploitdb_index_in_another_format_is_refused_not_misread():
    with pytest.raises(ValueError, match="unexpected Exploit-DB index format"):
        exploits.parse_exploitdb("number,title\n1,something\n")


def test_vulnrichment_ssvc_exploitation():
    assert exploits.parse_vulnrichment(json.loads(fixture("vulnrichment_CVE-2021-44228.json"))) == "active"
    assert exploits.parse_vulnrichment({}) is None


# --- caching and failures --------------------------------------------------------

def test_an_index_is_downloaded_then_read_from_the_cache():
    calls = []

    def get(url, **kw):
        calls.append(url)
        return Reply(fixture("nuclei_sample.json"))
    idx, st = REAL_LOAD_INDEX("nuclei", get)
    assert st == "download" and LOG4J in idx
    idx, st = REAL_LOAD_INDEX("nuclei", get)
    assert st == "cache" and len(calls) == 1


def test_a_failed_refresh_uses_the_old_copy_and_says_stale():
    REAL_LOAD_INDEX("nuclei", lambda url, **kw: Reply(fixture("nuclei_sample.json")))
    old = os.path.getmtime(exploits._path("nuclei")) - 8 * exploits.DAY
    os.utime(exploits._path("nuclei"), (old, old))
    idx, st = REAL_LOAD_INDEX("nuclei", lambda url, **kw: Reply("", 503))
    assert st == "stale" and LOG4J in idx
    assert leads.index_lines({"nuclei": "stale"}) == ["Couldn't refresh the nuclei template index, so using "
                                                      "the last saved copy"]


def test_no_copy_and_no_network_is_unavailable_never_empty():
    def down(url, **kw):
        raise requests.ConnectionError("no route")
    idx, st = REAL_LOAD_INDEX("metasploit", down)
    assert idx is None and st.startswith("unavailable")


def test_vulnrichment_404_is_known_none_and_a_network_error_is_unknown():
    assert REAL_VULNRICHMENT("CVE-2026-0001", get=lambda url, **kw: Reply("", 404)) == (None, True)

    def down(url, **kw):
        raise requests.ConnectionError("x")
    assert REAL_VULNRICHMENT("CVE-2026-0002", get=down) == (None, False)
    urls = []
    record = fixture("vulnrichment_CVE-2021-44228.json")
    REAL_VULNRICHMENT(LOG4J, get=lambda url, **kw: urls.append(url) or Reply(record))
    assert urls == ["https://raw.githubusercontent.com/cisagov/vulnrichment/develop/2021/44xxx/CVE-2021-44228.json"]
    assert REAL_VULNRICHMENT(LOG4J, get=lambda url, **kw: pytest.fail("not cached")) == ("active", True)


# --- exploit maturity ------------------------------------------------------------

FRESH = {n: "cache" for n in exploits.INDEXES}


def test_kev_or_vulnrichment_active_wins():
    got = exploits.maturity(LOG4J, {"date_added": "2021-12-10"}, {}, FRESH)
    assert got["exploit"] == "active" and got["sources"][0]["source"] == "CISA KEV"
    assert exploits.maturity(LOG4J, None, {}, FRESH, ("active", True))["exploit"] == "active"


def test_public_code_from_poc_metasploit_nuclei_or_exploitdb():
    assert exploits.maturity(APACHE, None, {}, FRESH, ("poc", True))["exploit"] == "public"
    got = exploits.maturity(APACHE, None, {"nuclei": {APACHE: ["http/cves/2021/CVE-2021-41773.yaml"]}}, FRESH)
    assert got["exploit"] == "public" and got["sources"][0]["source"] == "nuclei template"   # decided: counts


def test_none_known_only_when_every_source_was_read():
    assert exploits.maturity(APACHE, None, {}, FRESH)["exploit"] == "none"
    assert exploits.maturity(APACHE, None, {}, {**FRESH, "exploitdb": "unavailable: x"})["exploit"] == "unknown"
    assert exploits.maturity(APACHE, None, {}, FRESH, (None, False))["exploit"] == "unknown"


# --- the RCE flag ------------------------------------------------------------------

def test_rce_from_cwe_or_description_never_from_cvss_alone():
    assert leads.rce_flag({"cwes": ["CWE-502"]})["why"] == "CWE-502 (deserialization of untrusted data)"
    assert leads.rce_flag({"description": "allows remote attackers to execute arbitrary code via"})["rce"]
    high = {"cvss": {"vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}, "description": "a crash"}
    got = leads.rce_flag(high)
    assert got["rce"] is False and got["total_impact"] is True


# --- version and tier ----------------------------------------------------------------

DISTRO = {"level": "distro_build", "why": "RHEL 8 versions", "distro": "Red Hat Enterprise Linux 8 (or a rebuild)"}
CONF = {"level": "confirmed", "why": "nginx 1.18.0"}


def test_version_from_monomi_servers():
    assert leads.version_of([])["level"] == "not_checked"
    assert leads.version_of([{"ip": "1", "version_confidence": DISTRO}])["level"] == "distro_build"
    assert leads.version_of([{"version_confidence": DISTRO}, {"version_confidence": CONF}])["level"] == "confirmed"
    assert leads.version_of([{"ip": "1", "hosts": []}])["level"] == "unverifiable"        # MONOMI before v1.36


RCE = {"rce": True, "why": "CWE-78"}


@pytest.mark.parametrize("rce, exploit, version, prob, want", [
    (RCE, "public", CONF, 0.0, "rce_lead"),
    (RCE, "active", {"level": "not_checked"}, 0.0, "rce_lead"),
    (RCE, "none", CONF, 0.2, "rce_lead"),                    # promoted on EPSS (decided 2026-12-12)
    (RCE, "none", CONF, 0.05, "rce_watch"),
    (RCE, "none", {"level": "unverifiable"}, 0.9, "rce_watch"),  # never promoted without a matching version
    (RCE, "public", {"level": "unverifiable"}, 0.0, "rce_watch"),
    (RCE, "unknown", CONF, 0.0, "rce_watch"),
    (RCE, "active", DISTRO, 0.9, "distro_build"),            # a distro build is never a lead
    ({"rce": False}, "active", CONF, 0.9, "other"),
])
def test_the_tier_rules(rce, exploit, version, prob, want):
    assert leads.tier(rce, {"exploit": exploit}, version, {"probability": prob})["tier"] == want


def test_the_epss_promotion_says_so():
    got = leads.tier(RCE, {"exploit": "none"}, CONF, {"probability": 0.31})
    assert got["why"].startswith("RCE lead (promoted on EPSS 31%)") and "Worth testing by hand" in got["why"]


def test_unknown_exploit_status_is_named_never_none():
    assert "exploit status unknown" in leads.tier(RCE, {"exploit": "unknown"}, CONF, None)["why"]


# --- ranking and the table -------------------------------------------------------------

def result(cve_id, tier_name, level="medium", kev_entry=None):
    return {"cve": {"id": cve_id, "kev": kev_entry, "cvss": {"score": 5.0}}, "epss": None,
            "verdict": {"level": level, "label": level.upper()},
            "tier": {"tier": tier_name, "label": leads.LABELS[tier_name]},
            "found_on": [], "version_confidence": {"distro": "Red Hat Enterprise Linux 8 (or a rebuild)"}}


def test_rce_leads_rank_first_and_distro_builds_last():
    rs = [result("CVE-1", "distro_build", "critical"), result("CVE-2", "other", "critical", {"x": 1}),
          result("CVE-3", "rce_lead", "high"), result("CVE-4", "rce_watch", "low")]
    assert [r["cve"]["id"] for r in sorted(rs, key=triage.rank_key)] == ["CVE-3", "CVE-4", "CVE-2", "CVE-1"]


def test_distro_builds_collapse_to_one_line_unless_all(capsys):
    rs = [result("CVE-3", "rce_lead", "high")] + [result(f"CVE-9{i}", "distro_build") for i in range(3)]
    ui.summary_table(rs, [])
    out = capsys.readouterr().out
    assert "CVE-3" in out and "CVE-90" not in out and "RCE LEAD" in out
    assert "3 more CVE(s) seen only on distro builds (Red Hat Enterprise Linux 8)" in out and "--all" in out
    ui.summary_table(rs, [], show_all=True)
    assert "CVE-90" in capsys.readouterr().out


# --- from a MONOMI scan to a tier, end to end ---------------------------------------------

def test_monomi_import_carries_version_confidence(tmp_path):
    scan = {"target": "corp.test", "exposure": {"ips": {
        "18.188.202.130": {"vulns": [APACHE], "hosts": ["ats-api.corp.test"], "version_confidence": DISTRO},
        "3.135.160.45": {"vulns": [LOG4J], "hosts": ["kafka.corp.test"]}}}}
    p = tmp_path / "scan.json"
    p.write_text(json.dumps(scan))
    _, _, found = monomi_import.load(str(p))
    assert found[APACHE][0]["version_confidence"]["level"] == "distro_build"
    assert "version_confidence" not in found[LOG4J][0]                 # an older scan: none to carry


def test_api_ranks_an_rce_lead_above_a_distro_build(monkeypatch):
    records = {
        LOG4J: {"id": LOG4J, "cwes": ["CWE-502"], "description": "", "cvss": {"score": 10.0}, "affected": []},
        APACHE: {"id": APACHE, "cwes": ["CWE-22"], "description": "allows remote code execution",
                 "cvss": {"score": 7.5}, "affected": []},
    }
    monkeypatch.setattr(nvd, "collect", lambda cve: dict(records[cve]))
    monkeypatch.setattr(nvd, "DELAY", 0)
    monkeypatch.setattr(epss, "collect_many", lambda ids: {})
    monkeypatch.setattr(kev, "load", lambda: ({}, "cache"))
    monkeypatch.setattr(exploits, "load_all", lambda get=None: ({"nuclei": {LOG4J: ["t.yaml"], APACHE: ["u.yaml"]}},
                                                                {n: "cache" for n in exploits.INDEXES}))
    asked = []
    monkeypatch.setattr(exploits, "vulnrichment", lambda cve, get=None, now=None: asked.append(cve) or (None, True))
    found = {LOG4J: [{"ip": "3.135.160.45", "hosts": ["kafka.corp.test"], "version_confidence": CONF}],
             APACHE: [{"ip": "18.188.202.130", "hosts": ["ats-api.corp.test"], "version_confidence": DISTRO}]}
    out = api.lookup_cves([APACHE, LOG4J], found_on=found)
    got = [(r["cve"]["id"], r["tier"]["tier"]) for r in out["results"]]
    assert got == [(LOG4J, "rce_lead"), (APACHE, "distro_build")]
    assert asked == [LOG4J]                    # no Vulnrichment request for a CVE seen only on distro builds
    assert out["warnings"] == []
