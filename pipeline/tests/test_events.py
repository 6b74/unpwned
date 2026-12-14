#!/usr/bin/env python3
"""Regression cases for pipeline/events.py. Titles are real headlines from the TONK INTEL
brief; every false positive that prompted a rule change is kept here.
Run: python3 pipeline/tests/test_events.py"""
import os, sys
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import events as E

WATCH = E.load_watch(os.path.join(os.path.dirname(__file__), "..", "watchlist.json"))

# (title, actors the brief matched, expected (type, org) or None)
CASES = [
    # plain subject-verb
    ("Deloitte discloses data breach affecting employee payroll info", [], ("breach", "Deloitte")),
    ("Ryanair data breach at payment provider impacts 500,000 passengers", [], ("breach", "Ryanair")),
    ("Nestlé investigates cyberattack claimed by two hacking groups", [], ("breach", "Nestlé")),
    ("1Password customer data stolen after employee GitHub account breach", [], ("breach", "1Password")),
    ("easyDNS data breach exposes customer personal info, AWS keys", [], ("breach", "easyDNS")),
    ("Hackers breach Austrian Foreign Ministry website, access diplomats' contact details", [],
     ("breach", "Austrian Foreign Ministry")),
    ("Cyberattack on Czech Interior Ministry disrupts public services nationwide", [],
     ("breach", "Czech Interior Ministry")),
    ("Spanish LaLiga confirms hackers stole soccer fans’ personal data", [], ("breach", "LaLiga")),
    ("European Commission confirms data theft in EU Academy breach", [], ("breach", "European Commission")),
    # Title Case headlines: the verb or "Data" must not join the name
    ("SAP Confirms Cyberattack, Source Code Reportedly Compromised", [], ("breach", "SAP")),
    ("Osaic Wealth Data Breach Affects 3.3 Million Individuals", [], ("breach", "Osaic Wealth")),
    ("Revolve Puts Data Breach Victim Count at 1.5 Million", [], ("breach", "Revolve")),
    ("N-able Patches Critical Flaw Disclosed After Mail Assure Cyberattack", [], ("breach", "N-able")),
    # descriptors and quantities in front of the name
    ("Market Research Giant Ipsos Investigating Breach of Internal System", [], ("breach", "Ipsos")),
    ("SAT Administrator College Board Breached in AI-Assisted Attack", [], ("breach", "College Board")),
    ("Over 3 Million People Hit by Frontline Education Data Breach", [], ("breach", "Frontline Education")),
    ("1.5 Million Impacted by Data Breach at South Korean Electric Company KEPCO", [], ("breach", "KEPCO")),
    # a breach that caused an outage is filed as the breach
    ("N-able says recent security breach led to major service outage", [], ("breach", "N-able")),
    # outages, and watchlist names folded onto one display name
    ("Microsoft 365 Outage Disrupts Outlook, Exchange Online and Teams", [], ("outage", "Microsoft")),
    ("Apple reports outages affecting iCloud Mail, AppleCare and more", [], ("outage", "Apple")),
    ("ChatGPT web and Codex are experiencing outages, OpenAI is rolling out a fix", [], ("outage", "ChatGPT")),
    # FALSE POSITIVES: a watchlist name that is not the subject
    ("HashiCorp GitHub breach exposes keys used to publish software", [], ("breach", "HashiCorp GitHub")),
    ("Cursor confirms security breach led to malicious Claude Code extension", [], ("breach", "Cursor")),
    ("Zero-Click attacks in Microsoft 365 Copilot enabled data theft", [], None),
    # FALSE POSITIVES: the attacker, not the victim
    ("Salesforce Extortion Group Leaks Data After FBI Disruption", [], None),
    ("ShinyHunters FBI breach exposed sensitive data of at least 100,000 people", ["ShinyHunters"], None),
    # FALSE POSITIVES: nationality, people, generic subjects, digests, denials, law enforcement
    ("Cyberattack on French bank BRED exposes customer data, disrupts transactions", [], None),
    ("British Leader Says Russia was Behind a Cyberattack on the UK Energy Sector", [], None),
    ("US Government Servers Hacked via NemesIIS Flaw in AI-Driven Attacks", [], None),
    ("Russia-Linked Hackers Hit iOS, Android Devices With Exploit Chains via Watering Holes", [], None),
    ("Alleged AI-aided cyberattack exploits assistant interface to breach German web host", [], None),
    ("Vendor data breach exposes Chase, Visa, Mastercard customer info", [], None),
    ("In Other News: Anthropic Breach Dispute, UEFI Flaw Hits Most Servers, Cloudflare AI Data Leak", [], None),
    ("Microsoft Rules Out Cyberattack in Outage, Warns of Phishing Campaign", [], None),
    ("Romania says it stopped Russian cyberattack targeting government emails", [], None),
    ("Kazu ransomware suspect arrested in Morocco after US, New Zealand take down infrastructure", [], None),
    ("How to protect yourself after a data breach", [], None),
]


def run():
    fails = 0
    for title, actors, want in CASES:
        kind = E.classify(title)
        got = None
        if kind:
            org = E.org_of(title, WATCH, actors)
            got = (kind, org) if org else None
        if got != want:
            fails += 1
            print(f"FAIL {title!r}\n     want {want}, got {got}")
    # merge: same org, same week, two outlets -> one event with sources 2; accents fold
    ev = [{"type": "breach", "org": "Nestlé", "date": "2026-12-08", "title": "a", "url": "https://a/1", "source": "A"},
          {"type": "breach", "org": "Nestle", "date": "2026-12-09", "title": "b", "url": "https://b/2", "source": "B"},
          {"type": "breach", "org": "Nestle", "date": "2026-12-09", "title": "b", "url": "https://b/2", "source": "B"}]
    m = E.merge([], ev, "2000-01-01")
    if len(m) != 1 or m[0]["sources"] != 2 or m[0]["date"] != "2026-12-08":
        fails += 1
        print(f"FAIL merge: {m}")
    # merge is idempotent across runs
    m2 = E.merge(m, ev, "2000-01-01")
    if m2 != m:
        fails += 1
        print(f"FAIL merge rerun: {m2}")
    # cutoff prunes
    if E.merge([], ev, "2027-01-01"):
        fails += 1
        print("FAIL cutoff")
    # status pages: critical only, inside the window, unsafe links replaced, a dead page is
    # reported and never raises
    fx = os.path.join(os.path.dirname(__file__), "fixtures", "statuspage")
    out, health = E.from_status_pages(
        [{"name": "Example", "url": fx, "min_impact": "critical"},
         {"name": "Dead", "url": "/nonexistent/statuspage"},
         {"name": "Off", "url": "https://x.test", "paused": "testing"}], "2026-06-01")
    titles = sorted(e["title"] for e in out)
    states = [h["state"] for h in health]
    if titles != ["Bad link", "Elevated errors across all services"] or states != ["ok", "fail", "paused"]:
        fails += 1
        print(f"FAIL status pages: {titles} {states}")
    if any(not e["url"].startswith(("https://", "/")) for e in out) or out[0]["date"] != "2026-12-10":
        fails += 1
        print(f"FAIL status page links/dates: {out}")
    print(f"{len(CASES) + 4 - fails}/{len(CASES) + 4} ok")
    return fails


if __name__ == "__main__":
    sys.exit(1 if run() else 0)
