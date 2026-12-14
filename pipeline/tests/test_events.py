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
    # Downdetector-driven outage news (headlines from Google News, Engadget, TechCrunch)
    ("Is X down? Thousands of users report issues with social media platform", [], ("outage", "X")),
    ("Is X down? Over 26k reports of outages on Wednesday", [], ("outage", "X")),
    ("X outage takes down social media platform", [], ("outage", "X")),
    ("Facebook and Instagram Were Down for Nearly Three Hours Today", [], ("outage", "Meta")),
    ("Instagram and Facebook are down", [], ("outage", "Meta")),
    ("Facebook and Instagram appear to be down", [], ("outage", "Meta")),
    ("Are Instagram and Facebook still down? See if worldwide outages impacted you", [], ("outage", "Meta")),
    ("Meta down: Facebook, Instagram, WhatsApp, Messenger and Threads not working in major outage", [],
     ("outage", "Meta")),
    ("Meta apps experience global outage", [], ("outage", "Meta")),
    ("PSA: Instagram and Facebook are currently down for many people", [], ("outage", "Meta")),
    ("YouTube was down for thousands of users in the US", [], ("outage", "YouTube")),
    ("YouTube Down? Thousands Report Issues As Users Flood Google, X", [], ("outage", "YouTube")),
    # FALSE POSITIVES: the electricity kind of outage
    ("Midtown Atlanta power outage leaves thousands without electricity", [], None),
    ("San Francisco power outage Thursday morning affects thousands", [], None),
    ("Colorado power outages: Thousands without power amid heavy snow", [], None),
    # ground stops are outages (FAA Nov 13 2026, American Jul 28, JetBlue Mar 10)
    ("What to know after nationwide FAA ground stop", [], ("outage", "FAA")),
    ("FAA Lifts Nationwide Ground Stop For Popular Airline", [], ("outage", "FAA")),
    ("American Airlines ground stop issued by FAA; systems coming back online, American says", [],
     ("outage", "American Airlines")),
    ("JetBlue flights to resume after request for ground stop, FAA says", [], ("outage", "JetBlue")),
    # a nationality before a generic noun is the name, not a modifier to strip
    ("Spanish LaLiga confirms hackers stole soccer fans’ personal data", [], ("breach", "LaLiga")),
    # FALSE POSITIVES: weather ground stops
    ("Nashville airport: FAA orders ground stop amid weather delays, cancellations", [], None),
    ("Snow, ice lead to ground stop at Chicago's O'Hare International Airport", [], None),
    ("O'Hare Airport Issues Ground Stop As Snow Storm Snarls Holiday Travel", [], None),
    # a named tech cause outranks weather and power words (review: filter precedence)
    ("Data center power outage hits Cloudflare services", [], ("outage", "Cloudflare")),
    ("Microsoft Blames \"Severe Weather\" for Azure Cloud Outage", [], ("outage", "Microsoft")),
    ("Severe weather takes down Microsoft’s Azure cloud services in Texas", [], ("outage", "Microsoft")),
    # REGRESSIONS caught diffing the live brief while fixing the two above
    ("McDonald's Japan data breach exposes customer location information", [], ("breach", "McDonald's Japan")),
    ("Colorado says cyberattack took down myColorado app, warns 150,000 had data stolen", [],
     ("breach", "Colorado")),
    # "takes down" from law enforcement is a takedown, not an outage. Synthetic guard case.
    ("FBI takes down Qakbot botnet infrastructure", [], None),
    ("AWS outage: Datacentre power cut knocks ‘hundreds’ of internet services offline", [],
     ("outage", "AWS")),
    # word boundaries: a watchlist name never matches inside a longer word (review: Apple vs
    # Applebee's). Synthetic guard cases, not from a feed.
    ("Applebee's suffers data breach", [], ("breach", "Applebee")),
    ("Apple warns of zero-day", [], None),
    # FALSE POSITIVE from the first live build: a denial is not an outage
    ("Cloudflare says outage rumors had ‘zero merit’ as shares fall 19.4%", [], None),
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
    extra = 4
    # news feeds: RSS (Google News, outlet suffix split off) and Atom; outages only for
    # watchlist services, breaches for any org, power outages dropped, dead feed reported
    fdir = os.path.join(os.path.dirname(__file__), "fixtures")
    got, health = E.from_news(
        [{"name": "gn", "url": os.path.join(fdir, "gnews.xml")},
         {"name": "atom", "url": os.path.join(fdir, "atom.xml"), "outlet": "Engadget"},
         {"name": "dead", "url": "/nonexistent/feed.xml"}], WATCH, "2026-01-01")
    pairs = sorted((e["type"], e["org"], e["source"]) for e in got)
    want = sorted([("outage", "Meta", "PetaPixel"), ("outage", "X", "KTVU"),
                   ("breach", "Deloitte", "BleepingComputer"),
                   ("breach", "Queens Public Library", "The Record"),
                   ("outage", "YouTube", "Engadget")])
    extra += 1
    if pairs != want or [h["state"] for h in health] != ["ok", "ok", "fail"]:
        fails += 1
        print(f"FAIL news feeds: {pairs} {[h['state'] for h in health]}")
    extra += 1
    if any(e["title"].endswith(" - PetaPixel") for e in got):
        fails += 1
        print("FAIL news: outlet suffix left on title")
    # Google Cloud: high severity only, links stay on status.cloud.google.com
    g = E.from_gcp("2026-01-01", src=os.path.join(fdir, "gcp.json"))
    extra += 1
    if len(g) != 2 or not all(e["url"].startswith("https://status.cloud.google.com/") for e in g) \
            or g[0]["date"] != "2026-06-12" or g[0]["org"] != "Google Cloud":
        fails += 1
        print(f"FAIL gcp: {g}")
    # backfill: only outages naming the queried service; bad start rejected; failures counted
    raw = open(os.path.join(fdir, "gnews.xml"), "rb").read()
    small = [w for w in WATCH if w[0] in ("Meta", "X")]
    out, h = E.backfill(small, "2026", "2020-01-01", pause=0, get=lambda u: raw)
    extra += 1
    if sorted((e["org"], e["type"]) for e in out) != [("Meta", "outage"), ("X", "outage")] or h[0]["state"] != "ok":
        fails += 1
        print(f"FAIL backfill: {out} {h}")
    def boom(u):
        raise OSError("nope")
    out, h = E.backfill(small, "2026", "2020-01-01", pause=0, get=boom)
    extra += 1
    if out or h[0]["state"] != "fail" or "2 of 2" not in h[0].get("why", ""):
        fails += 1
        print(f"FAIL backfill failure report: {h}")
    extra += 1
    try:
        E.backfill(small, "2026; rm -rf /", "2020-01-01", pause=0, get=lambda u: raw)
        fails += 1
        print("FAIL backfill accepted a bad start")
    except ValueError:
        pass
    # corroboration: an outage outside the watchlist needs 3 distinct articles that week
    extra += 1
    t = "Acme Hospital phone outage"
    loc = [{"type": "outage", "org": "Acme Hospital", "date": "2026-12-10", "title": t,
            "url": f"https://n/{i}", "source": "S", "_unwatched": True} for i in range(2)]
    big = [{"type": "outage", "org": "Globex Rail", "date": "2026-12-10", "title": t,
            "url": f"https://m/{i}", "source": "S", "_unwatched": True} for i in range(3)]
    kept = E.corroborate(E.merge([], loc + big, "2000-01-01"))
    if [e["org"] for e in kept] != ["Globex Rail"] or "_unwatched" in kept[0]:
        fails += 1
        print(f"FAIL corroborate: {kept}")
    # a survivor is kept by later runs even when the new run brings fewer articles
    extra += 1
    if E.corroborate(E.merge(kept, big[:1], "2000-01-01")) != kept:
        fails += 1
        print("FAIL corroborate rerun")
    # aliases ride along so the page finds Meta events from "instagram"
    extra += 1
    if "instagram" not in E.aliases_of("Meta", WATCH) or E.aliases_of("Deloitte", WATCH):
        fails += 1
        print("FAIL aliases_of")
    print(f"{len(CASES) + extra - fails}/{len(CASES) + extra} ok")
    return fails


if __name__ == "__main__":
    sys.exit(1 if run() else 0)
