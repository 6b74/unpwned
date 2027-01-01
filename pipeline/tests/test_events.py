#!/usr/bin/env python3
"""Regression cases for pipeline/events.py. Titles are real headlines from the TONK INTEL
brief; every false positive that prompted a rule change is kept here.
Run: python3 pipeline/tests/test_events.py"""
import os, sys
from datetime import datetime, timezone
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import events as E

# Pinned clock: the suite must not depend on the day it runs. It broke at 2027-01-01T00:00Z,
# when backfill's year range grew from one year to two and the fixed expectations did not.
E.NOW = datetime(2026, 12, 15, tzinfo=timezone.utc)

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
    # a name followed by the service it was breached through is the first company (review round 4)
    ("HashiCorp GitHub breach exposes keys used to publish software", [], ("breach", "HashiCorp")),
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
    # review round 2 (synthetic guard cases, each from a reviewer's example)
    ("Teams hit by ransomware attack", [], None),
    ("Visa application system down for thousands", [], None),
    ("Downdetector reports Instagram is down", [], ("outage", "Meta")),
    # FALSE POSITIVES caught diffing the live brief for the campaign work
    ("Five European Airlines Disclose Customer Data Breaches", [], None),
    ("Ghana warns of cyberattacks on financial system amid banking disruptions", [], None),
    ("Italy and Switzerland warn of autonomous AI-driven cyberattacks", [], None),
    ("Synology warns of C3RB3R ransomware attacks targeting NAS devices", [], None),
    ("Cleverbridge warns hackers stole credit card numbers, CVVs in data breach", [], ("breach", "Cleverbridge")),
    # review round 4: extraction artifacts seen on the live page (real headlines)
    ("Swedish Industrial Group Atlas Copco Hit by Ongoing Cyberattack", [], ("breach", "Atlas Copco")),
    ("TipTales Corporation Issues Notice of Data Breach", [], ("breach", "TipTales Corporation")),
    ("U.K. Accuses Russia of Cyberattack Against Energy Sector", [], None),
    ("Britain Accuses Russia of Cyberattack Against Energy Sector", [], None),
    ("New Look suffer cyberattack as webstore goes offline", [], ("breach", "New Look")),
    ("Nestl\u00e9 Employee Sues Over Data Breach of One Million Records", [], ("breach", "Nestl\u00e9")),
    ("New Balance Japan suffers breach exposing 3.7 million customer records", [], ("breach", "New Balance Japan")),
    # "Michigan State" is the university, not the state (caught diffing the live events)
    ("Michigan State cyber incident claimed by ransomware gang behind recent hospital attack", [],
     ("breach", "Michigan State")),
    # FALSE POSITIVE from the live news feed: a denial is not a breach
    ("Facebook and Instagram outage was not a cyber attack, Meta says", [], ("outage", "Meta")),
    ("Instagram and Facebook went down. Meta says it was no cyberattack", [], ("outage", "Meta")),
    # an outlet is the reporter, not the victim (synthetic guard)
    ("New York Times reports data breach at Acme Corp", [], ("breach", "Acme Corp")),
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
    # year rollover: one search per service per year up to the current one, failures counted alike
    extra += 1
    pinned, seen = E.NOW, []
    E.NOW = datetime(2027, 1, 1, tzinfo=timezone.utc)
    try:
        def boom2(u):
            seen.append(u)
            raise OSError("nope")
        _, h = E.backfill(small, "2026", "2020-01-01", pause=0, get=boom2)
    finally:
        E.NOW = pinned
    if len(seen) != 4 or "4 of 4" not in h[0].get("why", "") \
            or sum("2027-01-01" in u and "2028-01-01" in u for u in seen) != 2:
        fails += 1
        print(f"FAIL backfill rollover: {len(seen)} searches {h}")
    extra += 1
    try:
        E.backfill(small, "2026; rm -rf /", "2020-01-01", pause=0, get=lambda u: raw)
        fails += 1
        print("FAIL backfill accepted a bad start")
    except ValueError:
        pass
    # corroboration counts distinct OUTLETS: 3 articles from one site are one source
    def ev(org, n, outlets, **kw):
        return [{"type": "outage", "org": org, "date": "2026-12-10", "title": "t",
                 "url": f"https://{org}/{i}", "source": outlets[i % len(outlets)], **kw} for i in range(n)]
    extra += 1
    kept = E.corroborate(E.merge([], ev("Acme Hospital", 3, ["Local"], _need=3)
                                 + ev("Globex Rail", 3, ["AP", "Reuters", "KTVU"], _need=3), "2000-01-01"))
    if [e["org"] for e in kept] != ["Globex Rail"] or "_need" in kept[0]:
        fails += 1
        print(f"FAIL corroborate by outlet: {kept}")
    # a survivor is kept by later runs even when the new run brings fewer articles
    extra += 1
    if E.corroborate(E.merge(kept, ev("Globex Rail", 1, ["AP"], _need=3), "2000-01-01")) != kept:
        fails += 1
        print("FAIL corroborate rerun")
    # review: a news item first, then the brief for the same org/week. The brief needs no
    # corroboration, so the event stays (the flag used to stick from whichever came first)
    extra += 1
    mix = ev("Globex", 1, ["KTVU"], _need=3) + [{"type": "outage", "org": "Globex", "date": "2026-12-10",
          "title": "t", "url": "https://brief/1", "source": "The Record"}]
    if len(E.corroborate(E.merge([], mix, "2000-01-01"))) != 1:
        fails += 1
        print("FAIL brief-verified event dropped")
    # review: sources stay exact across runs (2 outlets, then a 3rd next run = 3, not 2)
    extra += 1
    r1 = E.merge([], ev("Initech", 2, ["O1", "O2"]), "2000-01-01")
    r2 = E.merge(r1, [{"type": "outage", "org": "Initech", "date": "2026-12-10", "title": "t",
                       "url": "https://x/3", "source": "O3"}], "2000-01-01")
    r3 = E.merge(r2, ev("Initech", 2, ["O1", "O2"]), "2000-01-01")   # refetch: no double count
    if r2[0]["sources"] != 3 or r3[0]["sources"] != 3:
        fails += 1
        print(f"FAIL exact sources: {r2[0]['sources']} {r3[0]['sources']}")
    # review: the same Verge story via Google News and via The Verge's feed is one source
    extra += 1
    v = [{"type": "outage", "org": "Cloudflare", "date": "2026-12-10", "title": "t", "source": "The Verge",
          "url": u} for u in ("https://news.google.com/rss/articles/abc", "https://www.theverge.com/x")]
    if E.merge([], v, "2000-01-01")[0]["sources"] != 1:
        fails += 1
        print("FAIL same outlet counted twice")
    # review: a single backfill hit needs a second outlet
    extra += 1
    one = b"<rss><channel><item><title>Is Zoom down?</title><link>https://seo.example/zoom</link><pubDate>Mon, 06 Mar 2023 10:00:00 GMT</pubDate></item></channel></rss>"
    bo, _ = E.backfill([w for w in WATCH if w[0] == "Zoom"], "2023", "2020-01-01", pause=0, get=lambda u: one)
    if not bo or E.corroborate(E.merge([], bo, "2000-01-01")):
        fails += 1
        print(f"FAIL backfill floor: {bo}")
    # review: canon collisions. Exact alias first; prefix only before a product word
    extra += 1
    want_c = {"Google Cloud": "Google Cloud", "Apple Bank": "Apple Bank", "Steam Packet Company": "Steam Packet Company",
              "Chase Elliott": "Chase Elliott", "Square Enix": "Square Enix", "Spectrum Health": "Spectrum Health",
              "Microsoft 365": "Microsoft", "Facebook and Instagram": "Meta", "Cloudflare Workers": "Cloudflare",
              "Google Cloud Platform": "Google Cloud"}
    got_c = {k: E.canon(k, WATCH) for k in want_c}
    if got_c != want_c:
        fails += 1
        print(f"FAIL canon: {[(k, got_c[k]) for k in want_c if got_c[k] != want_c[k]]}")
    # review: Atom entries with an enclosure link keep the article link
    extra += 1
    atom = (b'<feed xmlns="http://www.w3.org/2005/Atom"><entry><title>X is down</title>'
            b'<link rel="alternate" href="https://v/a"/><link rel="enclosure" href="https://v/img.jpg"/>'
            b'<published>2026-12-10T00:00:00Z</published></entry></feed>')
    if E.parse_feed(atom)[0]["url"] != "https://v/a":
        fails += 1
        print("FAIL atom link")
    # campaigns: every victim a story names, from the headline and the snippet, plus the
    # scale it reports. Real headlines and snippets from the TONK INTEL brief and Forbes.
    camp = [
        ("Texas, Maryland confirm cyber incidents as unemployment sites go dark",
         "The Texas Workforce Commission (TWC) has confirmed a cyber incident behind its days-long "
         "unemployment portal outage, following reports of hijacked claimant accounts. The U.S. Labor "
         "Department has opened a criminal probe as attacks hit unemployment systems in at least 17 states. [...]",
         ["Texas", "Maryland"], "at least 17 states"),
        ("US Labor Department coordinating with states after cyberattacks on unemployment systems",
         "The Department of Labor told Recorded Future News that it is coordinating with multiple state "
         "agencies to address the outages, which were first reported on Thursday.", [], ""),
        ("AI Attacks Hit at Least 17 States’ Unemployment Systems and 7 Take Portals Offline, AP Source Says",
         "The outages follow several high-profile cyberattacks that appeared to involve artificial "
         "intelligence tools, which have grown dramatically in capability.", [], "at least 17 states"),
        ("AI-Assisted Hacks Hit NASA, Energy Department And Nearly 80 Other Government Agencies, Report Says",
         "", ["NASA", "Department of Energy"], "nearly 80 government agencies"),
        ("Accenture, Foxconn confirm breaches after ransomware groups claim attacks", "",
         ["Accenture", "Foxconn"], ""),
        ("Facebook, Instagram and WhatsApp are down", "", ["Meta"], ""),
        # review round 4: "AI-assisted" is a descriptor, never a victim
        ("NASA among roughly 80 federal, state agencies hit by AI-assisted cyberattack, reports say", "",
         ["NASA"], "roughly 80 federal, state agencies"),
        # FALSE POSITIVES from the live brief: a regulator filed with, and a state's own agency
        ("Hackers steal data of 1.6 million SBC Medical Group customers",
         "SBC Medical Group has warned in a filing with the U.S. Securities and Exchange Commission (SEC) "
         "that two cybersecurity incidents exposed sensitive customer and employee information, including "
         "personal data belonging to 1.6 million people. [...]", ["SBC Medical Group"], ""),
        ("Florida warns that 4.9 million people had Social Security numbers leaked in financial aid site breach",
         "The state\u2019s Department of Education (FLDOE) said on Thursday it became aware of a data breach "
         "involving the Florida Student Financial Aid website on October 19.", ["Florida"], ""),
        # a named victim of a wider wave counts
        ("US Air Force cloud platform reportedly hacked in latest federal breach",
         "Hackers have reportedly breached the US Air Force's Cloud One computing platform, adding to a recent "
         "wave of cyberattacks affecting US government agencies, including the FBI, CIA, and Treasury Department. [...]",
         ["Department of the Treasury"], ""),
    ]
    for t, sn, want_v, want_s in camp:
        extra += 1
        got_v = E.victims_of(t, sn, WATCH) if E.classify(t) else []
        got_s = E.scope_of(t, sn)
        if got_v != want_v or got_s != want_s:
            fails += 1
            print(f"FAIL campaign {t[:50]!r}: {got_v} {got_s!r}")
    # curated: entries without an https source are skipped and counted, never guessed
    extra += 1
    import tempfile, json as _j
    with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as tf:
        _j.dump({"incidents": [
            {"type": "breach", "org": "NASA", "date": "2026-12-14", "title": "t", "url": "https://f/1", "source": "F"},
            {"type": "breach", "org": "Nowhere", "date": "2026-12-14", "title": "t", "source": "F"},
            {"type": "breach", "org": "Old", "date": "2014-01-01", "title": "t", "url": "https://f/2", "source": "F"}]}, tf)
    cur_ev, cur_bad = E.from_curated(tf.name, "2021-01-01")
    if [e["org"] for e in cur_ev] != ["NASA"] or cur_bad != 1:
        fails += 1
        print(f"FAIL curated: {cur_ev} bad={cur_bad}")
    # the repo's own curated file is valid
    extra += 1
    if E.from_curated(os.path.join(os.path.dirname(__file__), "..", "curated.json"), "2021-01-01")[1]:
        fails += 1
        print("FAIL pipeline/curated.json has invalid entries")
    # a state's own agency files under the state, in curated entries, headlines and text
    # alike, so the Forbes curated "Mississippi Department of Health" and a snippet's
    # "Mississippi" are one event (review round 3)
    extra += 1
    want_s = {"Mississippi Department of Health": "Mississippi", "New Mexico Environment Department": "New Mexico",
              "Texas Workforce Commission": "Texas", "Maine Health": "Maine Health",
              "Washington Post": "Washington Post", "University of Maryland": "University of Maryland"}
    got_s = {k: E.canon(k, WATCH) for k in want_s}
    if got_s != want_s:
        fails += 1
        print(f"FAIL state agency canon: {got_s}")
    extra += 1
    cur2, _ = E.from_curated(os.path.join(os.path.dirname(__file__), "..", "curated.json"), "2021-01-01", WATCH)
    mm = E.merge([], cur2 + [{"type": "breach", "org": "Mississippi", "date": "2026-12-14", "title": "t",
                              "url": "https://n/1", "source": "N"}], "2000-01-01")
    if sorted(e["org"] for e in mm if "Mississippi" in e["org"]) != ["Mississippi"]:
        fails += 1
        print(f"FAIL curated and text victims did not merge: {[e['org'] for e in mm]}")
    # review round 4: the state behind "Multistate outage hits Utah's state employee payroll"
    extra += 1
    t4 = "Multistate outage hits Utah\u2019s state employee payroll system after cyberattack"
    if E.victims_of(t4, "", WATCH) != ["Utah"]:
        fails += 1
        print(f"FAIL multistate: {E.victims_of(t4, '', WATCH)}")
    # HIBP repeat-breach titles fold onto the name: "DoorDash (2026)"
    extra += 1
    if E.canon("DoorDash (2026)", WATCH) != "DoorDash":
        fails += 1
        print("FAIL HIBP year suffix")
    # recheck re-derives names of saved headline events, keeps text-named states/agencies
    extra += 1
    stale = [{"type": "breach", "org": "TipTales Corporation Issues Notice of", "date": "2026-12-12", "url": "https://x/1",
              "source": "S", "title": "TipTales Corporation Issues Notice of Data Breach"},
             {"type": "breach", "org": "TipTales Corporation", "date": "2026-12-12", "url": "https://x/1",
              "source": "S", "title": "TipTales Corporation Issues Notice of Data Breach"},
             {"type": "breach", "org": "Department of the Treasury", "date": "2026-12-10", "url": "https://x/2",
              "source": "S", "title": "US Air Force cloud platform reportedly hacked in latest federal breach"}]
    if [e["org"] for e in E.recheck(stale, WATCH)] != ["TipTales Corporation", "Department of the Treasury"]:
        fails += 1
        print(f"FAIL recheck org: {[e['org'] for e in E.recheck(stale, WATCH)]}")
    # agencies normalize to one display name and carry their other names to the page
    extra += 1
    if E.canon("Nasa", WATCH) != "NASA" or E.canon("Energy Department", WATCH) != "Department of Energy" \
            or "energy department" not in E.aliases_of("Department of Energy", WATCH):
        fails += 1
        print("FAIL agency canon/aliases")
    # recheck: saved events are held to today's rules
    extra += 1
    saved = [
        {"type": "breach", "org": "Meta", "date": "2026-12-14", "url": "https://k/1", "source": "KTLA",
         "title": "Facebook and Instagram outage was not a cyber attack, Meta says"},
        {"type": "breach", "org": "Nasa", "date": "2026-12-14", "url": "https://t/1", "source": "The Telegraph",
         "title": "Nasa hit by AI-powered cyberattack"},
        {"type": "outage", "org": "GitHub", "date": "2026-12-07", "url": "https://s/1", "source": "GitHub status",
         "title": "Disruption with GitHub Actions"},
        {"type": "breach", "org": "USPTO", "date": "2026-12-14", "url": "https://f/1", "source": "Forbes",
         "title": "AI-Assisted Hacks Hit NASA", "curated": True}]
    rc = E.recheck(saved, WATCH)
    if [(e["type"], e["org"]) for e in rc] != [("breach", "NASA"), ("outage", "GitHub"), ("breach", "USPTO")]:
        fails += 1
        print(f"FAIL recheck: {[(e['type'], e['org']) for e in rc]}")
    # aliases ride along so the page finds Meta events from "instagram"
    extra += 1
    if "instagram" not in E.aliases_of("Meta", WATCH) or E.aliases_of("Deloitte", WATCH):
        fails += 1
        print("FAIL aliases_of")
    print(f"{len(CASES) + extra - fails}/{len(CASES) + extra} ok")
    return fails


if __name__ == "__main__":
    sys.exit(1 if run() else 0)
