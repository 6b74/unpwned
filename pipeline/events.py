#!/usr/bin/env python3
"""
events.py - build site/data/events.json for "What hasn't been pwned".

Sources (each fails soft and is reported in the health block, never breaks the build):
  - TONK INTEL brief (intel.6b74.dev/data/brief.json): breach and outage headlines from its
    news, government and vendor feeds. Actor names the brief already matched are never taken
    as the victim.
  - Status pages (pipeline/status_pages.json): critical incidents from Statuspage-hosted
    status pages, for outages the security feeds don't cover.
  - News feeds (pipeline/news_feeds.json): Google News searches and tech outlets' RSS/Atom.
    Downdetector spikes become "Is X down?" stories, so this is the stand-in for Downdetector,
    which has no public API. Outages count only for watchlist services.
  - Google Cloud status: high-severity incidents.
  - Have I Been Pwned breach catalog (optional, --hibp): recent additions.
  - Backfill (optional, --backfill-since YYYY): one-time outage history per watchlist service.

Events are merged with the existing file: one event per (type, org, ISO week), kept five years.

Stdlib only.
  python3 pipeline/events.py                                  # live sources
  python3 pipeline/events.py --brief path/to/brief.json --no-status --out /tmp/events.json
"""
import argparse, hashlib, html, json, re, sys, time, unicodedata, urllib.parse, urllib.request
import xml.etree.ElementTree as ET
from datetime import datetime, timezone, timedelta
from email.utils import parsedate_to_datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
UA = "Mozilla/5.0 (compatible; unpwned/1.0; +https://intel.6b74.dev)"
BRIEF_URL = "https://intel.6b74.dev/data/brief.json"
KEEP_DAYS = 5 * 365 + 1          # long enough that a backfill survives
NOW = datetime.now(timezone.utc)
GNEWS = "https://news.google.com/rss/search?hl=en-US&gl=US&ceid=US:en&q="

# ---------------------------------------------------------------- classification
BREACH = re.compile(
    r"\b(data breach(?:es)?|breach(?:ed|es)?|hack(?:ed|ers? (?:stole|steal|breach|hit|leak))|"
    r"(?:hacks|attacks) hits?|ransomware attacks?|cyber ?attacks?|cyber ?incidents?|security incidents?|stolen data|data (?:theft|leak)|"
    r"(?:data|records|details|info\w*) (?:stolen|exposed|leaked)|"
    r"exposed (?:data|records|database)|extortion|compromised (?:accounts|systems|network))\b", re.I)
OUTAGE = re.compile(
    r"\b(outages?|(?:is|are|was|were|went|goes|still|appears? to be)(?: currently| now)? down|down\?|"
    r"service disruption|not working|down for (?:hours|users|millions|thousands|many|some)|"
    r"back online after|global disruption|(?:go|goes|went|gone) dark|taken offline|ground[- ]stops?|system(?:s|wide)? (?:failure|meltdown|issue)|"
    r"technical (?:problem|issue|glitch|failure)|communications? (?:issue|failure|breakdown)|"
    r"equipment failure|(?:takes|took|knocks|knocked|brings|brought) (?:down|out|offline)|"
    r"knocks? \w+ offline)(?!\w)", re.I)
# The electricity and weather kind: utilities, storms and the grid are not what this site
# tracks, and neither are ground stops for snow, staffing or a security threat.
OFFLINE_WORLD = re.compile(r"\b(power outages?|without power|electricity|blackouts?|storms?|"
                           r"hurricane|wildfire|heat ?wave|the grid|water main|gas leak|weather|"
                           r"snow\w*|ice|icy|fog|thunderstorms?|wind|tornado\w*|staffing|"
                           r"short[- ]staffed|bomb threat|security threat|drone sighting|"
                           r"volcan\w*)\b", re.I)
TECH_CAUSE = re.compile(r"\b((?-i:IT)|data ?cent(?:er|re)s?|cloud|servers?|software|systems?|"
                        r"technical|network|communications?|equipment|cyber\w*|computer\w*)\b", re.I)
# Not an incident at a named victim: explainers, digests, denials, stopped attacks,
# vulnerability write-ups and law enforcement stories.
NOISE = re.compile(
    r"\b(how to|webinar|podcast|roundup|week in review|this week in|in other news|newsletter|"
    r"sponsored|explained|what is|rules? out|no evidence of|denies|stopped|thwart\w*|foil\w*|"
    r"blocked|zero-click|vulnerabilit\w*|CVE-\d{4}|proof[- ]of[- ]concept|"
    r"arrest\w*|extradit\w*|sentenc\w*|indict\w*|charged|pleads?|sanction\w*|takedown|"
    r"seiz\w*|dismantl\w*|rumou?rs?|zero merit|hoax|no outage|falsely|accuses? \w+ of|blames? \w+ for|warns? (?:of|about) (?:[\w-]+\s+){0,3}(?:attacks?|cyberattacks?|threats?|campaigns?|scams?|phishing|risks?)|"
    r"(?-i:FBI|DOJ) takes?|Europol|law enforcement|police (?:take|took))\b", re.I)

NOT_AN_ATTACK = re.compile(r"(?i)\b(?:not|no|wasn't|was not|isn't|no sign of|no evidence of|rules? out)\s+"
                           r"(?:a |an |caused by (?:a |an )?)?(?:cyber ?attack|hack|breach|attack)")

def classify(title):
    """-> 'breach' | 'outage' | None"""
    if NOISE.search(title):
        return None
    b, o = BREACH.search(title), OUTAGE.search(title)
    if b and NOT_AN_ATTACK.search(title):   # "outage was not a cyber attack": still an outage
        b = None
    # A named tech cause outranks weather and power words: "Data center power outage hits
    # Cloudflare services" and "... Severe Weather for Azure Cloud Outage" are ours, a snow
    # ground stop is not.
    if o and not b and OFFLINE_WORLD.search(title) and not TECH_CAUSE.search(title):
        return None
    if b:
        return "breach"   # "breach led to outage": the breach is the news
    if o:
        return "outage"
    return None

# ---------------------------------------------------------------- victim name
VERBS = (r"(?i:confirm|disclose|report|warn|investigate|suffer|say|confirms|confirmed|discloses|disclosed|says|admits|reports|notifies|warns|"
         r"investigates|investigating|probes|suffers|suffered|hit by|hacked|breached|recovers|"
         r"restores|restored|blames|links|sued|puts|detects|uncovers|restricts|patches|patched|"
         r"is experiencing|are experiencing|data breach|security breach|breach|cyberattack|"
         r"outage|outages|is down|goes down|went down|was down|were down|are down|"
         r"appears? to be down|still down|(?:is|are|was|were) (?:currently|now) down|down|"
         r"orders|issues|lifts|imposes|requests|ground stop)")
# Words that end a name, in any case, so Title Case headlines ("SAP Confirms Cyberattack",
# "Osaic Wealth Data Breach") don't swallow the verb into the name.
STOPWORD = (r"(?i:confirm\w*|disclos\w*|says|admits|reports?|notif\w*|warns|investigat\w*|"
            r"probes?|suffer\w*|hit|hacked|breach\w*|recover\w*|restor\w*|blames|links|sued|"
            r"puts|detects|uncovers|restricts|patch\w*|data|security|cyber\w*|outages?|hack|"
            r"ransomware|amid|after|following|is|are|was|were|impacts?|affects?|exposes?|"
            r"leaks?|down|appears?|still|apps?|experienc\w*|users|lifts?|orders?|issues|imposes|"
            r"requests?|nationwide|national|systemwide|ground|notices?|employees?|sues?|lawsuits?|"
            r"accuses?|over)(?![\w-])")
WORD = rf"(?!{STOPWORD})(?:[A-Z0-9]|[a-z]+[A-Z])[\w&.'’-]*"   # Acme, 1Password, easyDNS
NAME = rf"{WORD}(?: (?:{WORD}|of|and|&)){{0,4}}"
PATTERNS = [
    # "after nationwide FAA ground stop", "American Airlines ground stop issued by FAA"
    re.compile(rf"(?:^|\b(?:after|amid|during|nationwide|national|full|systemwide) )(?P<o>{NAME}) (?i:ground[- ]stop)"),
    # "Is X down? Thousands of users report issues", "Are Instagram and Facebook still down?"
    re.compile(rf"^(?i:is|are) (?:the )?(?P<o>{NAME})(?: (?i:still))? (?i:down)\b"),
    # "Meta apps experience global outage"
    re.compile(rf"^(?P<o>{NAME}) (?i:apps?|services?|users) (?i:experienc\w*|suffer\w*|hit by|fac\w*|"
               rf"report\w*) (?:\w+ ){{0,3}}?(?i:outages?|disruption|issues|problems)\b"),
    # "Acme confirms data breach", "Acme's outage ...", "Nestlé Employee Sues Over Data Breach"
    re.compile(rf"^(?P<o>{NAME})(?:'s|’s)? (?:(?i:employees?|customers?|staff|workers?|users?|"
               rf"shareholders?|patients?) (?i:sues?|sued|file|files|filed) |(?:{VERBS})\b)"),
    # "1Password customer data stolen after ..."
    re.compile(rf"^(?P<o>{NAME}) (?:customer|user|employee|patient|student|member|player)s?'? "
               rf"(?:data|info\w*|records?|details|accounts?) (?:stolen|exposed|leaked|compromised)"),
    # "Hackers steal data of 1.6 million SBC Medical Group customers"
    re.compile(rf"\b(?i:steal|steals|stole|stolen) (?:\w+ ){{0,2}}(?i:data|records|information) (?i:of|from) "
               rf"(?:[\d.,]+ (?i:million|thousand|billion) )?(?P<o>{NAME})"),
    # "3 Million People Hit by Acme Data Breach"
    re.compile(rf"\b(?i:hit by|impacted by|affected by) (?P<o>{NAME}) "
               rf"(?i:data breach|security breach|breach|cyberattack|ransomware attack)\b"),
    # "Hackers breach Acme", "Cyberattack on Acme disrupts ..."
    re.compile(rf"\b(?i:breach at|attack on|hack of|outage at|outage hits|breach hits|"
               rf"cyberattack on|ransomware attack on|hackers breach|hackers hit|"
               rf"data stolen from|disruption at|breach of) (?P<o>{NAME})"),
    # "Acme data breach exposes ...", "Acme Microsoft 365 Outage Disrupts ..."
    re.compile(rf"^(?P<o>{NAME}) (?i:data breach|security breach|breach|cyberattack|cyber incident|"
               rf"security incident|hack|"
               rf"ransomware attack|outage|outages)\b"),
    # Last, so a named subject wins: "Severe weather takes down Microsoft's Azure cloud
    # services", but "Colorado says cyberattack took down myColorado app" stays Colorado.
    re.compile(rf"\b(?i:takes|took|knocks|knocked|brings|brought) (?i:down|out|offline) (?P<o>{NAME})"),
]
LEAD_DROP = {"the", "a", "an", "new", "breaking", "exclusive", "update", "report", "more",
             "another", "alleged", "suspected", "massive", "major"}
NOT_ORG = {"hackers", "hacker", "ransomware", "threat", "threats", "data", "global", "report",
           "researchers", "cybersecurity", "breach", "outage", "users", "customers", "police",
           "fbi", "cisa", "nsa", "ncsc", "why", "how", "what", "after", "inside", "watch",
           "live", "vendor", "provider", "it", "firm", "company", "bank", "attackers", "attack",
           "cyberattack", "ai", "government", "ios", "android", "windows", "linux", "macos",
           "downdetector", "down detector", "teams", "leader", "minister", "president", "official", "officials", "us", "u.s.", "uk", "eu",
           "second", "third", "state", "federal", "trump", "biden", "white house", "congress",
           "senate", "president", "lawmakers", "governor", "ongoing", "multistate", "statewide",
           "nationwide", "regional", "u.k.", "uk", "britain", "u.s.",
           # the outlet reporting it, as in "New York Times reports data breach at Acme"
           "new york times", "reuters", "bloomberg", "associated press", "ap", "cnn", "nbc news",
           "cbs news", "abc news", "bbc", "the guardian", "washington post", "wall street journal",
           "wsj", "politico", "axios", "forbes", "techcrunch", "the verge", "wired",
           "bleepingcomputer", "the record", "securityweek"}
ATTACKER_WORD = re.compile(r"\b(?:group|gang|crew|hackers?|actors?|operators?|affiliates?|"
                           r"extortion|ransomware)\b", re.I)
ATTACKER_NAME = re.compile(r"\b(?:(?:extortion|ransomware|hacking|hacker|threat|cybercrime|crime|"
                           r"criminal)\s+(?:group|gang|crew|actors?)|hackers?|gangs?|crews?|actors?|"
                           r"operators?|affiliates?|extortion)\b", re.I)
DESCRIPTOR = re.compile(r"-(?:aided|assisted|powered|driven|fueled|fuelled|enabled|linked|backed|based|"
                        r"nexus|aligned|led|style)$", re.I)
# What a Title Case headline puts before the name: "Market Research Giant Ipsos",
# "Plagiarism Checker Turnitin". Everything up to and including the role word goes.
ROLE = re.compile(r"^.*?\b(?:Giant|Maker|Firm|Checker|Administrator|Provider|Operator|Retailer|"
                  r"Developer|Vendor|Platform|Company|Startup|Insurer|Lender|Chain|Service|Group|Conglomerate|Manufacturer)"
                  r"\s+(?=[A-Z0-9]|[a-z]+[A-Z])")
GENERIC_TAIL = re.compile(r"\b(?:Servers?|Systems?|Devices?|Networks?|People|Users|Customers|"
                          r"Individuals|Patients|Accounts|Websites?)$")
QUANTITY = re.compile(r"(?i)(?:(?:over|nearly|about|almost|up to|more than|at least|one|two|three|four|five|"
                      r"six|seven|eight|nine|ten|dozens?|hundreds|several|multiple|many)\b|"
                      r"\d[\d.,]*(?:\s|$))")  # "Five European Airlines" is a count; 1Password is a name
# Nationality adjectives that lead a headline name ("Spanish LaLiga", "French bank BRED").
DEMONYM = re.compile(
    r"^(?:American|Australian|Austrian|Belgian|Brazilian|British|Canadian|Chinese|Czech|Danish|"
    r"Dutch|Estonian|Finnish|French|German|Greek|Indian|Iranian|Irish|Israeli|Italian|Japanese|"
    r"Korean|South Korean|North Korean|Latvian|Lithuanian|Mexican|Norwegian|Polish|Portuguese|"
    r"Romanian|Russian|Saudi|Singaporean|Spanish|Swedish|Swiss|Taiwanese|Thai|Turkish|"
    r"Ukrainian|Vietnamese)\b\s*")


NEW_BRANDS = {"balance", "look", "relic", "era", "zealand", "orleans", "delhi", "jersey", "hampshire",
              "mexico", "york"}
DEMONYM_NOUN = {"airlines", "airways", "air", "express", "bank", "post", "rail", "railways",
                "telecom", "energy", "water", "eagle"}


def clean_org(o, actors):
    o = o.strip(" '\".,:;’“”")
    o = re.sub(r"(?:'s|’s)$", "", o)
    words = o.split()
    if GAZ is None:
        load_gazetteer()
    while words and words[0].lower() in LEAD_DROP:
        if words[0].lower() == "new" and (" ".join(words[:2]) in STATE_NAMES or len(words) == 2
                                           or words[1].lower() in NEW_BRANDS):
            break                        # New York, New Look, New Balance Japan
        words.pop(0)
    o = ROLE.sub("", " ".join(words))
    rest = DEMONYM.sub("", o).strip()
    # "Spanish LaLiga" -> LaLiga. "Czech Interior Ministry" keeps its nationality (it is part
    # of the name), and a bare "French" leaves nothing.
    # "American Airlines", "American Express", "Swiss Post": a nationality before a generic
    # noun is the name itself.
    if rest != o and len(rest.split()) <= 1 and rest.lower() not in DEMONYM_NOUN:
        o = rest
    if not o or o.lower() in NOT_ORG or o.isdigit() or (len(o) < 2 and not o.isupper()):
        return None                                     # one capital letter is fine: X
    if not re.match(r"[A-Z0-9]|[a-z]+[A-Z]", o):      # "bank BRED" after a demonym
        return None
    if GENERIC_TAIL.search(o) or QUANTITY.match(o):   # "US Government Servers", "Over 3 Million People"
        return None
    if any(DESCRIPTOR.search(w) for w in o.split()):
        return None
    if ATTACKER_NAME.search(o):          # "Salesforce Extortion Group", not "SBC Medical Group"
        return None
    low = o.lower()
    for a in actors:                                    # the brief already named this attacker
        if a and (low == a or re.search(rf"(?<!\w){re.escape(a)}(?!\w)", low)):
            return None
    return o


# Prefixes that aren't the subject: "PSA:", and the tracker itself ("Downdetector reports
# Instagram is down" is about Instagram).
LEAD_TAG = re.compile(r"^(?:(?:PSA|UPDATE|UPDATED|LIVE|BREAKING|WATCH|EXCLUSIVE)\s*:\s*|"
                      r"(?:Downdetector|Down ?Detector)(?: data)?\s+(?:reports?|says|shows|suggests)"
                      r"\s+(?:that\s+)?)", re.I)
# A watchlist word that names something else: visa application portals are not Visa Inc.
NOT_THE_SERVICE = re.compile(r"(?i)(?:applications?|appointments?|portal|processing|interviews?|"
                             r"office|cent(?:er|re)s?|bulletin|requirements?)\b")

# "Texas, Maryland confirm cyber incidents", "Ryanair, easyJet and Wizz Air report outages":
# a comma list of names in subject position is several victims, one event each.
VICTIM_LIST = re.compile(rf"^(?P<o>{NAME}(?:, {NAME})+,? (?:and|&) {NAME}|{NAME}(?:, {NAME})+) "
                         rf"(?:{VERBS})\b")

def orgs_of(title, watch, actors=()):
    """Every victim a headline names: a subject list splits into one org per name (with
    aliases folded, so "Facebook, Instagram and WhatsApp" is just Meta); otherwise the one
    org_of() finds."""
    m = VICTIM_LIST.match(LEAD_TAG.sub("", title))
    if m:
        found = []
        for part in re.split(r",\s*(?:and\s+|&\s+)?|\s+(?:and|&)\s+", m.group("o")):
            o = clean_org(part, [a.lower() for a in actors])
            if o:
                o = canon(o, watch)
                if o not in found:
                    found.append(o)
        if found:
            return found
    o = org_of(title, watch, actors)
    return [o] if o else []


def org_of(title, watch, actors=()):
    actors = [a.lower() for a in actors]
    title = LEAD_TAG.sub("", title)
    for p in PATTERNS:
        m = p.search(title)
        if not m:
            continue
        o = clean_org(m.group("o"), actors)
        if not o:
            continue
        # an attacker label right after the name: "Salesforce Extortion Group leaks ..."
        if ATTACKER_WORD.match(title[m.end("o"):].lstrip()):
            continue
        # "Microsoft's Azure" -> Microsoft, but only when what's before the possessive is a
        # watchlist service; "McDonald's Japan" stays whole.
        head = re.split(r"(?:'s|’s)\s", o)[0]
        if head != o and canon(head, watch) in {n for n, _ in watch}:
            return canon(head, watch)
        # "HashiCorp GitHub breach": a name followed by a watchlist service it was breached
        # through is the first company (the service is where it happened, not who was hit)
        words = o.split()
        names = {n for n, _ in watch}
        if len(words) >= 2 and canon(o, watch) == o:
            for i in range(1, len(words)):
                if canon(" ".join(words[i:]), watch) in names:
                    return canon(" ".join(words[:i]), watch)
        return canon(o, watch)
    # Watchlist only when the service is the headline's subject, so "HashiCorp GitHub breach"
    # never files under GitHub.
    low = title.lower()
    for name, aliases in watch:
        for a in aliases:
            if re.match(rf"(?:the )?{re.escape(a)}(?![\w-])", low):
                rest = title[len(re.match(rf"(?i)(?:the )?{re.escape(a)}", title).group(0)):]
                if ATTACKER_WORD.match(rest.lstrip()) or NOT_THE_SERVICE.match(rest.lstrip()):
                    return None
                return name
    return None


PRODUCT_WORD = {"365", "cloud", "workers", "services", "service", "apps", "app", "online", "web",
                "network", "pay", "tv", "music", "mail", "drive", "search", "store", "platform",
                "api", "apis", "dashboard", "console", "business", "enterprise", "workspace",
                "live", "plus", "prime", "video", "maps", "photos", "id", "account", "accounts",
                "and", "&", "copilot", "ads", "messenger", "internet", "wireless", "mobile"}

def canon(o, watch):
    """Map an extracted name onto the watchlist's display name. An exact alias wins first
    ("google cloud" is Google Cloud, not Google). Otherwise a name that starts with an alias
    maps only when the next word is a product or a list ("Microsoft 365", "Cloudflare
    Workers", "Facebook and Instagram"), so "Apple Bank", "Spectrum Health", "Square Enix"
    and "Chase Elliott" stay themselves. The longest matching alias wins."""
    o = re.sub(r"\s*\(\d{4}\)$", "", o)   # HIBP titles a repeat breach "DoorDash (2026)"
    low = o.lower()
    for name, aliases in watch:
        if low in aliases:
            return name
    if GAZ is None:
        load_gazetteer()
    if low in GAZ_NAMES:                 # "Nasa", "Energy Department" -> NASA, Department of Energy
        return GAZ_NAMES[low]
    st = state_agency(o)                 # "Mississippi Department of Health" -> Mississippi
    if st:
        return st
    best, blen = o, 0
    for name, aliases in watch:
        for a in aliases:
            if len(a) > 3 and low.startswith(a + " ") and len(a) > blen:
                nxt = low[len(a) + 1:].split()
                if nxt and (nxt[0].strip(",") in PRODUCT_WORD or low[len(a) + 1:].startswith(",")):
                    best, blen = name, len(a)
    return best


def aliases_of(org, watch):
    """Watchlist aliases for an org, so the page finds a Meta event when someone types
    instagram. Empty for orgs the watchlist doesn't know."""
    for name, aliases in watch:
        if name == org:
            return [a for a in aliases if a != name.lower()]
    if GAZ is None:
        load_gazetteer()
    return sorted({a for a, n in GAZ_NAMES.items() if n == org and a != org.lower()})

# ---------------------------------------------------------------- helpers
def fetch_bytes(src, timeout=30, accept="*/*"):
    if re.match(r"https?://", src):
        req = urllib.request.Request(src, headers={"User-Agent": UA, "Accept": accept})
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.read()
    return Path(src).read_bytes()


def fetch_json(src, timeout=30):
    return json.loads(fetch_bytes(src, timeout, "application/json").decode("utf-8"))


def local(tag):
    return tag.rsplit("}", 1)[-1].lower()


def parse_feed(raw):
    """RSS 2.0 or Atom -> [{title, url, date, source}]. Google News items carry the outlet in
    <source> and append " - Outlet" to the title; both are split off."""
    root = ET.fromstring(raw)
    out = []
    for el in root.iter():
        if local(el.tag) not in ("item", "entry"):
            continue
        f = {local(c.tag): c for c in el}
        title = clean_title(f["title"].text if "title" in f else "")
        link = ""
        for c in el:   # Atom can carry several <link>s; the article is rel=alternate (or none)
            if local(c.tag) == "link" and c.get("rel") in (None, "alternate"):
                link = (c.text or "").strip() or c.get("href", "")
                if link:
                    break
        date = None
        for k in ("pubdate", "published", "updated", "date"):
            if k in f and f[k].text:
                date = parse_date(f[k].text)
                if date:
                    break
        src = (f["source"].text or "").strip() if "source" in f else ""
        if src and title.endswith(" - " + src):
            title = title[: -len(" - " + src)].rstrip()
        summary = ""
        for k in ("description", "summary", "content"):
            if k in f and (f[k].text or "").strip():
                summary = clean_title(html.unescape(f[k].text))[:800]
                break
        if title and link:
            out.append({"title": title, "url": link, "date": date, "source": src, "summary": summary})
    return out


def parse_date(s):
    if not s:
        return None
    s = str(s).strip()
    try:
        d = datetime.fromisoformat(s.replace("Z", "+00:00"))
        return d if d.tzinfo else d.replace(tzinfo=timezone.utc)
    except ValueError:
        pass
    try:
        return parsedate_to_datetime(s)
    except (TypeError, ValueError):
        return None


def clean_title(t):
    t = re.sub(r"<[^>]+>", "", t or "")
    return re.sub(r"\s+", " ", t).strip()


def load_watch(path):
    """{"Display Name": ["alias", ...]} -> [(name, [lowercased aliases incl. name])]"""
    p = Path(path)
    if not p.exists():
        return []
    w = json.loads(p.read_text(encoding="utf-8"))
    return [(k, sorted({a.lower() for a in [k, *v]}, key=len, reverse=True))
            for k, v in w.items() if not k.startswith("_")]

# ---------------------------------------------------------------- sources
# ---------------------------------------------------------------- campaigns
# Campaign stories name their victims in the text, not the headline, and report a count
# for the rest ("at least 17 states"). Victims come from a fixed list of US states and
# federal agencies (gazetteer.json) so a stray capitalized word never becomes one.
GOV_NOUN = (r"(?:Workforce|Department|Dept\.?|Agency|Commission|Board|Office|Division|government|"
            r"unemployment|Medicaid|DMV|courts?|Health|Labor|Environment\w*|Employment|"
            r"Revenue|Treasury|Attorney General|Secretary of State|state government|"
            r"(?-i:state)(?!\s+(?i:university|college)))")   # "Utah's state employee", not "Michigan State"
VICTIM_CUE_TEXT = re.compile(r"\b(?:hit|breach\w*|hack\w*|compromis\w*|attack\w*|incident|outages?|"
                             r"offline|affected|impacted|targeted|stolen|exposed|disrupt\w*|"
                             r"ransomware|went dark|go dark|down)\b", re.I)
NOT_VICTIM_AFTER = re.compile(r"^(?:'s|\u2019s)?\s*(?:\w+\s+){0,2}(?:has |have |had )?(?:opened|launched|"
                              r"probe\w*|investigat\w*|coordinat\w*|told|said|says|warn\w*|urg\w*|"
                              r"issued|announc\w*|charged|is working|are working|helping|assist\w*|"
                              r"advis\w*|recommend\w*)\b", re.I)
SCOPE = re.compile(r"\b(?:(at least|nearly|more than|over|some|about|almost|roughly)\s+)?"
                   r"(\d{1,5}|two|three|four|five|six|seven|eight|nine|ten|eleven|twelve|"
                   r"dozens of|hundreds of|thousands of)\s+(?:other\s+)?"
                   r"((?:(?:federal|state|local|government|u\.s\.|us|european|health|financial|"
                   r"public)(?:,|\s+and)?\s+){0,3}(?:states|agencies|organizations|organisations|companies|"
                   r"customers|hospitals|universities|airlines|banks|cities|counties|"
                   r"school districts|governments|government agencies|municipalities|"
                   r"law firms|retailers|utilities|victims))\b", re.I)
GAZ = None
STATE_NAMES = set()
GAZ_NAMES = {}       # lowercase way of writing it -> display name, for agencies

def load_gazetteer(path=None):
    global GAZ
    p = Path(path or ROOT / "pipeline" / "gazetteer.json")
    g = json.loads(p.read_text(encoding="utf-8")) if p.exists() else {"us_states": [], "agencies": {}}
    states = sorted(g.get("us_states", []), key=len, reverse=True)
    STATE_NAMES.clear()
    STATE_NAMES.update(states)
    GAZ_NAMES.clear()
    for k, v in g.get("agencies", {}).items():
        for n in [k, *v]:
            GAZ_NAMES[n.lower()] = k
    ag = sorted(((k, n) for k, v in g.get("agencies", {}).items() for n in v), key=lambda x: -len(x[1]))
    GAZ = {
        "state": re.compile(r"(?<![\w.])(" + "|".join(map(re.escape, states)) + r")(?![\w-])") if states else None,
        "agency": [(k, re.compile(rf"(?<![\w-]){re.escape(n)}(?![\w-])")) for k, n in ag],
    }
    return GAZ


# What sits right before an agency name when the story isn't calling it a victim: the
# regulator a company filed with, the networks something defends, or a state's own
# department ("The state's Department of Education" is Florida's, not the federal one).
NOT_VICTIM_BEFORE = re.compile(r"(?:filing with|filed with|filings? to|told|notified|reported to|according to|"
                               r"defends?|protects?|coordinates?|on behalf of|working with|"
                               r"state['\u2019]s|county['\u2019]s|city['\u2019]s)\s+(?:the\s+)?(?:U\.?S\.?\s+)?$", re.I)

def gov_victims(text):
    """US states and federal agencies a story names as hit. Each mention must sit in a
    sentence with a victim cue and must not be the investigator ("the Labor Department has
    opened a probe"). A state needs a government noun or a confirming verb right after it
    ("Texas Workforce Commission", "Maryland confirms"), so "New York Times" and
    "Texas-based" never count."""
    if GAZ is None:
        load_gazetteer()
    found = []
    # "U.S." and friends end in a period but don't end the sentence: "a filing with the U.S.
    # Securities and Exchange Commission" has to stay one sentence for the context checks.
    text = re.sub(r"\b([A-Z])\.([A-Z])\.", r"\1\2", text or "")
    for sent in re.split(r"(?<=[.!?])\s+|\n+", text):
        if not VICTIM_CUE_TEXT.search(sent) or NOISE.search(sent):
            continue
        hits = []
        for name, rx in GAZ["agency"]:
            for m in rx.finditer(sent):
                hits.append((m.start(), m.end(), name, "agency"))
        if GAZ["state"]:
            for m in GAZ["state"].finditer(sent):
                after = sent[m.end():]
                if re.match(rf"(?:'s|\u2019s)?\s+(?:{GOV_NOUN})\b", after, re.I) or \
                   re.match(r",?\s+(?:and\s+\w+\s+)?(?:confirm|confirms|confirmed|says|said|disclos\w*|report\w*|"
                            r"admit\w*)\b", after) or re.match(r",\s*[A-Z]", after):
                    hits.append((m.start(), m.end(), m.group(1), "state"))
        for start, end, name, kind in sorted(hits):
            if NOT_VICTIM_AFTER.match(sent[end:]) or NOT_VICTIM_BEFORE.search(sent[:start]):
                continue
            # a federal-sounding name right after a state name is that state's own agency
            if kind == "agency" and GAZ["state"] and re.search(
                    r"(?:" + GAZ["state"].pattern + r")(?:['\u2019]s)?\s+$", sent[:start]):
                continue
            # an agency inside a longer state name already counted ("Mississippi department
            # of health" is Mississippi, not the federal Department of Health)
            if kind == "agency" and any(h[3] == "state" and h[1] <= start <= h[1] + 3 for h in hits):
                continue
            if name not in found:
                found.append(name)
    return found


# A state's own agency files under the state, the same way gov_victims() reads it, so
# "Mississippi Department of Health" from the curated file and "Mississippi" from a snippet
# are one org and merge. Narrower than GOV_NOUN: "Maine Health" (a hospital system) and
# "Washington Post" stay themselves.
STATE_AGENCY_NOUN = re.compile(r"^(?:['\u2019]s\s+)?(?:Department|Dept\.?|Agency|Commission|Board|Office|Division|"
                               r"Workforce|government|Environment\w*|Medicaid|DMV|unemployment|Employment|"
                               r"Revenue|Attorney General|Secretary of State)\b", re.I)

def state_agency(o):
    if GAZ is None:
        load_gazetteer()
    if not GAZ["state"]:
        return None
    m = GAZ["state"].match(o.strip())
    if m and STATE_AGENCY_NOUN.match(o.strip()[m.end():].lstrip()):
        return m.group(1)
    return None


def scope_of(*texts):
    """The scale a story reports, in its own words: "at least 17 states"."""
    for t in texts:
        m = SCOPE.search(t or "")
        if m:
            return " ".join(x for x in (m.group(1), m.group(2), m.group(3)) if x).lower()
    return ""


def victims_of(title, summary, watch, actors=()):
    """Headline victims first, then public-sector victims named in the text."""
    out = list(orgs_of(title, watch, actors))
    for v in gov_victims(title + ". " + (summary or "")):
        v = canon(v, watch)
        if v not in out:
            out.append(v)
    return out


def from_curated(path, cutoff, watch=()):
    """Hand-kept incidents for victims a source names only in its body. Every entry needs
    a type, org, date and an https source link; anything else is reported, not guessed."""
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    out, bad = [], 0
    for c in data.get("incidents", []):
        ok = (c.get("type") in ("breach", "outage") and c.get("org") and
              re.fullmatch(r"\d{4}-\d{2}-\d{2}", str(c.get("date", ""))) and
              str(c.get("url", "")).startswith("https://") and c.get("source"))
        if not ok:
            bad += 1
            continue
        if c["date"] < cutoff:
            continue
        e = {k: c[k] for k in ("type", "org", "date", "title", "url", "source") if c.get(k)}
        e["org"] = canon(e["org"], watch)    # canonical name and aliases from the first run
        e["curated"] = True
        e.setdefault("title", f"{c['org']} named in reporting")
        if c.get("scope"):
            e["scope"] = str(c["scope"])[:80]
        out.append(e)
    return out, bad


def from_brief(brief, watch):
    items = brief.get("items", []) if isinstance(brief, dict) else []
    names = {}
    for a in (brief.get("actors") or {}).values():   # registry: id -> name, aliases
        names[a.get("id")] = [a.get("name", "")] + list(a.get("aliases") or [])
    out = []
    for it in items:
        title = clean_title(it.get("title"))
        kind = classify(title)
        if not kind:
            continue
        m = it.get("match") or {}
        actors = []
        for aid, hits in (m.get("actors") or {}).items():
            actors += list(hits or []) + names.get(aid, [])
        url = str(it.get("url") or "")
        if not url.startswith(("https://", "http://")):
            continue
        d = parse_date(it.get("published")) or parse_date(it.get("first_seen")) or NOW
        snippet = clean_title(it.get("snippet") or "")
        scope = scope_of(title, snippet)
        for org in victims_of(title, snippet, watch, actors):
            e = {"type": kind, "org": org, "date": d.date().isoformat(), "title": title,
                 "url": url, "source": it.get("source") or ""}
            if scope:
                e["scope"] = scope
            out.append(e)
    return out


IMPACT = {"none": 0, "minor": 1, "major": 2, "critical": 3}

def from_status_pages(pages, cutoff):
    out, health = [], []
    for p in pages:
        if p.get("paused"):
            health.append({"name": p["name"], "state": "paused", "why": p["paused"]})
            continue
        try:
            data = fetch_json(p["url"].rstrip("/") + "/api/v2/incidents.json")
            n = 0
            for inc in data.get("incidents", []):
                if IMPACT.get(inc.get("impact"), 0) < IMPACT[p.get("min_impact", "critical")]:
                    continue
                d = parse_date(inc.get("started_at") or inc.get("created_at"))
                if not d or d.date().isoformat() < cutoff:
                    continue
                link = inc.get("shortlink") or p["url"]
                if not str(link).startswith(("https://", "http://")):
                    link = p["url"]
                out.append({"type": "outage", "org": p["name"], "date": d.date().isoformat(),
                            "title": clean_title(inc.get("name")) or "Critical incident",
                            "url": link, "source": f"{p['name']} status"})
                n += 1
            health.append({"name": p["name"], "state": "ok", "count": n})
        except Exception as e:
            health.append({"name": p["name"], "state": "fail", "why": f"{type(e).__name__}: {e}"[:160]})
            print(f"STATUS FAIL {p['name']}: {e}", file=sys.stderr)
    return out, health


def from_hibp(cutoff):
    data = fetch_json("https://haveibeenpwned.com/api/v3/breaches")
    out = []
    for b in data:
        added = str(b.get("AddedDate", ""))[:10]
        if added < cutoff or b.get("IsFabricated") or b.get("IsSpamList"):
            continue
        name = b.get("Name", "")
        out.append({"type": "breach", "org": b.get("Title") or name,
                    "date": str(b.get("BreachDate") or added)[:10],
                    "title": f"Added to Have I Been Pwned: {int(b.get('PwnCount') or 0):,} accounts",
                    "url": f"https://haveibeenpwned.com/PwnedWebsites#{name}",
                    "source": "Have I Been Pwned", "records": int(b.get("PwnCount") or 0)})
    return out

def from_headlines(items, watch, cutoff, only_org=None, only_type=None):
    """Turn feed items into events. Broad news covers every kind of outage (a hospital's
    phones, a city's 911 line), so an outage at an org outside the watchlist is marked
    _unwatched and only survives corroborate(). Breaches keep any named org."""
    names = {n for n, _ in watch}
    out = []
    for it in items:
        title = it["title"]
        kind = classify(title)
        if not kind or (only_type and kind != only_type):
            continue
        url = str(it.get("url") or "")
        d = it.get("date") or NOW
        if not url.startswith(("https://", "http://")) or d.date().isoformat() < cutoff:
            continue
        scope = scope_of(title, it.get("summary"))
        for org in victims_of(title, it.get("summary"), watch):
            if only_org and org != only_org:
                continue
            e = {"type": kind, "org": org, "date": d.date().isoformat(), "title": title,
                 "url": url, "source": it.get("source") or ""}
            if scope:
                e["scope"] = scope
            if kind == "outage":
                if org not in names:
                    e["_need"] = CORROBORATE
                elif re.search(r"(?i)\bdown\?", title):
                    e["_need"] = QUESTION_FLOOR
            out.append(e)
    return out


CORROBORATE = 3

QUESTION_FLOOR = 2   # "Is Zoom down?" on one SEO page is not an outage
BACKFILL_FLOOR = 2   # nor is one old article the backfill turned up

def corroborate(events):
    """Drop events whose distinct-outlet count is below what their sources required
    (_need): an org outside the watchlist needs CORROBORATE outlets that week, a bare
    "Is X down?" headline or a backfill hit needs 2. The FAA ground stop clears any floor;
    one local story about a clinic's phones does not. Survivors lose the mark, so later
    runs keep them like any other event."""
    out = []
    for e in events:
        need = int(e.pop("_need", 0) or 0)
        if int(e.get("sources") or 1) < need:
            continue
        out.append(e)
    return out


def news_url(f):
    return GNEWS + urllib.parse.quote(f["search"]) if "search" in f else f["url"]


def from_news(feeds, watch, cutoff):
    out, health = [], []
    for f in feeds:
        if f.get("paused"):
            health.append({"name": f["name"], "state": "paused", "why": f["paused"]})
            continue
        try:
            items = parse_feed(fetch_bytes(news_url(f), accept="application/rss+xml, application/atom+xml, */*;q=0.5"))
            for it in items:
                it["source"] = it["source"] or f.get("outlet") or f["name"]
            got = from_headlines(items, watch, cutoff)
            out += got
            health.append({"name": f["name"], "state": "ok", "count": len(got)})
        except Exception as e:
            health.append({"name": f["name"], "state": "fail", "why": f"{type(e).__name__}: {e}"[:160]})
            print(f"NEWS FAIL {f['name']}: {e}", file=sys.stderr)
    return out, health


GCP_STATUS = "https://status.cloud.google.com/"

def from_gcp(cutoff, src=GCP_STATUS + "incidents.json"):
    """Google Cloud's public incident history: high-severity incidents only."""
    out = []
    for inc in fetch_json(src):
        if str(inc.get("severity", "")).lower() != "high":
            continue
        d = parse_date(inc.get("begin") or inc.get("created"))
        if not d or d.date().isoformat() < cutoff:
            continue
        uri = str(inc.get("uri") or "")
        url = uri if uri.startswith("https://") else GCP_STATUS + uri.lstrip("/")
        desc = clean_title(inc.get("external_desc") or inc.get("service_name") or "High-severity incident")
        out.append({"type": "outage", "org": "Google Cloud", "date": d.date().isoformat(),
                    "title": desc[:200], "url": url, "source": "Google Cloud status"})
    return out


def backfill(watch, since, cutoff, pause=1.5, get=None):
    """One-time history: for each watchlist service and each year since `since`, search
    Google News for its outages. Only outages whose headline names that service count."""
    get = get or (lambda u: fetch_bytes(u, accept="application/rss+xml, */*;q=0.5"))
    if not re.fullmatch(r"\d{4}(?:-\d{2}-\d{2})?", since or ""):
        raise ValueError(f"backfill start must be YYYY or YYYY-MM-DD, got {since!r}")
    start = int(since[:4])
    out, fails, queries = [], [], 0
    for name, _ in watch:
        for year in range(start, NOW.year + 1):
            q = (f'"{name}" (outage OR "is down" OR "went down" OR "ground stop") '
                 f'after:{year}-01-01 before:{year + 1}-01-01')
            queries += 1
            try:
                out += from_headlines(parse_feed(get(GNEWS + urllib.parse.quote(q))), watch, cutoff,
                                      only_org=name, only_type="outage")
                for e in out:
                    e["_need"] = max(int(e.get("_need") or 0), BACKFILL_FLOOR)
            except Exception as e:
                fails.append(f"{name} {year}: {type(e).__name__}")
                print(f"BACKFILL FAIL {name} {year}: {e}", file=sys.stderr)
            if pause:
                time.sleep(pause)
    h = {"name": f"backfill since {start}", "state": "fail" if len(fails) == queries else "ok",
         "count": len(out)}
    if fails:
        h["why"] = f"{len(fails)} of {queries} searches failed, first: {fails[0]}"[:160]
    return out, [h]

# ---------------------------------------------------------------- merge
def fold(s):
    """Merge key for names: case and accents ignored, so Nestle and Nestl\u00e9 are one org."""
    return "".join(c for c in unicodedata.normalize("NFKD", s) if not unicodedata.combining(c)).lower()


def iso_week(d):
    y, w, _ = datetime.fromisoformat(d).isocalendar()
    return f"{y}-W{w:02d}"


def outlet_id(e):
    """Short id for the outlet that reported an event. Corroboration counts outlets, not
    URLs: the same Verge story reached through Google News and through The Verge's own feed
    is one source, and three articles from one site are one source."""
    who = e.get("source") or re.sub(r"^https?://(?:www\.)?([^/]+).*", r"\1", str(e.get("url", "")))
    return hashlib.sha1(fold(who).encode("utf-8")).hexdigest()[:8]


def merge(old, new, cutoff):
    """One event per (type, org, ISO week). Keeps the earliest headline. `sources` counts
    distinct outlets, and their ids are saved with the event (src) so the count stays exact
    across runs. `_need` (corroboration still required) takes the weakest requirement of any
    contributor, so an outage TONK INTEL's brief or a status page reported is never dropped
    for want of news coverage."""
    seen = {}
    for e in old + new:
        if not e.get("org") or str(e.get("date", "")) < cutoff:
            continue
        k = (e["type"], fold(e["org"]), iso_week(e["date"]))
        ids = set(e.get("src") or []) | {outlet_id(e)}
        need = int(e.get("_need") or (CORROBORATE if e.get("_unwatched") else 0))
        cur = seen.get(k)
        if cur is None:
            cur = seen[k] = {**e, "src": ids, "_need": need}
            # events saved before src existed carry only a count: trust it once
            cur["sources"] = max(int(e.get("sources") or 1), len(ids))
            continue
        added = ids - cur["src"]
        cur["src"] |= added
        cur["sources"] += len(added)
        cur["_need"] = min(cur["_need"], need)
        if e["date"] < cur["date"]:
            cur.update(date=e["date"], title=e["title"], url=e["url"], source=e["source"])
        if e.get("records") and not cur.get("records"):
            cur["records"] = e["records"]
        if e.get("scope") and not cur.get("scope"):
            cur["scope"] = e["scope"]
        if e.get("curated"):
            cur["curated"] = True
    events = sorted(seen.values(), key=lambda e: (e["date"], e["org"].lower()), reverse=True)
    for e in events:
        e["src"] = sorted(e["src"])[:50]
        e.pop("_unwatched", None)
        if not e["_need"]:
            e.pop("_need")
    return events

def from_feed_text(e):
    """Was this saved event read off a headline (and so re-checkable), rather than a status
    page, Google Cloud, HIBP or the curated file?"""
    src = str(e.get("source") or "")
    return not (src.endswith(" status") or src == "Have I Been Pwned" or e.get("curated"))


def recheck(old, watch):
    """Hold saved events to today's rules: names are re-normalized ("Nasa" becomes NASA),
    and an event read off a headline is dropped when the headline no longer classifies as
    that type ("outage was not a cyber attack" is not a breach). Status pages, HIBP and
    curated entries aren't headline guesses and are kept as they are."""
    out = []
    for e in old:
        e = dict(e, org=canon(e.get("org", ""), watch))
        if from_feed_text(e):
            t = e.get("title", "")
            if classify(t) != e.get("type"):
                continue
            # the org must still come out of the headline, unless it's a state or agency
            # the text named (those aren't in the headline by nature): this clears artifacts
            # like "TipTales Corporation Issues Notice of" left by older rules
            if e["org"] not in victims_of(t, "", watch) and not is_gov_name(e["org"]):
                continue
        out.append(e)
    return out


def is_gov_name(o):
    if GAZ is None:
        load_gazetteer()
    return o in STATE_NAMES or o in set(GAZ_NAMES.values())

# ---------------------------------------------------------------- main
def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--brief", default=BRIEF_URL, help="brief.json path or URL")
    ap.add_argument("--status", default=str(ROOT / "pipeline" / "status_pages.json"))
    ap.add_argument("--no-status", action="store_true")
    ap.add_argument("--hibp", action="store_true")
    ap.add_argument("--news", default=str(ROOT / "pipeline" / "news_feeds.json"))
    ap.add_argument("--no-news", action="store_true")
    ap.add_argument("--no-gcp", action="store_true")
    ap.add_argument("--curated", default=str(ROOT / "pipeline" / "curated.json"))
    ap.add_argument("--backfill-since", metavar="YYYY", help="one-time outage history from news")
    ap.add_argument("--watch", default=str(ROOT / "pipeline" / "watchlist.json"))
    ap.add_argument("--out", default=str(ROOT / "site" / "data" / "events.json"))
    a = ap.parse_args(argv)

    cutoff = (NOW - timedelta(days=KEEP_DAYS)).date().isoformat()
    watch = load_watch(a.watch)
    new, health = [], []

    try:
        got = from_brief(fetch_json(a.brief), watch)
        new += got
        health.append({"name": "TONK INTEL brief", "state": "ok", "count": len(got)})
    except Exception as e:
        health.append({"name": "TONK INTEL brief", "state": "fail", "why": f"{type(e).__name__}: {e}"[:160]})
        print(f"SOURCE FAIL brief: {e}", file=sys.stderr)

    if not a.no_status:
        try:
            pages = json.loads(Path(a.status).read_text(encoding="utf-8"))["pages"]
            got, h = from_status_pages(pages, cutoff)
            new += got
            health += h
        except Exception as e:
            health.append({"name": "status pages", "state": "fail", "why": str(e)[:160]})

    if not a.no_news:
        try:
            feeds = json.loads(Path(a.news).read_text(encoding="utf-8"))["feeds"]
            got, h = from_news(feeds, watch, cutoff)
            new += got
            health += h
        except Exception as e:
            health.append({"name": "news feeds", "state": "fail", "why": str(e)[:160]})

    if not a.no_gcp:
        try:
            got = from_gcp(cutoff)
            new += got
            health.append({"name": "Google Cloud status", "state": "ok", "count": len(got)})
        except Exception as e:
            health.append({"name": "Google Cloud status", "state": "fail", "why": f"{type(e).__name__}: {e}"[:160]})
            print(f"SOURCE FAIL gcp: {e}", file=sys.stderr)

    if a.backfill_since:
        try:
            got, h = backfill(watch, a.backfill_since, cutoff)
            new += got
            health += h
        except Exception as e:
            health.append({"name": "backfill", "state": "fail", "why": str(e)[:160]})

    if Path(a.curated).exists():
        try:
            got, bad = from_curated(a.curated, cutoff, watch)
            new += got
            h = {"name": "curated", "state": "ok", "count": len(got)}
            if bad:
                h["why"] = f"{bad} entries skipped: need type, org, YYYY-MM-DD date, https url, source"
            health.append(h)
        except Exception as e:
            health.append({"name": "curated", "state": "fail", "why": f"{type(e).__name__}: {e}"[:160]})

    if a.hibp:
        try:
            got = from_hibp(cutoff)
            new += got
            health.append({"name": "Have I Been Pwned", "state": "ok", "count": len(got)})
        except Exception as e:
            health.append({"name": "Have I Been Pwned", "state": "fail", "why": f"{type(e).__name__}: {e}"[:160]})
            print(f"SOURCE FAIL hibp: {e}", file=sys.stderr)

    out = Path(a.out)
    old = []
    if out.exists():
        try:
            old = json.loads(out.read_text(encoding="utf-8")).get("events", [])
        except (ValueError, AttributeError):
            old = []
    old = recheck(old, watch)
    if not new and not any(h["state"] == "ok" for h in health):
        print("every source failed; keeping the existing events file", file=sys.stderr)
        events = merge(old, [], cutoff)
    else:
        events = merge(old, new, cutoff)
    events = corroborate(events)
    for e in events:
        al = aliases_of(e["org"], watch)
        if al:
            e["aliases"] = al
        else:
            e.pop("aliases", None)

    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps({"_v": 1, "updated": NOW.isoformat(timespec="seconds"),
                               "health": health, "events": events},
                              indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
    nb = sum(e["type"] == "breach" for e in events)
    for h in health:
        print(f"{h['state'].upper():6} {h['name']}" + (f" ({h['count']})" if "count" in h else "")
              + (f" - {h['why']}" if "why" in h else ""), file=sys.stderr)
    print(f"{len(events)} events ({nb} breach, {len(events) - nb} outage) -> {out}", file=sys.stderr)


if __name__ == "__main__":
    main()
