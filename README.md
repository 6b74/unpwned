# What hasn't been pwned

The inverse of a breach lookup. Type a company, a service or a household object and it tells you
whether it has been pwned or gone down, or, rarely, neither yet. Satire with real incidents in it.

## How it works

```
intel.6b74.dev/data/brief.json ─┐
news feeds (Google News, RSS) ──┤
status pages, Google Cloud ─────┼─> pipeline/events.py ─> site/data/events.json ─> site/index.html
HIBP breach catalog ────────────┘
```

- **site/index.html** is the whole page: vanilla HTML, CSS and JS, no build step. It carries a
  hand-curated catalog of well-known breaches and major outages, and merges `data/events.json`
  on top when it is served next to it. Without that file (for example on claude.ai) it still works.
- **pipeline/events.py** reads the TONK INTEL brief and pulls breach and outage headlines out of it,
  names the victim from the headline, and never takes an actor the brief already matched as the
  victim. It adds critical incidents from the status pages in `pipeline/status_pages.json` and
  recent HIBP additions. One event per type, org and ISO week, kept five years. `sources` counts distinct outlets (their
  ids are saved with the event, so the count stays exact across runs); a bare "Is X down?" headline
  or a backfill hit needs 2 outlets. Stdlib only.
- **pipeline/news_feeds.json** holds Google News searches and tech outlet feeds. Downdetector has
  no public API, but its spikes turn into "Is X down?" stories within the hour, so news is the
  stand-in. Outages count for watchlist services, and for any other org once 3 distinct outlets
  report it in the same week (a nationwide ground stop qualifies, one local story does not).
  Ground stops count as outages; power, weather, staffing and security-threat ones are dropped.
- **pipeline/gazetteer.json** lists US states and federal agencies. Campaign stories name their
  victims in the text ("The Texas Workforce Commission has confirmed a cyber incident"), so the
  pipeline reads headline and snippet for these names, as victims only (never the agency running
  the probe, a regulator a company filed with, or a state's own department mistaken for a federal
  one). A headline list ("Texas, Maryland confirm ...") becomes one event per victim, and the scale
  a story reports ("at least 17 states") rides along on each.
- **pipeline/curated.json** holds victims a source names only in its article body, which feeds
  never see. Every entry needs a type, org, date, an https link and the source; only add names the
  linked article prints.
- Saved events are re-checked every run: names are re-normalized, and an event read off a
  headline is dropped when today's rules no longer classify it that way.
- **pipeline/watchlist.json** maps aliases onto one display name ("Microsoft 365", "Outlook" ->
  Microsoft). A watchlist name only counts when it is the headline's subject.
- **.github/workflows/events.yml** runs every 6 hours, 30 minutes after TONK INTEL's build,
  commits the events file and publishes `site/` to GitHub Pages.

Every source fails soft: a dead one shows as `fail` in the `health` block of `events.json` and
never breaks the build. If every source fails, the existing events are kept.

## Page layout

Survival first: search and verdict (with PWNED / UP badges), the hall of the unpwned, Updetector
(one flatline per service, a spike per major outage, the flat tail is the current streak), the
latest six wire headlines, then the control group: the biggest breaches and the full catalog
(curated classics by default, 20 rows, with pills for wire, billion club and all; search always
covers everything). Auto / Light / Dark theme buttons in the footer.

## Searching

- A search matching several different names ("american") asks which one.
- An exact name shows that org, with longer names containing the word as related links.
- No match by name falls back to incidents whose headline mentions it ("unemployment").
- Two-letter US state codes expand ("MD" searches Maryland).

## Run it

```bash
for t in pipeline/tests/test_*.py; do python3 "$t" || exit 1; done
python3 pipeline/events.py --hibp                     # live, writes site/data/events.json
python3 pipeline/events.py --brief path/to/brief.json --no-status --out /tmp/events.json
python3 -m http.server -d site 8000                   # the page fetches data/events.json, so serve it
```

## Setup

1. Settings > Pages > Source: GitHub Actions.
2. Optional custom domain: add a `site/CNAME` file and the DNS record.
3. Actions > events > Run workflow, then check the `health` block in `site/data/events.json`.
4. Once, for outage history: Run workflow with `backfill_since` set to a year (for example 2022).
   It searches news per watchlist service per year, takes a few minutes, and the results are kept
   by every later run.

## Data notes

- Built-in figures are rounded public estimates. "Not pwned" means "not in this data".
- Survival odds and time-to-pwn are invented, deterministically, from the name typed.
- HIBP data is CC BY 4.0 (Troy Hunt). Not affiliated with Have I Been Pwned or Downdetector.
