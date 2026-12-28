
#!/usr/bin/env python3
"""Corruption Watch Collector.

Collects corruption-related Philippine news reports from RSS/Atom feeds
and optional historical archive feeds.

Outputs:
    site/data/live-events.json
    pipeline/data/review.json

Historical coverage:
    January 1, 2024 onward (configurable below).

Usage:
    python3 collect.py
    python3 collect.py --history
    python3 collect.py --file archive.xml
    python3 collect.py --file archive1.xml --file archive2.xml
"""

import argparse
import datetime
import hashlib
import html
import json
import os
import re
import sys
import time
import unicodedata
import urllib.request
import xml.etree.ElementTree as ET

from email.utils import parsedate_to_datetime
from pathlib import Path


HERE = Path(__file__).parent
UA = "CorruptionWatchPrototype/0.5"

HISTORY_START = datetime.date(2024, 1, 1)
FILTER_VERSION = 4


# ---------------------------------------------------------------------
# RELEVANCE RULES
# ---------------------------------------------------------------------

RELEVANT = re.compile(
    r"\b("
    r"corrupt\w*|graft|malversation|plunder|"
    r"kickback\w*|brib\w*|bribe[- ]taking|"
    r"extortion|embezzl\w*|misappropriat\w*|"
    r"money laundering|ill[- ]gotten wealth|"
    r"unexplained wealth|"

    r"fraudulent procurement|procurement fraud|"
    r"government fraud|public funds fraud|"
    r"falsif\w+|forgery|forged document\w*|"

    r"bid[- ]rigging|bid[- ]fixing|bid manipulation|"
    r"procurement scam|procurement irregularit\w*|"
    r"contract irregularit\w*|contract anomaly|"
    r"contract overpricing|project overpricing|"
    r"overpric\w+|"

    r"ghost (?:project|flood|road|bridge|school|"
    r"employee|delivery|payroll)\w*|"
    r"pork[- ]barrel scam|"
    r"unliquidated funds|"
    r"misuse of (?:public )?(?:funds|money|resources)|"
    r"diversion of (?:public )?funds|"
    r"illegal disbursement|illegal use of public funds|"
    r"questionable spending|questionable transactions|"
    r"disallowed expenditure|notice of disallowance|"
    r"irregular disbursement|"

    r"audit finding\w*|"
    r"COA disallowance|COA flags|COA finds|"
    r"commission on audit.*(?:disallow|flag|anomal|irregular|"
    r"questionable|misuse|overpric|funds)|"

    r"corruption allegation\w*|"
    r"bribery allegation\w*|"
    r"graft allegation\w*|"
    r"corruption probe|graft probe|bribery probe|"
    r"corruption investigation|graft investigation|"
    r"kickback scheme|funneling of public funds|"
    r"misuse of government funds|"
    r"conflict of interest|"
    r"illegal collection|unlawful collection|"
    r"public funds misuse|"
    r"flood[- ]control scam|"
    r"flood[- ]control anomal\w*|"
    r"procurement anomaly|government contract anomaly|"
    r"public works anomaly|project implementation anomaly"
    r")\b",
    re.I
)


REVIEW_CANDIDATE = re.compile(
    r"\b("
    r"COA|commission on audit|ombudsman|sandiganbayan|"
    r"audit|procurement|bidding|contractor|government contract|"
    r"public funds|government funds|national budget|"
    r"flood control|infrastructure project|public works|"
    r"department of public works|DPWH|PhilGEPS|pork barrel|"
    r"unliquidated|substandard|ghost project|"
    r"overpricing|irregularity|anomaly|"
    r"government official|public official|"
    r"misuse|mismanagement|questionable spending|"
    r"disallowed expenditure|notice of disallowance|"
    r"bid manipulation|project cost|contract award|"
    r"government spending|government project|"
    r"public infrastructure|budget allocation|"
    r"project implementation|fund utilization|"
    r"public expenditure|government transaction|"
    r"bribery|bribe|kickback|graft|malversation|"
    r"corruption|embezzlement|fraud|falsification|"
    r"public-private partnership|PPP project"
    r")\b",
    re.I
)


# ---------------------------------------------------------------------
# CLASSIFICATION
# ---------------------------------------------------------------------

CATS = [
    ("Bribery or extortion",
     r"brib\w+|extortion|kotong|payola|kickback"),

    ("Audit finding",
     r"commission on audit|\bCOA\b|unliquidated|"
     r"audit finding|audit report|disallowed expenditure|"
     r"notice of disallowance"),

    ("Ghost or substandard project",
     r"ghost|substandard|incomplete project|non-?existent project"),

    ("Procurement irregularity",
     r"over-?pric\w+|procurement|bidding|bid[- ]rigging|"
     r"contract irregularit\w+|contract anomaly"),

    ("Graft or malversation",
     r"graft|malversation|plunder|kickback|misuse of|"
     r"corrupt\w*|anomal\w+|irregularit\w+|embezzl\w*|"
     r"fraud|misappropriat\w*"),
]


STAGES = [
    ("Resolved",
     r"\bconvict\w+|\bacquit\w+|\bdismiss\w+ (?:the )?"
     r"(?:case|charges?)|\bcleared\b|\bexonerat\w+"),

    ("Charged in court",
     r"\bcharged\b|\bindict\w+|\barraign\w+|"
     r"\bfiles? (?:graft|plunder|malversation) (?:charges?|case)|"
     r"\bwarrant\b"),

    ("Complaint filed",
     r"complaint|\bfiled (?:a )?case|\bpetition\b|"
     r"\binvestigat\w*|\bprobe\b"),
]


STOP_NAMES = {
    "real", "pilar", "rizal", "bataan", "mabini", "talisay",
    "carmen", "victoria", "santa", "san", "pio", "norte",
    "sur", "oriental", "occidental", "city", "island", "islands"
}


# ---------------------------------------------------------------------
# NORMALIZATION AND LOCATION MATCHING
# ---------------------------------------------------------------------

def norm(s):
    s = unicodedata.normalize("NFKD", s).encode(
        "ascii", "ignore"
    ).decode().lower()

    s = re.sub(r"\bcity of ([a-z0-9 ]+)", r"\1 city", s)

    s = re.sub(
        r"\b(sta|sto)\.?(?=\s)",
        lambda m: "santa" if m.group(1) == "sta" else "santo",
        s
    )

    s = re.sub(r"[^a-z0-9 ]+", " ", s)
    return re.sub(r"\s+", " ", s).strip()


def build_gazetteer(places):
    gaz = {}

    for c, v in places["cities"].items():
        full = norm(v["n"])
        bare = re.sub(r" city$", "", full)

        gaz.setdefault(full, []).append(
            ("c", c, v["p"], v["r"])
        )

        if bare != full:
            gaz.setdefault(bare, []).append(
                ("c", c, v["p"], v["r"])
            )

    for p, v in places["provs"].items():
        gaz.setdefault(norm(v["n"]), []).append(
            ("p", None, p, v["r"])
        )

    names = sorted(
        (
            n for n in gaz
            if len(n) >= 4 and n not in STOP_NAMES
        ),
        key=len,
        reverse=True
    )

    rx = re.compile(
        r"(?<![a-z0-9])(" +
        "|".join(re.escape(n) for n in names) +
        r")(?![a-z0-9])"
    )

    return gaz, rx


def find_place(text, gaz, rx):
    """Return (region, province, city, confidence)."""

    t = " " + norm(text) + " "
    hits = list(dict.fromkeys(
        m.group(1) for m in rx.finditer(t)
    ))

    hits = [
        h for h in hits
        if not any(h != other and h in other for other in hits)
    ]

    provs_mentioned = {
        p
        for h in hits
        for (level, city, p, region) in gaz[h]
        if level == "p"
    }

    for h in hits:
        candidates = [x for x in gaz[h] if x[0] == "c"]

        if len(candidates) == 1:
            x = candidates[0]
            confidence = "high" if len(gaz[h]) == 1 else "medium"
            return x[3], x[2], x[1], confidence

        if len(candidates) > 1:
            narrowed = [
                x for x in candidates
                if x[2] in provs_mentioned
            ]

            if len(narrowed) == 1:
                x = narrowed[0]
                return x[3], x[2], x[1], "medium"

    for h in hits:
        province_candidates = [
            x for x in gaz[h] if x[0] == "p"
        ]

        if len(province_candidates) == 1:
            x = province_candidates[0]
            return x[3], x[2], None, "medium"

    return None, None, None, "none"


def first(rules, text, default):
    for name, pattern in rules:
        if re.search(pattern, text, re.I):
            return name
    return default


# ---------------------------------------------------------------------
# FILE AND FEED HANDLING
# ---------------------------------------------------------------------

def load_json(path, default):
    try:
        with open(path, encoding="utf-8") as f:
            return json.load(f)
    except (OSError, json.JSONDecodeError):
        return default


def fetch(url):
    req = urllib.request.Request(
        url,
        headers={
            "User-Agent": UA,
            "Accept": (
                "application/rss+xml, application/atom+xml, "
                "application/xml, text/xml"
            )
        }
    )

    with urllib.request.urlopen(req, timeout=30) as response:
        return response.read()


def local_name(tag):
    return tag.rsplit("}", 1)[-1].lower()


def child_text(element, names):
    for child in element:
        if local_name(child.tag) in names:
            return "".join(child.itertext()).strip()
    return ""


def parse_date(value):
    """Return an ISO date, or None if no valid date is available."""

    if not value:
        return None

    try:
        dt = parsedate_to_datetime(value)

        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=datetime.timezone.utc)

        return dt.astimezone(
            datetime.timezone(datetime.timedelta(hours=8))
        ).date().isoformat()

    except Exception:
        pass

    try:
        dt = datetime.datetime.fromisoformat(
            value.replace("Z", "+00:00")
        )

        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=datetime.timezone.utc)

        return dt.astimezone(
            datetime.timezone(datetime.timedelta(hours=8))
        ).date().isoformat()

    except Exception:
        return None


def clean_text(value):
    value = html.unescape(value or "")
    value = re.sub(r"<[^>]+>", " ", value)
    return re.sub(r"\s+", " ", value).strip()


def parse(xml_bytes):
    """Parse RSS or Atom entries."""

    root = ET.fromstring(xml_bytes)

    for item in root.iter():
        tag = local_name(item.tag)

        if tag not in ("item", "entry"):
            continue

        title = clean_text(child_text(item, {"title"}))

        if tag == "item":
            url = child_text(item, {"link"})
            date_value = child_text(
                item, {"pubdate", "date", "published"}
            )
            desc = child_text(
                item, {"description", "encoded", "summary"}
            )

        else:
            url = ""

            for child in item:
                if local_name(child.tag) == "link":
                    href = child.attrib.get("href", "")
                    rel = child.attrib.get("rel", "alternate")

                    if href and rel == "alternate":
                        url = href
                        break

                    if href and not url:
                        url = href

            date_value = child_text(
                item, {"published", "updated"}
            )

            desc = child_text(
                item, {"summary", "content"}
            )

        desc = clean_text(desc)[:1000]

        if title and url:
            yield {
                "title": title,
                "desc": desc,
                "url": url.strip(),
                "date": parse_date(date_value)
            }


# ---------------------------------------------------------------------
# DEDUPLICATION
# ---------------------------------------------------------------------

def tokens(s):
    return {
        word for word in re.findall(r"[a-z0-9]+", s.lower())
        if len(word) > 3
    }


def event_id(url):
    return hashlib.sha1(url.encode()).hexdigest()[:10]


def merge_duplicate(events, rec):
    """Merge only strong headline matches for the same mapped location."""

    for existing in events:
        if (
            existing.get("p") != rec.get("p")
            or existing.get("c") != rec.get("c")
        ):
            continue

        try:
            days = abs((
                datetime.date.fromisoformat(existing["d"])
                - datetime.date.fromisoformat(rec["d"])
            ).days)
        except (ValueError, KeyError, TypeError):
            continue

        if days > 1:
            continue

        a = tokens(existing.get("t", ""))
        b = tokens(rec.get("t", ""))

        similarity = (
            len(a & b) / len(a | b)
            if a and b else 0
        )

        if similarity < 0.75:
            continue

        urls = existing.setdefault(
            "urls",
            [existing["url"]] if existing.get("url") else []
        )

        if rec["url"] not in urls:
            urls.append(rec["url"])

        existing["src"] = len(urls)
        return True

    return False


# ---------------------------------------------------------------------
# RECORD PROCESSING
# ---------------------------------------------------------------------

def make_review(item, outlet, tier, reason):
    return {
        "t": item["title"],
        "summary": item["desc"],
        "url": item["url"],
        "d": item["date"],
        "outlet": outlet,
        "tier": tier,
        "why": reason
    }


def process_item(
    item,
    outlet,
    tier,
    gaz,
    rx,
    events,
    review_by_url,
    coverage,
    previous_scanned
):
    url = item["url"]
    title = item["title"]
    desc = item["desc"]
    date_value = item["date"]

    text = title + ". " + desc

    # Missing dates must never be silently replaced with today's date.
    if not date_value:
        if REVIEW_CANDIDATE.search(text) or RELEVANT.search(text):
            review_by_url[url] = make_review(
                item,
                outlet,
                tier,
                "missing or invalid publication date"
            )
        return

    try:
        publication_date = datetime.date.fromisoformat(date_value)
    except ValueError:
        return

    if publication_date < HISTORY_START:
        return

    r, p, c, conf = find_place(text, gaz, rx)

    key = c or p

    if key and url not in previous_scanned:
        coverage[key] = coverage.get(key, 0) + 1

    is_relevant = bool(RELEVANT.search(text))

    if not is_relevant:
        if REVIEW_CANDIDATE.search(text):
            review_by_url[url] = make_review(
                item,
                outlet,
                tier,
                "potentially relevant; manual screening required"
            )
        return

    rec = {
        "id": event_id(url),
        "d": date_value,
        "r": r,
        "p": p,
        "c": c,
        "cat": first(
            CATS,
            text,
            "Graft or malversation"
        ),
        "st": first(
            STAGES,
            text,
            "Allegation"
        ),
        "tier": tier,
        "outlet": outlet,
        "t": title,
        "summary": desc,
        "url": url,
        "urls": [url],
        "src": 1,
        "conf": conf
    }

    # A strong match without a province is not ready for the map.
    if not p:
        review_by_url[url] = dict(
            rec,
            why="no reliable Philippine location found"
        )
        return

    if conf == "medium":
        review_by_url[url] = dict(
            rec,
            why="location needs manual verification"
        )
    else:
        review_by_url.pop(url, None)

    if not merge_duplicate(events, rec):
        events.append(rec)


# ---------------------------------------------------------------------
# MAIN
# ---------------------------------------------------------------------

def main():
    parser = argparse.ArgumentParser(
        description="Collect corruption-related news reports."
    )

    parser.add_argument(
        "--file",
        action="append",
        default=[],
        help="Import an RSS/Atom XML file. Can be used multiple times."
    )

    parser.add_argument(
        "--history",
        action="store_true",
        help="Also collect feeds with a history_url in feeds.json."
    )

    args = parser.parse_args()

    places = load_json(HERE / "data/places.json", None)

    if not places:
        raise RuntimeError("Could not load data/places.json")

    gaz, rx = build_gazetteer(places)

    out_path = Path(
        os.environ.get("LIVE_OUT_DIR", HERE / "data")
    ) / "live-events.json"

    review_path = HERE / "data/review.json"

    out_path.parent.mkdir(parents=True, exist_ok=True)

    old = load_json(
        out_path,
        {
            "events": [],
            "coverage": {},
            "scanned": []
        }
    )

    old_review = load_json(review_path, [])

    # Retain existing valid events within the historical window.
    events = []

    for event in old.get("events", []):
        try:
            d = datetime.date.fromisoformat(event.get("d", ""))
        except (ValueError, TypeError):
            continue

        if d >= HISTORY_START:
            events.append(event)

    review_by_url = {
        item.get("url"): item
        for item in old_review
        if item.get("url")
    }

    coverage = dict(old.get("coverage", {}))
    previous_scanned = set(old.get("scanned", []))
    scanned = set(previous_scanned)

    feeds = load_json(HERE / "feeds.json", [])
    sources = []

    # Local XML files can be imported independently of RSS feeds.
    for filename in args.file:
        path = Path(filename)

        if not path.is_absolute():
            path = Path.cwd() / path

        if not path.exists():
            print(
                "file failed:",
                str(path),
                "not found",
                file=sys.stderr
            )
            continue

        try:
            sources.append((
                path.name,
                "National outlet",
                path.read_bytes()
            ))
            print("file loaded:", path.name)

        except OSError as error:
            print(
                "file failed:",
                path.name,
                str(error),
                file=sys.stderr
            )

    # If no local files were supplied, collect configured feeds.
    if not args.file:
        for feed in feeds:
            urls = [feed.get("url")]

            if args.history and feed.get("history_url"):
                urls.append(feed["history_url"])

            for feed_url in urls:
                if not feed_url:
                    continue

                try:
                    xml = fetch(feed_url)

                    print("feed ok:", feed["name"])

                    sources.append((
                        feed["name"],
                        feed.get("tier", "National outlet"),
                        xml
                    ))

                    time.sleep(2)

                except Exception as error:
                    print(
                        "feed failed:",
                        feed["name"],
                        str(error),
                        file=sys.stderr
                    )

    new_urls = set()

    for outlet, tier, xml in sources:
        try:
            for item in parse(xml):
                url = item["url"]

                if not url or url in new_urls:
                    continue

                new_urls.add(url)
                scanned.add(url)

                process_item(
                    item,
                    outlet,
                    tier,
                    gaz,
                    rx,
                    events,
                    review_by_url,
                    coverage,
                    previous_scanned
                )

        except ET.ParseError as error:
            print(
                "XML parse failed:",
                outlet,
                str(error),
                file=sys.stderr
            )

    # Keep only records within the selected historical period.
    events = [
        event for event in events
        if event.get("d", "") >= HISTORY_START.isoformat()
    ]

    events.sort(
        key=lambda event: event.get("d", ""),
        reverse=True
    )

    review = []

    for item in review_by_url.values():
        date_value = item.get("d")

        if not date_value:
            review.append(item)
            continue

        try:
            d = datetime.date.fromisoformat(date_value)
        except ValueError:
            review.append(item)
            continue

        if d >= HISTORY_START:
            review.append(item)

    review.sort(
        key=lambda item: item.get("d") or "",
        reverse=True
    )

    # Keep the stored URL history bounded.
    scanned_list = sorted(scanned)

    if len(scanned_list) > 20000:
        scanned_list = scanned_list[-20000:]

    output = {
        "asof": datetime.date.today().isoformat(),
        "sample": False,
        "events": events,
        "coverage": coverage,
        "scanned": scanned_list,
        "filter_version": FILTER_VERSION,
        "history_start": HISTORY_START.isoformat()
    }

    with open(out_path, "w", encoding="utf-8") as file:
        json.dump(
            output,
            file,
            separators=(",", ":"),
            ensure_ascii=False
        )

    with open(review_path, "w", encoding="utf-8") as file:
        json.dump(
            review,
            file,
            indent=1,
            ensure_ascii=False
        )

    print()
    print("Collection complete.")
    print("Historical start:", HISTORY_START.isoformat())
    print("Live events:", len(events))
    print("For manual review:", len(review))
    print("New URLs scanned:", len(new_urls))
    print("Total stored URLs:", len(scanned_list))


if __name__ == "__main__":
    main()
