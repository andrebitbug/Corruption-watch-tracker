
#!/usr/bin/env python3
"""Corruption watch collector.

Reads RSS/Atom feeds listed in feeds.json, keeps items that look corruption-related,
tags type, stage and place with plain rules (no AI needed for the first version),
and writes data/live-events.json for the map page plus data/review.json for items
a person should check.

Only headline, link, date and the feed's own short summary are read. Nothing else
is fetched from the outlet.

Usage:  python3 collect.py
        python3 collect.py --file x.xml
"""
import json
import os
import re
import sys
import time
import html
import hashlib
import unicodedata
import datetime
import urllib.request
import xml.etree.ElementTree as ET

from email.utils import parsedate_to_datetime
from pathlib import Path

HERE = Path(__file__).parent
UA = "CorruptionWatchPrototype/0.2"
KEEP_DAYS = 400

# ---- relevance rules ---------------------------------------------------------

# Strong indicators: qualifying headlines/descriptions can be published.
RELEVANT = re.compile(
    r"\b("
    r"corrupt\w*|graft|malversation|plunder|"
    r"kickback\w*|brib\w*|extortion|embezzl\w*|"
    r"misappropriat\w*|"
    r"bid[- ]rigging|bid[- ]fixing|"
    r"overpric\w+|ghost (?:project|flood|road|bridge|school|employee)\w*|"
    r"unexplained wealth|ill[- ]gotten wealth|"
    r"pork[- ]barrel scam|pork barrel scam|"
    r"unliquidated funds|misuse of (?:funds|public funds)|"
    r"diversion of (?:public )?funds|"
    r"falsif\w+|"
    r"illegal disbursement|"
    r"commission on audit (?:flags|finds|uncovers|reports|questions)|"
    r"\bCOA\b.{0,70}\b(?:flags|finds|uncovers|questions|irregularit\w+|anomal\w+)\b|"
    r"\b(?:flags|finds|uncovers|questions)\b.{0,70}\bCOA\b|"
    r"ombudsman.{0,70}\b(?:charges?|files?|probes?|investigat\w*|indicts?)\b|"
    r"sandiganbayan.{0,70}\b(?:charges?|convicts?|acquits?|indicts?)\b|"
    r"procurement.{0,70}\b(?:anomal\w+|irregularit\w+|overpric\w+|scam)\b|"
    r"bidding.{0,70}\b(?:anomal\w+|irregularit\w+|rigged|manipulat\w*)\b|"
    r"flood[- ]control.{0,70}\b(?:scam|anomal\w+|ghost|overpric\w+|irregularit\w+)\b"
    r")\b",
    re.I
)

# Weaker indicators: send to review instead of automatically publishing.
REVIEW_CANDIDATE = re.compile(
    r"\b("
    r"COA|commission on audit|ombudsman|sandiganbayan|"
    r"audit finding|audit report|procurement|bidding|"
    r"contractor|government contract|public funds|"
    r"flood control|PhilGEPS|pork barrel|"
    r"irregularit\w*|anomal\w*|overpric\w*|"
    r"unliquidated|substandard|ghost project"
    r")\b",
    re.I
)

CATS = [
    ("Bribery or extortion",
     r"brib\w+|extortion|kotong|payola|kickback"),
    ("Audit finding",
     r"commission on audit|\bCOA\b|unliquidated|audit finding"),
    ("Ghost or substandard project",
     r"ghost|substandard|incomplete project|non-?existent project"),
    ("Procurement irregularity",
     r"over-?pric\w+|procurement.{0,70}(?:anomal|irregular)|"
     r"bidding.{0,70}(?:anomal|irregular|rigged)|bid[- ]rigging"),
    ("Graft or malversation",
     r"graft|malversation|plunder|kickback|misuse of|"
     r"corrupt\w*|anomal\w+|irregularit\w+|embezzl\w*"),
]

STAGES = [
    ("Resolved",
     r"\bconvict\w+|\bacquit\w+|\bdismiss\w+ (?:the )?"
     r"(?:case|charges?)|\bcleared\b|\bexonerat\w+"),
    ("Charged in court",
     r"\bcharged\b|\bindict\w+|\barraign\w+|sandiganbayan|"
     r"\bfiles? (?:graft|plunder|malversation) (?:charges?|case)|"
     r"\bwarrant\b"),
    ("Complaint filed",
     r"complaint|\bfiled (?:a )?case|\bpetition\b|"
     r"\bombudsman\b|\binvestigat\w*|\bprobe\b"),
]

STOP_NAMES = {
    "real", "pilar", "rizal", "bataan", "mabini", "talisay",
    "carmen", "victoria", "santa", "san", "pio", "norte",
    "sur", "oriental", "occidental", "city", "island", "islands"
}


# ---- normalization and location matching ------------------------------------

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
    s = re.sub(r"\s+", " ", s).strip()

    return s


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


def find_place(text, gaz, rx, places):
    """Return (r,p,c,confidence). c or p may be None."""

    t = " " + norm(text) + " "
    hits = []

    for m in rx.finditer(t):
        hits.append(m.group(1))

    hits = list(dict.fromkeys(hits))

    hits = [
        h for h in hits
        if not any(h != o and h in o for o in hits)
    ]

    provs_mentioned = {
        p
        for h in hits
        for (lv, c, p, r) in gaz[h]
        if lv == "p"
    }

    best = None

    for h in hits:
        cands = [x for x in gaz[h] if x[0] == "c"]

        if len(cands) == 1:
            best = cands[0]
            conf = "high" if len(gaz[h]) == 1 else "medium"
            break

        if len(cands) > 1:
            narrowed = [
                x for x in cands
                if x[2] in provs_mentioned
            ]

            if len(narrowed) == 1:
                best = narrowed[0]
                conf = "medium"
                break

    if best:
        return best[3], best[2], best[1], conf

    for h in hits:
        pc = [x for x in gaz[h] if x[0] == "p"]

        if len(pc) == 1:
            return pc[0][3], pc[0][2], None, "medium"

    return None, None, None, "none"


def first(rules, text, default):
    for name, pat in rules:
        if re.search(pat, text, re.I):
            return name

    return default


# ---- feed handling -----------------------------------------------------------

def fetch(url):
    req = urllib.request.Request(
        url,
        headers={
            "User-Agent": UA,
            "Accept": "application/rss+xml, application/atom+xml, application/xml"
        }
    )

    with urllib.request.urlopen(req, timeout=30) as r:
        return r.read()


def local_name(tag):
    """Remove an XML namespace from a tag name."""
    return tag.rsplit("}", 1)[-1].lower()


def child_text(element, names):
    """Get text from an RSS or Atom child element."""
    for child in element:
        if local_name(child.tag) in names:
            return "".join(child.itertext()).strip()

    return ""


def parse_date(value):
    if not value:
        return datetime.date.today().isoformat()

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
        return datetime.date.today().isoformat()


def clean_text(value):
    value = html.unescape(value or "")
    value = re.sub(r"<[^>]+>", " ", value)
    return re.sub(r"\s+", " ", value).strip()


def parse(xml_bytes):
    root = ET.fromstring(xml_bytes)

    for it in root.iter():
        tag = local_name(it.tag)

        if tag not in ("item", "entry"):
            continue

        title = clean_text(child_text(it, {"title"}))

        if tag == "item":
            url = child_text(it, {"link"})
            date_value = child_text(it, {"pubdate", "date"})
            desc = child_text(
                it, {"description", "encoded", "summary"}
            )

        else:
            url = ""

            for child in it:
                if local_name(child.tag) == "link":
                    href = child.attrib.get("href", "")
                    rel = child.attrib.get("rel", "alternate")

                    if href and rel == "alternate":
                        url = href
                        break

                    if href and not url:
                        url = href

            date_value = child_text(
                it, {"published", "updated"}
            )

            desc = child_text(
                it, {"summary", "content"}
            )

        desc = clean_text(desc)[:400]

        if title and url:
            yield {
                "title": title,
                "desc": desc,
                "url": url.strip(),
                "date": parse_date(date_value)
            }


# ---- duplicate and history tracking -----------------------------------------

def tokens(s):
    return {
        w for w in re.findall(r"[a-z0-9]+", s.lower())
        if len(w) > 3
    }


def article_key(url):
    return hashlib.sha1(url.encode()).hexdigest()


def main():
    places = json.load(open(HERE / "data/places.json"))
    gaz, rx = build_gazetteer(places)

    out_path = Path(
        os.environ.get("LIVE_OUT_DIR", HERE / "data")
    ) / "live-events.json"

    rev_path = HERE / "data/review.json"

    out_path.parent.mkdir(parents=True, exist_ok=True)

    old = (
        json.load(open(out_path))
        if out_path.exists()
        else {"events": [], "coverage": {}, "scanned": []}
    )

    events = list(old.get("events", []))
    review = []
    coverage = dict(old.get("coverage", {}))

    # Preserve previous scanned URLs to avoid repeatedly counting
    # the same RSS entries in the coverage totals.
    scanned = set(old.get("scanned", []))

    # Also migrate URLs from existing events.
    seen = set(scanned)

    for e in events:
        if e.get("url"):
            seen.add(e["url"])

        for u in e.get("urls", []):
            seen.add(u)

    sources = []

    if "--file" in sys.argv:
        file_index = sys.argv.index("--file") + 1
        sources.append((
            "Test feed",
            "National outlet",
            Path(sys.argv[file_index]).read_bytes()
        ))

    else:
        feeds = json.load(open(HERE / "feeds.json"))

        for f in feeds:
            try:
                xml = fetch(f["url"])

                print("feed ok:", f["name"])

                sources.append((
                    f["name"],
                    f["tier"],
                    xml
                ))

                time.sleep(2)

            except Exception as e:
                print(
                    "feed failed:",
                    f["name"],
                    str(e),
                    file=sys.stderr
                )

    for outlet, tier, xml in sources:
        for it in parse(xml):

            url = it["url"]

            if not url:
                continue

            # Skip articles already scanned in previous runs.
            if url in seen:
                continue

            seen.add(url)
            scanned.add(url)

            text = it["title"] + ". " + it["desc"]

            # Count newly scanned articles with a recognized location.
            r, p, c, conf = find_place(
                text, gaz, rx, places
            )

            key = c or p

            if key:
                coverage[key] = coverage.get(key, 0) + 1

            # Strong indicators qualify for the map.
            is_relevant = bool(RELEVANT.search(text))

            # Weaker indicators are sent to human review.
            if not is_relevant:
                if REVIEW_CANDIDATE.search(text):
                    review.append({
                        "t": it["title"],
                        "url": url,
                        "d": it["date"],
                        "outlet": outlet,
                        "why": "potentially relevant; manual screening required"
                    })

                continue

            rec = dict(
                d=it["date"],
                r=r,
                p=p,
                c=c,
                cat=first(
                    CATS,
                    text,
                    "Graft or malversation"
                ),
                st=first(
                    STAGES,
                    text,
                    "Allegation"
                ),
                tier=tier,
                outlet=outlet,
                t=it["title"],
                url=url,
                urls=[url],
                src=1,
                conf=conf
            )

            # Articles without a usable location go to review.
            if not p:
                review.append(
                    dict(rec, why="no place found")
                )
                continue

            if conf == "medium":
                review.append(
                    dict(rec, why="place needs a check")
                )

            # Merge likely duplicates:
            # same province/city, within 3 days, similar headlines.
            merged = False

            for e in events:
                try:
                    same_place = (
                        e.get("p") == p
                        and e.get("c") == c
                    )

                    close_date = (
                        abs(
                            (
                                datetime.date.fromisoformat(e["d"])
                                -
                                datetime.date.fromisoformat(rec["d"])
                            ).days
                        ) <= 3
                    )

                except (ValueError, KeyError, TypeError):
                    continue

                if same_place and close_date:
                    a = tokens(e["t"])
                    b = tokens(rec["t"])

                    similarity = (
                        len(a & b) / len(a | b)
                        if a and b else 0
                    )

                    if similarity >= 0.5:
                        existing_urls = e.setdefault(
                            "urls",
                            [e["url"]] if e.get("url") else []
                        )

                        if url not in existing_urls:
                            existing_urls.append(url)

                        e["src"] = len(existing_urls)
                        merged = True
                        break

            if not merged:
                rec["id"] = article_key(url)[:10]
                events.append(rec)

    # Retain events within the configured history window.
    cut = (
        datetime.date.today()
        - datetime.timedelta(days=KEEP_DAYS)
    ).isoformat()

    events = sorted(
        (
            e for e in events
            if e.get("d", "") >= cut
        ),
        key=lambda e: e["d"],
        reverse=True
    )

    # Keep the scanned URL ledger bounded by the same retention window.
    # Store URL and date pairs so old entries can be discarded.
    scanned_records = old.get("scanned_records", [])

    scanned_dates = {
        item["url"]: item["date"]
        for item in scanned_records
        if isinstance(item, dict)
        and item.get("url")
        and item.get("date")
    }

    for e in events:
        for u in e.get("urls", []):
            scanned_dates.setdefault(u, e.get("d", cut))

    # Newly scanned articles are tracked with today's collection date.
    # This prevents repeat counting even if they were not relevant.
    today = datetime.date.today().isoformat()

    for u in scanned:
        scanned_dates.setdefault(u, today)

    scanned_records = [
        {"url": u, "date": d}
        for u, d in scanned_dates.items()
        if d >= cut
    ]

    output = dict(
        asof=today,
        sample=False,
        events=events,
        coverage=coverage,
        scanned=[item["url"] for item in scanned_records],
        scanned_records=scanned_records
    )

    with open(out_path, "w") as f:
        json.dump(output, f, separators=(",", ":"))

    with open(rev_path, "w") as f:
        json.dump(review, f, indent=1)

    print(
        f"events: {len(events)}  "
        f"to review: {len(review)}  "
        f"unique scanned URLs: {len(scanned_records)}"
    )


if __name__ == "__main__":
    main()
