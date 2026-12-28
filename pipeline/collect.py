
#!/usr/bin/env python3
"""Corruption watch collector.

Reads RSS/Atom feeds listed in feeds.json, screens corruption-related reports,
tags type, stage and place, and writes live-events.json for the map and
review.json for items requiring human verification.

Only headline, link, date and the feed's short summary are read.

Usage:
    python3 collect.py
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
UA = "CorruptionWatchPrototype/0.3"
KEEP_DAYS = 400
FILTER_VERSION = 2

# ---- relevance rules ---------------------------------------------------------

# Stronger indicators: automatically included on the map.
# Broadened to capture more corruption-related reporting.
RELEVANT = re.compile(
    r"\b("
    r"corrupt\w*|graft|malversation|plunder|"
    r"kickback\w*|brib\w*|extortion|embezzl\w*|"
    r"misappropriat\w*|"
    r"bid[- ]rigging|bid[- ]fixing|bid manipulation|"
    r"overpric\w+|overpricing|"
    r"ghost (?:project|flood|road|bridge|school|employee)\w*|"
    r"unexplained wealth|ill[- ]gotten wealth|"
    r"pork[- ]barrel scam|pork barrel scam|"
    r"unliquidated funds|misuse of (?:funds|public funds)|"
    r"diversion of (?:public )?funds|falsif\w+|"
    r"illegal disbursement|"
    r"anomal\w+|irregularit\w+|"
    r"questionable spending|questionable transactions|"
    r"disallowed expenditure|notice of disallowance|"
    r"audit finding|audit findings|"
    r"commission on audit|"
    r"\bCOA\b|ombudsman|sandiganbayan|"
    r"procurement scam|procurement irregularit\w*|"
    r"contract irregularit\w*|"
    r"flood[- ]control scam|flood[- ]control anomal\w*|"
    r"ghost delivery|ghost payroll|"
    r"public funds misuse|misuse of public funds|"
    r"conflict of interest|"
    r"illegal collection|unlawful collection"
    r")\b",
    re.I
)

# Broader indicators: send these to human review.
# These are not automatically treated as corruption.
REVIEW_CANDIDATE = re.compile(
    r"\b("
    r"COA|commission on audit|ombudsman|sandiganbayan|"
    r"audit|procurement|bidding|contractor|government contract|"
    r"public funds|government funds|national budget|"
    r"flood control|infrastructure project|public works|"
    r"department of public works|DPWH|"
    r"PhilGEPS|pork barrel|"
    r"unliquidated|substandard|ghost project|"
    r"overpricing|irregularity|anomaly|"
    r"government official|public official|"
    r"misuse|mismanagement|questionable spending|"
    r"disallowed expenditure|notice of disallowance|"
    r"bid manipulation|project cost|"
    r"contract award|government spending|"
    r"government project|public infrastructure|"
    r"budget allocation|project implementation|"
    r"fund utilization|public expenditure|"
    r"government transaction"
    r")\b",
    re.I
)

CATS = [
    ("Bribery or extortion",
     r"brib\w+|extortion|kotong|payola|kickback"),

    ("Audit finding",
     r"commission on audit|\bCOA\b|unliquidated|"
     r"audit finding|audit report|disallowed expenditure"),

    ("Ghost or substandard project",
     r"ghost|substandard|incomplete project|non-?existent project"),

    ("Procurement irregularity",
     r"over-?pric\w+|procurement|bidding|bid[- ]rigging|"
     r"contract irregularit\w+|contract anomaly"),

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
    """Return (r,p,c,confidence)."""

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
    return tag.rsplit("}", 1)[-1].lower()


def child_text(element, names):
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
        else {"events": [], "coverage": {}}
    )

    # Recheck old events using the new relevance rules.
    # This removes old false positives that no longer qualify.
    events = [
        e for e in old.get("events", [])
        if RELEVANT.search(e.get("t", ""))
    ]

    review = []
    coverage = dict(old.get("coverage", {}))

    # One-time reprocessing:
    # Older collector versions may have skipped articles under
    # stricter rules. Reprocess their saved RSS URLs once.
    previous_scanned = set(old.get("scanned", []))

    if old.get("filter_version", 0) >= FILTER_VERSION:
        seen = set(previous_scanned)
    else:
        seen = set()

    scanned = set(seen)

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

            if not url or url in seen:
                continue

            seen.add(url)
            scanned.add(url)

            text = it["title"] + ". " + it["desc"]

            r, p, c, conf = find_place(
                text, gaz, rx, places
            )

            key = c or p

            # Previously scanned articles are re-evaluated but
            # are not counted again in the coverage totals.
            if key and url not in previous_scanned:
                coverage[key] = coverage.get(key, 0) + 1

            is_relevant = bool(RELEVANT.search(text))

            if not is_relevant:
                if REVIEW_CANDIDATE.search(text):
                    review.append({
                        "t": it["title"],
                        "url": url,
                        "d": it["date"],
                        "outlet": outlet,
                        "tier": tier,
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
            # same place, within 3 days, similar headline.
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
                    a = tokens(e.get("t", ""))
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
                rec["id"] = hashlib.sha1(
                    url.encode()
                ).hexdigest()[:10]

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

    # Keep a bounded URL history.
    scanned_list = sorted(scanned)

    if len(scanned_list) > 10000:
        scanned_list = scanned_list[-10000:]

    today = datetime.date.today().isoformat()

    output = dict(
        asof=today,
        sample=False,
        events=events,
        coverage=coverage,
        scanned=scanned_list,
        filter_version=FILTER_VERSION
    )

    with open(out_path, "w") as f:
        json.dump(output, f, separators=(",", ":"))

    with open(rev_path, "w") as f:
        json.dump(review, f, indent=1)

    print(
        f"events: {len(events)}  "
        f"to review: {len(review)}  "
        f"unique scanned URLs: {len(scanned_list)}"
    )


if __name__ == "__main__":
    main()
