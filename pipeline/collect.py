
#!/usr/bin/env python3
"""Corruption Watch Collector.

Collects corruption-related Philippine news reports from:
- Regular RSS/Atom feeds in feeds.json
- Historical RSS/Atom feeds in feeds.json
- Historical sources in history-seed.json
- Local RSS/Atom XML archive files

Outputs:
    site/data/live-events.json
    pipeline/data/review.json

Usage:
    python3 collect.py
    python3 collect.py --history
    python3 collect.py --file archive.xml
    python3 collect.py --file archive1.xml --file archive2.xml
    python3 collect.py --history --file archive.xml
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


HERE = Path(__file__).resolve().parent
UA = "CorruptionWatchPrototype/0.7"

HISTORY_START = datetime.date(2024, 1, 1)
HISTORY_END = None

FILTER_VERSION = 6
MAX_STORED_URLS = 20000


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
     r"\bcomplaint\b|\bfiled (?:a )?case|\bpetition\b|"
     r"\binvestigat\w*|\bprobe\b"),
]


STOP_NAMES = {
    "real", "pilar", "rizal", "bataan", "mabini", "talisay",
    "carmen", "victoria", "santa", "san", "pio", "norte",
    "sur", "oriental", "occidental", "city", "island", "islands"
}


# ---------------------------------------------------------------------
# GENERAL HELPERS
# ---------------------------------------------------------------------

def load_json(path, default):
    try:
        with open(path, encoding="utf-8") as file:
            return json.load(file)
    except (OSError, json.JSONDecodeError):
        return default


def save_json(path, data, pretty=False):
    path.parent.mkdir(parents=True, exist_ok=True)

    with open(path, "w", encoding="utf-8") as file:
        json.dump(
            data,
            file,
            indent=1 if pretty else None,
            separators=None if pretty else (",", ":"),
            ensure_ascii=False
        )


def event_id(url):
    return hashlib.sha1(url.encode()).hexdigest()[:10]


def norm(value):
    value = unicodedata.normalize(
        "NFKD", value or ""
    ).encode("ascii", "ignore").decode().lower()

    value = re.sub(
        r"\bcity of ([a-z0-9 ]+)",
        r"\1 city",
        value
    )

    value = re.sub(
        r"\b(sta|sto)\.?(?=\s)",
        lambda match: (
            "santa" if match.group(1) == "sta" else "santo"
        ),
        value
    )

    value = re.sub(r"[^a-z0-9 ]+", " ", value)

    return re.sub(r"\s+", " ", value).strip()


def clean_text(value):
    value = html.unescape(value or "")
    value = re.sub(r"<[^>]+>", " ", value)
    return re.sub(r"\s+", " ", value).strip()


def first(rules, text, default):
    for name, pattern in rules:
        if re.search(pattern, text, re.I):
            return name
    return default


def resolve_path(value, base=HERE):
    path = Path(value)

    if not path.is_absolute():
        path = base / path

    return path.resolve()


# ---------------------------------------------------------------------
# HISTORY CONFIGURATION
# ---------------------------------------------------------------------

def configure_history(seed):
    """Apply date limits from history-seed.json."""

    global HISTORY_START, HISTORY_END

    start_value = seed.get("history_start")
    end_value = seed.get("history_end")

    if start_value:
        try:
            HISTORY_START = datetime.date.fromisoformat(
                str(start_value)
            )
        except ValueError:
            raise ValueError(
                "Invalid history_start in history-seed.json. "
                "Use YYYY-MM-DD."
            )

    if end_value:
        try:
            HISTORY_END = datetime.date.fromisoformat(
                str(end_value)
            )
        except ValueError:
            raise ValueError(
                "Invalid history_end in history-seed.json. "
                "Use YYYY-MM-DD or leave it blank."
            )
    else:
        HISTORY_END = None

    if HISTORY_END and HISTORY_END < HISTORY_START:
        raise ValueError(
            "history_end cannot be earlier than history_start."
        )


def valid_history_date(value):
    if not value:
        return False

    try:
        date_value = datetime.date.fromisoformat(value)

        if date_value < HISTORY_START:
            return False

        if HISTORY_END and date_value > HISTORY_END:
            return False

        return date_value <= datetime.date.today()

    except (ValueError, TypeError):
        return False


# ---------------------------------------------------------------------
# LOCATION MATCHING
# ---------------------------------------------------------------------

def build_gazetteer(places):
    gaz = {}

    for city_code, value in places["cities"].items():
        full = norm(value["n"])
        bare = re.sub(r" city$", "", full)

        gaz.setdefault(full, []).append(
            ("c", city_code, value["p"], value["r"])
        )

        if bare != full:
            gaz.setdefault(bare, []).append(
                ("c", city_code, value["p"], value["r"])
            )

    for province_code, value in places["provs"].items():
        gaz.setdefault(norm(value["n"]), []).append(
            ("p", None, province_code, value["r"])
        )

    names = sorted(
        (
            name for name in gaz
            if len(name) >= 4 and name not in STOP_NAMES
        ),
        key=len,
        reverse=True
    )

    if not names:
        raise RuntimeError(
            "No geographic names found in places.json"
        )

    rx = re.compile(
        r"(?<![a-z0-9])("
        + "|".join(re.escape(name) for name in names)
        + r")(?![a-z0-9])"
    )

    return gaz, rx


def find_place(text, gaz, rx):
    """Return region, province, city, and confidence."""

    normalized = " " + norm(text) + " "

    hits = list(dict.fromkeys(
        match.group(1) for match in rx.finditer(normalized)
    ))

    hits = [
        name for name in hits
        if not any(
            name != other and name in other
            for other in hits
        )
    ]

    provinces_mentioned = {
        province
        for name in hits
        for level, city, province, region in gaz[name]
        if level == "p"
    }

    for name in hits:
        candidates = [
            item for item in gaz[name]
            if item[0] == "c"
        ]

        if len(candidates) == 1:
            item = candidates[0]
            confidence = (
                "high" if len(gaz[name]) == 1 else "medium"
            )
            return item[3], item[2], item[1], confidence

        if len(candidates) > 1:
            narrowed = [
                item for item in candidates
                if item[2] in provinces_mentioned
            ]

            if len(narrowed) == 1:
                item = narrowed[0]
                return item[3], item[2], item[1], "medium"

    for name in hits:
        candidates = [
            item for item in gaz[name]
            if item[0] == "p"
        ]

        if len(candidates) == 1:
            item = candidates[0]
            return item[3], item[2], None, "medium"

    return None, None, None, "none"


# ---------------------------------------------------------------------
# DATE HANDLING
# ---------------------------------------------------------------------

def parse_date(value):
    """Return an ISO publication date, or None if invalid."""

    if not value:
        return None

    try:
        parsed = parsedate_to_datetime(value)

        if parsed.tzinfo is None:
            parsed = parsed.replace(
                tzinfo=datetime.timezone.utc
            )

        return parsed.astimezone(
            datetime.timezone(datetime.timedelta(hours=8))
        ).date().isoformat()

    except Exception:
        pass

    try:
        parsed = datetime.datetime.fromisoformat(
            value.strip().replace("Z", "+00:00")
        )

        if parsed.tzinfo is None:
            parsed = parsed.replace(
                tzinfo=datetime.timezone.utc
            )

        return parsed.astimezone(
            datetime.timezone(datetime.timedelta(hours=8))
        ).date().isoformat()

    except Exception:
        return None


# ---------------------------------------------------------------------
# RSS / ATOM FEED HANDLING
# ---------------------------------------------------------------------

def fetch(url):
    request = urllib.request.Request(
        url,
        headers={
            "User-Agent": UA,
            "Accept": (
                "application/rss+xml, application/atom+xml, "
                "application/xml, text/xml, */*"
            )
        }
    )

    with urllib.request.urlopen(request, timeout=30) as response:
        return response.read()


def local_name(tag):
    return tag.rsplit("}", 1)[-1].lower()


def child_text(element, names):
    for child in element:
        if local_name(child.tag) in names:
            return "".join(child.itertext()).strip()

    return ""


def parse(xml_bytes):
    """Parse RSS or Atom records."""

    root = ET.fromstring(xml_bytes)

    for item in root.iter():
        tag = local_name(item.tag)

        if tag not in ("item", "entry"):
            continue

        title = clean_text(
            child_text(item, {"title"})
        )

        if tag == "item":
            url = child_text(item, {"link"})

            date_value = child_text(
                item,
                {
                    "pubdate",
                    "date",
                    "published",
                    "updated"
                }
            )

            desc = child_text(
                item,
                {"description", "encoded", "summary"}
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
                item,
                {"published", "updated", "date"}
            )

            desc = child_text(
                item,
                {"summary", "content"}
            )

        if title and url:
            yield {
                "title": title,
                "desc": clean_text(desc)[:1000],
                "url": url.strip(),
                "date": parse_date(date_value)
            }


# ---------------------------------------------------------------------
# DUPLICATE HANDLING
# ---------------------------------------------------------------------

def tokens(value):
    return {
        word
        for word in re.findall(
            r"[a-z0-9]+",
            (value or "").lower()
        )
        if len(word) > 3
    }


def merge_duplicate(events, record):
    """Merge strong headline matches at the same place and date."""

    for existing in events:
        if (
            existing.get("p") != record.get("p")
            or existing.get("c") != record.get("c")
        ):
            continue

        try:
            days = abs((
                datetime.date.fromisoformat(existing["d"])
                - datetime.date.fromisoformat(record["d"])
            ).days)
        except (ValueError, KeyError, TypeError):
            continue

        if days > 1:
            continue

        old_tokens = tokens(existing.get("t", ""))
        new_tokens = tokens(record.get("t", ""))

        similarity = (
            len(old_tokens & new_tokens)
            / len(old_tokens | new_tokens)
            if old_tokens and new_tokens else 0
        )

        if similarity < 0.75:
            continue

        urls = existing.setdefault(
            "urls",
            [existing["url"]] if existing.get("url") else []
        )

        if record["url"] not in urls:
            urls.append(record["url"])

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

    is_relevant = bool(RELEVANT.search(text))
    is_review_candidate = bool(
        REVIEW_CANDIDATE.search(text)
    )

    # Never invent a publication date.
    if not date_value:
        if is_relevant or is_review_candidate:
            review_by_url[url] = make_review(
                item,
                outlet,
                tier,
                "missing or invalid publication date"
            )
        return

    if not valid_history_date(date_value):
        return

    region, province, city, confidence = find_place(
        text, gaz, rx
    )

    location_key = city or province

    if (
        location_key
        and url not in previous_scanned
    ):
        coverage[location_key] = (
            coverage.get(location_key, 0) + 1
        )

    if not is_relevant:
        if is_review_candidate:
            review_by_url[url] = make_review(
                item,
                outlet,
                tier,
                "potentially relevant; manual screening required"
            )
        else:
            review_by_url.pop(url, None)

        return

    record = {
        "id": event_id(url),
        "d": date_value,
        "r": region,
        "p": province,
        "c": city,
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
        "conf": confidence
    }

    if not province:
        review_by_url[url] = dict(
            record,
            why="no reliable Philippine location found"
        )
        return

    if confidence == "medium":
        review_by_url[url] = dict(
            record,
            why="location needs manual verification"
        )
    else:
        review_by_url.pop(url, None)

    if not merge_duplicate(events, record):
        events.append(record)


# ---------------------------------------------------------------------
# FEED CONFIGURATION
# ---------------------------------------------------------------------

def get_feed_urls(feed, include_history):
    urls = []

    if feed.get("url"):
        urls.append(feed["url"])

    if include_history:
        history_urls = feed.get("history_url", [])

        if isinstance(history_urls, str):
            history_urls = [history_urls]

        if isinstance(history_urls, list):
            urls.extend(
                url for url in history_urls
                if isinstance(url, str) and url.strip()
            )

    return list(dict.fromkeys(urls))


def load_history_sources(seed_path):
    """Load enabled sources from history-seed.json."""

    if not seed_path.exists():
        print(
            "history-seed.json not found:",
            seed_path,
            file=sys.stderr
        )
        return []

    seed = load_json(seed_path, None)

    if not isinstance(seed, dict):
        print(
            "Invalid history-seed.json. Expected a JSON object.",
            file=sys.stderr
        )
        return []

    configure_history(seed)

    sources = seed.get("sources", [])

    if not isinstance(sources, list):
        print(
            'history-seed.json "sources" must be an array.',
            file=sys.stderr
        )
        return []

    return [
        source for source in sources
        if isinstance(source, dict)
        and source.get("enabled") is True
    ]


# ---------------------------------------------------------------------
# MAIN
# ---------------------------------------------------------------------

def main():
    parser = argparse.ArgumentParser(
        description=(
            "Collect corruption-related Philippine news reports."
        )
    )

    parser.add_argument(
        "--file",
        action="append",
        default=[],
        help="Import an RSS/Atom XML file. May be repeated."
    )

    parser.add_argument(
        "--history",
        action="store_true",
        help=(
            "Also collect enabled historical sources "
            "from history-seed.json."
        )
    )

    parser.add_argument(
        "--history-seed",
        default="history-seed.json",
        help="Path to history-seed.json."
    )

    args = parser.parse_args()

    seed_path = resolve_path(args.history_seed)

    # -------------------------------------------------------------
    # LOAD HISTORICAL CONFIGURATION
    # -------------------------------------------------------------

    history_sources = []

    if args.history:
        history_sources = load_history_sources(seed_path)

        if not history_sources:
            print(
                "No enabled historical sources found in "
                "history-seed.json."
            )

    # -------------------------------------------------------------
    # LOAD GEOGRAPHIC DATA
    # -------------------------------------------------------------

    places = load_json(
        HERE / "data/places.json",
        None
    )

    if not places:
        raise RuntimeError(
            "Could not load pipeline/data/places.json"
        )

    gaz, rx = build_gazetteer(places)

    # -------------------------------------------------------------
    # OUTPUT LOCATIONS
    # -------------------------------------------------------------

    output_directory = Path(
        os.environ.get(
            "LIVE_OUT_DIR",
            HERE / "data"
        )
    )

    output_path = output_directory / "live-events.json"
    review_path = HERE / "data/review.json"

    old = load_json(
        output_path,
        {
            "events": [],
            "coverage": {},
            "scanned": []
        }
    )

    old_review = load_json(review_path, [])

    if not isinstance(old, dict):
        old = {
            "events": [],
            "coverage": {},
            "scanned": []
        }

    if not isinstance(old_review, list):
        old_review = []

    # -------------------------------------------------------------
    # PRESERVE EXISTING DATA
    # -------------------------------------------------------------

    events = []

    for event in old.get("events", []):
        if (
            isinstance(event, dict)
            and valid_history_date(event.get("d"))
        ):
            events.append(event)

    review_by_url = {
        item["url"]: item
        for item in old_review
        if isinstance(item, dict) and item.get("url")
    }

    coverage = dict(old.get("coverage", {}))

    previous_scanned = set(old.get("scanned", []))
    scanned = set(previous_scanned)

    feeds = load_json(
        HERE / "feeds.json",
        []
    )

    if not isinstance(feeds, list):
        feeds = []

    sources = []

    # -------------------------------------------------------------
    # LOCAL XML FILES
    # -------------------------------------------------------------

    for filename in args.file:
        path = Path(filename)

        if not path.is_absolute():
            path = Path.cwd() / path

        if not path.is_file():
            print(
                "file failed:",
                str(path),
                "not found",
                file=sys.stderr
            )
            continue

        try:
            sources.append((
                path.stem,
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

    # -------------------------------------------------------------
    # REGULAR ONLINE FEEDS
    # -------------------------------------------------------------

    # Regular feeds are collected unless local files were supplied.
    # Historical sources are handled separately below.
    if not args.file:
        for feed in feeds:
            if not isinstance(feed, dict):
                continue

            outlet = feed.get("name", "Unknown outlet")
            tier = feed.get("tier", "National outlet")

            urls = get_feed_urls(
                feed,
                include_history=args.history
            )

            for feed_url in urls:
                try:
                    xml = fetch(feed_url)

                    is_history = (
                        feed_url != feed.get("url")
                    )

                    print(
                        "feed ok:",
                        outlet,
                        "(history)" if is_history else ""
                    )

                    sources.append((
                        outlet,
                        tier,
                        xml
                    ))

                    time.sleep(2)

                except Exception as error:
                    print(
                        "feed failed:",
                        outlet,
                        feed_url,
                        str(error),
                        file=sys.stderr
                    )

    # -------------------------------------------------------------
    # HISTORICAL SOURCES FROM history-seed.json
    # -------------------------------------------------------------

    if args.history:
        for source in history_sources:
            outlet = source.get("name", "Unknown outlet")
            tier = source.get("tier", "National outlet")

            # A source may provide a URL, a local file, or both.
            source_url = str(
                source.get("url", "")
            ).strip()

            source_file = str(
                source.get("file", "")
            ).strip()

            if source_url:
                try:
                    xml = fetch(source_url)

                    sources.append((
                        outlet,
                        tier,
                        xml
                    ))

                    print(
                        "history source ok:",
                        outlet,
                        "(URL)"
                    )

                    time.sleep(2)

                except Exception as error:
                    print(
                        "history source failed:",
                        outlet,
                        source_url,
                        str(error),
                        file=sys.stderr
                    )

            if source_file:
                try:
                    path = resolve_path(source_file)

                    if not path.is_file():
                        raise FileNotFoundError(
                            f"File not found: {path}"
                        )

                    sources.append((
                        outlet,
                        tier,
                        path.read_bytes()
                    ))

                    print(
                        "history source ok:",
                        outlet,
                        "(file)"
                    )

                except Exception as error:
                    print(
                        "history file failed:",
                        outlet,
                        source_file,
                        str(error),
                        file=sys.stderr
                    )

            if not source_url and not source_file:
                print(
                    "history source skipped:",
                    outlet,
                    "no URL or file configured"
                )

    # -------------------------------------------------------------
    # PROCESS ARTICLES
    # -------------------------------------------------------------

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

        except Exception as error:
            print(
                "source processing failed:",
                outlet,
                str(error),
                file=sys.stderr
            )

    # -------------------------------------------------------------
    # FINALIZE EVENTS
    # -------------------------------------------------------------

    unique_events = {}

    for event in events:
        url = event.get("url", "")

        if not url:
            continue

        unique_events[url] = event

    events = list(unique_events.values())

    events.sort(
        key=lambda event: event.get("d", ""),
        reverse=True
    )

    # -------------------------------------------------------------
    # FINALIZE REVIEW QUEUE
    # -------------------------------------------------------------

    review = []

    for item in review_by_url.values():
        date_value = item.get("d")

        # Keep undated records for manual investigation.
        if not date_value:
            review.append(item)
            continue

        if valid_history_date(date_value):
            review.append(item)

    review.sort(
        key=lambda item: item.get("d") or "",
        reverse=True
    )

    # -------------------------------------------------------------
    # SAVE URL HISTORY
    # -------------------------------------------------------------

    scanned_list = sorted(scanned)

    if len(scanned_list) > MAX_STORED_URLS:
        scanned_list = scanned_list[-MAX_STORED_URLS:]

    # -------------------------------------------------------------
    # WRITE OUTPUTS
    # -------------------------------------------------------------

    today = datetime.date.today().isoformat()

    output = {
        "asof": today,
        "sample": False,
        "events": events,
        "coverage": coverage,
        "scanned": scanned_list,
        "filter_version": FILTER_VERSION,
        "history_start": HISTORY_START.isoformat(),
        "history_end": (
            HISTORY_END.isoformat()
            if HISTORY_END else None
        )
    }

    save_json(output_path, output)
    save_json(review_path, review, pretty=True)

    print()
    print("Collection complete.")
    print("Historical start:", HISTORY_START.isoformat())
    print(
        "Historical end:",
        HISTORY_END.isoformat() if HISTORY_END else "Present"
    )
    print("Historical mode:", args.history)
    print("Sources processed:", len(sources))
    print("Live events:", len(events))
    print("For manual review:", len(review))
    print("New URLs scanned:", len(new_urls))
    print("Total stored URLs:", len(scanned_list))
    print("Output:", output_path)
    print("Review:", review_path)


if __name__ == "__main__":
    main()
