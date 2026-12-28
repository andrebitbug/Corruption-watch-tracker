
#!/usr/bin/env python3
"""
Historical News Backfill

Collects genuine historical article records from RSS/Atom feeds,
XML sitemaps, and accessible article pages.

Run from the pipeline directory:
    python3 backfill.py
    python3 backfill.py --start 2022-01-01
    python3 backfill.py --start 2024-01-01 --limit 500

Output:
    pipeline/data/history-archives/<outlet>.xml
"""

import argparse
import gzip
import json
import re
import sys
import time
import xml.etree.ElementTree as ET

from datetime import date, datetime, timezone
from email.utils import parsedate_to_datetime
from html.parser import HTMLParser
from pathlib import Path
from urllib.error import HTTPError
from urllib.parse import urlparse, urljoin, urldefrag
from urllib.request import Request, urlopen


BASE_DIR = Path(__file__).resolve().parent
DEFAULT_SEED = BASE_DIR / "history-seed.json"

USER_AGENT = (
    "Mozilla/5.0 (compatible; CorruptionWatchResearchBot/1.0)"
)

DEFAULT_TIMEOUT = 12
DEFAULT_DELAY = 0.2
DEFAULT_LIMIT = 300

MAX_RESPONSE_BYTES = 15 * 1024 * 1024
MAX_SITEMAPS_PER_SOURCE = 30
MAX_SITEMAP_URLS = 10000
MAX_CONSECUTIVE_403 = 3
MAX_CONSECUTIVE_ERRORS = 30

COMMON_SITEMAPS = [
    "/sitemap.xml",
    "/sitemap_index.xml",
    "/sitemap-index.xml",
    "/sitemap-index.xml.gz",
]

EXCLUDED_PATH_PARTS = (
    "/tag/",
    "/tags/",
    "/category/",
    "/categories/",
    "/author/",
    "/authors/",
    "/search/",
    "/page/",
    "/wp-content/",
    "/wp-admin/",
)


def clean_text(value):
    if not value:
        return ""
    value = re.sub(r"<[^>]+>", " ", str(value))
    value = re.sub(r"\s+", " ", value)
    return value.strip()


def parse_date(value):
    if not value:
        return None

    value = str(value).strip()
    if not value:
        return None

    try:
        dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.date()
    except (ValueError, TypeError):
        pass

    try:
        dt = parsedate_to_datetime(value)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.date()
    except (ValueError, TypeError, OverflowError):
        pass

    for fmt in (
        "%Y-%m-%d",
        "%Y/%m/%d",
        "%Y-%m-%d %H:%M:%S",
        "%B %d, %Y",
        "%b %d, %Y",
    ):
        try:
            return datetime.strptime(value[:40], fmt).date()
        except ValueError:
            continue

    return None


def local_name(tag):
    return tag.rsplit("}", 1)[-1].lower()


def child_text(element, names):
    names = {name.lower() for name in names}

    for child in element.iter():
        if local_name(child.tag) in names and child.text:
            return clean_text(child.text)

    return ""


def fetch_url(url, timeout=DEFAULT_TIMEOUT):
    request = Request(
        url,
        headers={
            "User-Agent": USER_AGENT,
            "Accept": (
                "application/xml, application/rss+xml, "
                "application/atom+xml, text/html, */*"
            ),
            "Accept-Encoding": "gzip",
        },
    )

    with urlopen(request, timeout=timeout) as response:
        data = response.read(MAX_RESPONSE_BYTES + 1)

    if len(data) > MAX_RESPONSE_BYTES:
        raise ValueError("Response exceeded maximum allowed size")

    if data[:2] == b"\x1f\x8b":
        data = gzip.decompress(data)

    return data


def same_domain(url, allowed_domain):
    try:
        host = (urlparse(url).hostname or "").lower()
        allowed = allowed_domain.lower().lstrip("www.")
        host = host.lstrip("www.")

        return host == allowed or host.endswith("." + allowed)
    except Exception:
        return False


def is_article_url(url):
    """Reject common non-article sitemap URLs."""
    parsed = urlparse(url)
    path = parsed.path.lower()

    if not path or path == "/":
        return False

    if any(part in path for part in EXCLUDED_PATH_PARTS):
        return False

    if path.endswith((
        ".jpg", ".jpeg", ".png", ".gif", ".webp",
        ".pdf", ".xml", ".css", ".js",
    )):
        return False

    return True


def discover_sitemaps(base_url):
    parsed = urlparse(base_url)
    origin = f"{parsed.scheme}://{parsed.netloc}"
    found = []

    robots_url = urljoin(origin, "/robots.txt")

    try:
        robots = fetch_url(robots_url).decode(
            "utf-8", errors="replace"
        )

        for line in robots.splitlines():
            match = re.match(
                r"\s*sitemap\s*:\s*(https?://\S+)",
                line,
                flags=re.IGNORECASE,
            )

            if match:
                found.append(match.group(1).strip())

    except Exception as exc:
        print(f"  robots.txt unavailable: {exc}")

    found.extend(urljoin(origin, path) for path in COMMON_SITEMAPS)

    unique = []
    seen = set()

    for url in found:
        if url not in seen:
            seen.add(url)
            unique.append(url)

    return unique


def extract_sitemap_urls(
    sitemap_url,
    allowed_domain,
    state,
    depth=0,
):
    """
    Recursively reads XML sitemap indexes and URL sitemaps.

    Global limits prevent huge sitemap indexes from consuming
    excessive time and memory.
    """
    if depth > 3:
        return []

    if sitemap_url in state["visited"]:
        return []

    if state["sitemaps"] >= MAX_SITEMAPS_PER_SOURCE:
        return []

    if len(state["urls"]) >= MAX_SITEMAP_URLS:
        return []

    state["visited"].add(sitemap_url)
    state["sitemaps"] += 1

    try:
        raw = fetch_url(sitemap_url)
        root = ET.fromstring(raw)

    except HTTPError as exc:
        print(f"  sitemap unavailable: HTTP {exc.code}")
        return []

    except Exception as exc:
        print(f"  sitemap unavailable: {exc}")
        return []

    root_type = local_name(root.tag)

    if root_type == "sitemapindex":
        children = []

        for item in root:
            if local_name(item.tag) == "sitemap":
                loc = child_text(item, {"loc"})

                if loc and same_domain(loc, allowed_domain):
                    children.append(loc)

        for child_url in children:
            if (
                state["sitemaps"] >= MAX_SITEMAPS_PER_SOURCE
                or len(state["urls"]) >= MAX_SITEMAP_URLS
            ):
                break

            extract_sitemap_urls(
                child_url,
                allowed_domain,
                state,
                depth + 1,
            )

    elif root_type == "urlset":
        for item in root:
            if local_name(item.tag) != "url":
                continue

            loc = child_text(item, {"loc"})

            if (
                loc
                and same_domain(loc, allowed_domain)
                and is_article_url(loc)
            ):
                loc = urldefrag(loc)[0]
                state["urls"].add(loc)

                if len(state["urls"]) >= MAX_SITEMAP_URLS:
                    break

    return list(state["urls"])


class ArticleHTMLParser(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)

        self.meta = {}
        self.title_parts = []
        self.in_title = False
        self.jsonld_parts = []
        self.in_jsonld = False
        self.time_dates = []

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        tag = tag.lower()

        if tag == "meta":
            key = (
                attrs.get("property")
                or attrs.get("name")
                or attrs.get("itemprop")
                or ""
            ).lower()

            content = attrs.get("content", "")

            if key and content:
                self.meta.setdefault(key, content)

        elif tag == "title":
            self.in_title = True

        elif tag == "time":
            value = attrs.get("datetime")

            if value:
                self.time_dates.append(value)

        elif tag == "script":
            script_type = attrs.get("type", "").lower()
            self.in_jsonld = script_type == "application/ld+json"

    def handle_endtag(self, tag):
        tag = tag.lower()

        if tag == "title":
            self.in_title = False

        elif tag == "script":
            self.in_jsonld = False

    def handle_data(self, data):
        if self.in_title:
            self.title_parts.append(data)

        if self.in_jsonld:
            self.jsonld_parts.append(data)


def find_jsonld_values(
    value,
    date_values,
    title_values,
    description_values,
):
    if isinstance(value, dict):
        for key, item in value.items():
            key_lower = key.lower()

            if key_lower in (
                "datepublished",
                "datecreated",
            ):
                if isinstance(item, str):
                    date_values.append(item)

            elif key_lower in ("headline", "name"):
                if isinstance(item, str):
                    title_values.append(item)

            elif key_lower == "description":
                if isinstance(item, str):
                    description_values.append(item)

            find_jsonld_values(
                item,
                date_values,
                title_values,
                description_values,
            )

    elif isinstance(value, list):
        for item in value:
            find_jsonld_values(
                item,
                date_values,
                title_values,
                description_values,
            )


def extract_article_page(url):
    raw = fetch_url(url)
    html = raw.decode("utf-8", errors="replace")

    parser = ArticleHTMLParser()
    parser.feed(html)

    meta = parser.meta

    date_candidates = [
        meta.get("article:published_time", ""),
        meta.get("datepublished", ""),
        meta.get("date", ""),
        meta.get("pubdate", ""),
        meta.get("publish-date", ""),
        meta.get("parsely-pub-date", ""),
        meta.get("dc.date.issued", ""),
        meta.get("datecreated", ""),
        meta.get("article:published", ""),
        meta.get("publication_date", ""),
    ]

    title_candidates = [
        meta.get("og:title", ""),
        meta.get("twitter:title", ""),
        " ".join(parser.title_parts),
    ]

    description_candidates = [
        meta.get("og:description", ""),
        meta.get("description", ""),
        meta.get("twitter:description", ""),
    ]

    date_candidates.extend(parser.time_dates)

    for script in parser.jsonld_parts:
        try:
            data = json.loads(script)

            find_jsonld_values(
                data,
                date_candidates,
                title_candidates,
                description_candidates,
            )

        except Exception:
            continue

    published = None

    for candidate in date_candidates:
        published = parse_date(candidate)

        if published:
            break

    title = next(
        (
            clean_text(value)
            for value in title_candidates
            if clean_text(value)
        ),
        "",
    )

    description = next(
        (
            clean_text(value)
            for value in description_candidates
            if clean_text(value)
        ),
        "",
    )

    return {
        "url": url,
        "title": title,
        "description": description,
        "date": published,
    }


def parse_feed(raw, outlet):
    try:
        root = ET.fromstring(raw)
    except ET.ParseError as exc:
        raise ValueError(f"Invalid RSS/Atom XML: {exc}")

    items = []

    for element in root.iter():
        if local_name(element.tag) not in ("item", "entry"):
            continue

        title = child_text(element, {"title"})

        description = child_text(
            element,
            {"description", "summary", "content"},
        )

        link = ""

        for child in element:
            if local_name(child.tag) == "link":
                link = (
                    child.attrib.get("href")
                    or (child.text or "").strip()
                )

                if link:
                    break

        if link:
            link = urljoin(outlet, link)

        date_value = child_text(
            element,
            {
                "pubdate",
                "published",
                "updated",
                "date",
                "issued",
            },
        )

        items.append({
            "url": link,
            "title": title,
            "description": description,
            "date": parse_date(date_value),
        })

    return items


def read_existing_archive(path, outlet):
    if not path.exists():
        return []

    try:
        items = parse_feed(path.read_bytes(), outlet)

        return [
            item for item in items
            if item.get("url") and item.get("date")
        ]

    except Exception as exc:
        print(f"  existing archive could not be read: {exc}")
        return []


def xml_text(parent, tag, value):
    child = ET.SubElement(parent, tag)
    child.text = str(value) if value is not None else ""


def write_rss(path, outlet, records):
    rss = ET.Element("rss", {"version": "2.0"})
    channel = ET.SubElement(rss, "channel")

    xml_text(channel, "title", f"Historical archive - {outlet}")
    xml_text(channel, "link", "")
    xml_text(channel, "description", "Collected historical news articles")

    for record in sorted(
        records,
        key=lambda item: item["date"] or date.min,
    ):
        item = ET.SubElement(channel, "item")

        xml_text(item, "title", record["title"])
        xml_text(item, "link", record["url"])
        xml_text(item, "description", record["description"])
        xml_text(item, "pubDate", record["date"].isoformat())
        xml_text(item, "source", outlet)

    path.parent.mkdir(parents=True, exist_ok=True)

    ET.ElementTree(rss).write(
        path,
        encoding="utf-8",
        xml_declaration=True,
    )


def load_seed(path):
    with path.open("r", encoding="utf-8") as handle:
        return json.load(handle)


def collect_source(source, start_date, end_date, limit, delay):
    outlet = source.get("name", "Unknown outlet")
    feed_url = source.get("url", "").strip()
    local_file = source.get("file", "").strip()
    sitemap_urls = source.get("sitemap_urls", [])

    print(f"\n=== {outlet} ===", flush=True)

    records_by_url = {}

    # 1. Existing local feed/archive.
    if local_file:
        local_path = Path(local_file)

        if not local_path.is_absolute():
            local_path = BASE_DIR / local_path

        if local_path.exists():
            try:
                for item in parse_feed(
                    local_path.read_bytes(),
                    outlet,
                ):
                    if item["url"]:
                        records_by_url[item["url"]] = item

                print(
                    f"  local feed entries: {len(records_by_url)}",
                    flush=True,
                )

            except Exception as exc:
                print(f"  local feed failed: {exc}", flush=True)

    # 2. Configured RSS/Atom.
    feed_blocked = False

    if feed_url:
        try:
            raw = fetch_url(feed_url)
            feed_items = parse_feed(raw, feed_url)

            for item in feed_items:
                if item["url"]:
                    records_by_url[item["url"]] = item

            print(
                f"  RSS/Atom entries: {len(feed_items)}",
                flush=True,
            )

        except HTTPError as exc:
            print(f"  RSS/Atom feed failed: HTTP {exc.code}", flush=True)
            feed_blocked = exc.code == 403

        except Exception as exc:
            print(f"  RSS/Atom feed failed: {exc}", flush=True)

    # 3. Sitemap discovery.
    allowed_domain = ""

    if feed_url:
        allowed_domain = urlparse(feed_url).hostname or ""

    if not allowed_domain and sitemap_urls:
        allowed_domain = urlparse(sitemap_urls[0]).hostname or ""

    discovered = list(sitemap_urls)

    if not discovered and feed_url and not feed_blocked:
        discovered = discover_sitemaps(feed_url)

    state = {
        "visited": set(),
        "urls": set(),
        "sitemaps": 0,
    }

    for sitemap_url in discovered:
        if state["sitemaps"] >= MAX_SITEMAPS_PER_SOURCE:
            break

        if len(state["urls"]) >= MAX_SITEMAP_URLS:
            break

        extract_sitemap_urls(
            sitemap_url,
            allowed_domain,
            state,
        )

    article_urls = [
        url for url in state["urls"]
        if url not in records_by_url
    ]

    print(
        f"  sitemaps checked: {state['sitemaps']}",
        flush=True,
    )
    print(
        f"  sitemap article URLs found: {len(state['urls'])}",
        flush=True,
    )
    print(
        f"  article URLs selected: {min(len(article_urls), limit)}",
        flush=True,
    )

    # 4. Fetch article pages with a circuit breaker.
    fetched = 0
    page_errors = 0
    consecutive_403 = 0
    consecutive_errors = 0

    selected_urls = article_urls[:limit]
    total_urls = len(selected_urls)

    for index, url in enumerate(selected_urls, start=1):
        try:
            item = extract_article_page(url)
            fetched += 1

            consecutive_403 = 0
            consecutive_errors = 0

            if item["date"] and item["title"]:
                records_by_url[url] = item

        except HTTPError as exc:
            page_errors += 1
            consecutive_errors += 1

            if exc.code == 403:
                consecutive_403 += 1

                if consecutive_403 <= 3:
                    print(
                        f"  article request blocked: HTTP 403 "
                        f"({consecutive_403}/{MAX_CONSECUTIVE_403})",
                        flush=True,
                    )

                if consecutive_403 >= MAX_CONSECUTIVE_403:
                    print(
                        "  STOPPING article requests: "
                        "source repeatedly returned HTTP 403.",
                        flush=True,
                    )
                    break

            elif page_errors <= 5:
                print(
                    f"  article fetch failed: HTTP {exc.code}",
                    flush=True,
                )

        except Exception as exc:
            page_errors += 1
            consecutive_errors += 1

            if page_errors <= 5:
                print(
                    f"  article fetch failed: {exc}",
                    flush=True,
                )

        if consecutive_errors >= MAX_CONSECUTIVE_ERRORS:
            print(
                "  STOPPING article requests: too many consecutive errors.",
                flush=True,
            )
            break

        if index % 25 == 0 or index == total_urls:
            print(
                f"  article pages checked: {index}/{total_urls}; "
                f"fetched: {fetched}; errors: {page_errors}",
                flush=True,
            )

        time.sleep(delay)

    # 5. Filter by publication date.
    final_records = []

    for item in records_by_url.values():
        published = item.get("date")

        if not published:
            continue

        if published < start_date or published > end_date:
            continue

        if not item.get("title") or not item.get("url"):
            continue

        final_records.append(item)

    unique_records = {
        item["url"]: item
        for item in final_records
    }

    final_records = list(unique_records.values())

    print(f"  article pages fetched: {fetched}", flush=True)
    print(f"  article page errors: {page_errors}", flush=True)
    print(
        f"  qualifying dated articles: {len(final_records)}",
        flush=True,
    )

    return final_records


def main():
    parser = argparse.ArgumentParser(
        description="Backfill historical articles from news sources."
    )

    parser.add_argument(
        "--seed",
        default=str(DEFAULT_SEED),
    )

    parser.add_argument(
        "--start",
        help="Override start date, YYYY-MM-DD",
    )

    parser.add_argument(
        "--end",
        help="Override end date, YYYY-MM-DD",
    )

    parser.add_argument(
        "--limit",
        type=int,
        default=DEFAULT_LIMIT,
        help="Maximum article pages fetched per outlet (default: 300)",
    )

    parser.add_argument(
        "--delay",
        type=float,
        default=DEFAULT_DELAY,
        help="Delay between article page requests (default: 0.2)",
    )

    args = parser.parse_args()

    seed_path = Path(args.seed)

    if not seed_path.is_absolute():
        seed_path = BASE_DIR / seed_path

    if not seed_path.exists():
        print(f"ERROR: Seed file not found: {seed_path}")
        return 1

    try:
        seed = load_seed(seed_path)
    except Exception as exc:
        print(f"ERROR: Could not read seed file: {exc}")
        return 1

    start_date = parse_date(
        args.start or seed.get("history_start", "2024-01-01")
    )

    end_value = args.end or seed.get("history_end", "")
    end_date = parse_date(end_value) if end_value else date.today()

    if not start_date or not end_date:
        print("ERROR: Invalid history date.")
        return 1

    if start_date > end_date:
        print("ERROR: Start date is later than end date.")
        return 1

    output_dir = Path(
        seed.get("output_dir", "data/history-archives")
    )

    if not output_dir.is_absolute():
        output_dir = BASE_DIR / output_dir

    sources = [
        source
        for source in seed.get("sources", [])
        if source.get("enabled") is True
    ]

    print("Historical backfill starting", flush=True)
    print(f"Date range: {start_date} to {end_date}", flush=True)
    print(f"Enabled sources: {len(sources)}", flush=True)
    print(f"Output directory: {output_dir}", flush=True)
    print(f"Article page limit per outlet: {args.limit}", flush=True)

    if not sources:
        print("ERROR: No enabled historical sources found.")
        return 1

    total = 0
    failed = 0

    for source in sources:
        outlet = source.get("name", "unknown")

        safe_name = re.sub(
            r"[^a-z0-9]+",
            "-",
            outlet.lower(),
        ).strip("-")

        output_path = output_dir / f"{safe_name}.xml"

        try:
            # Preserve earlier archive records before adding new ones.
            existing = read_existing_archive(output_path, outlet)

            records = collect_source(
                source,
                start_date,
                end_date,
                max(1, args.limit),
                max(0, args.delay),
            )

            combined = {
                item["url"]: item
                for item in existing
                if item.get("url") and item.get("date")
            }

            for item in records:
                combined[item["url"]] = item

            final_records = [
                item
                for item in combined.values()
                if item["date"] >= start_date
                and item["date"] <= end_date
            ]

            write_rss(output_path, outlet, final_records)

            print(
                f"  saved: {output_path}",
                flush=True,
            )
            print(
                f"  total archive records: {len(final_records)}",
                flush=True,
            )

            total += len(records)

        except Exception as exc:
            failed += 1
            print(
                f"ERROR processing {outlet}: {exc}",
                flush=True,
            )

    print("\n=== BACKFILL SUMMARY ===", flush=True)
    print(f"Date range: {start_date} to {end_date}", flush=True)
    print(f"Sources processed: {len(sources)}", flush=True)
    print(f"Sources with errors: {failed}", flush=True)
    print(f"New qualifying articles: {total}", flush=True)
    print(f"Output directory: {output_dir}", flush=True)

    if total == 0:
        print(
            "WARNING: No new dated articles collected. "
            "Existing archive files, if any, were preserved.",
            flush=True,
        )

    return 0 if failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
