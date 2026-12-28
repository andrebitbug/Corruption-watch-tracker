
#!/usr/bin/env python3
"""
Historical News Backfill

Collects historical article records from:
1. RSS feeds
2. Atom feeds
3. XML sitemap indexes
4. XML URL sitemaps
5. Article pages linked by sitemaps

It extracts article metadata from the actual pages and filters by
publication date. It does not invent dates or article records.

Run from the pipeline directory:
    python3 backfill.py
    python3 backfill.py --start 2022-01-01
    python3 backfill.py --start 2024-01-01 --limit 3000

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
from urllib.error import HTTPError, URLError
from urllib.parse import urlparse, urljoin
from urllib.request import Request, urlopen


BASE_DIR = Path(__file__).resolve().parent
DEFAULT_SEED = BASE_DIR / "history-seed.json"

USER_AGENT = (
    "CorruptionWatchResearchBot/1.0 "
    "(historical news indexing; contact: project maintainer)"
)

DEFAULT_TIMEOUT = 25
DEFAULT_DELAY = 0.4
DEFAULT_LIMIT = 2500
MAX_RESPONSE_BYTES = 15 * 1024 * 1024

COMMON_SITEMAPS = [
    "/sitemap.xml",
    "/sitemap_index.xml",
    "/sitemap-index.xml",
    "/sitemap-index.xml.gz",
]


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


def discover_sitemaps(base_url):
    """
    Discover sitemap URLs from robots.txt first, then try common
    XML sitemap locations. Only XML sitemap files are accepted.
    """
    parsed = urlparse(base_url)
    origin = f"{parsed.scheme}://{parsed.netloc}"
    found = []

    robots_url = urljoin(origin, "/robots.txt")

    try:
        robots = fetch_url(robots_url).decode("utf-8", errors="replace")
        for line in robots.splitlines():
            match = re.match(
                r"\s*sitemap\s*:\s*(https?://\S+)",
                line,
                flags=re.IGNORECASE,
            )
            if match:
                found.append(match.group(1).strip())
    except Exception:
        pass

    found.extend(urljoin(origin, path) for path in COMMON_SITEMAPS)

    unique = []
    seen = set()

    for url in found:
        if url not in seen:
            seen.add(url)
            unique.append(url)

    return unique


def extract_sitemap_urls(sitemap_url, allowed_domain, visited=None, depth=0):
    """
    Reads XML sitemap indexes and URL sitemaps recursively.
    Returns article URLs only; sitemap lastmod is not treated as
    the article publication date.
    """
    if visited is None:
        visited = set()

    if sitemap_url in visited or depth > 3:
        return []

    visited.add(sitemap_url)

    try:
        raw = fetch_url(sitemap_url)
        root = ET.fromstring(raw)
    except Exception as exc:
        print(f"  sitemap unavailable: {sitemap_url} ({exc})")
        return []

    root_type = local_name(root.tag)
    results = []

    if root_type == "sitemapindex":
        child_sitemaps = []

        for item in root:
            if local_name(item.tag) == "sitemap":
                loc = child_text(item, {"loc"})
                if loc and same_domain(loc, allowed_domain):
                    child_sitemaps.append(loc)

        for child_url in child_sitemaps:
            results.extend(
                extract_sitemap_urls(
                    child_url,
                    allowed_domain,
                    visited,
                    depth + 1,
                )
            )

    elif root_type == "urlset":
        for item in root:
            if local_name(item.tag) != "url":
                continue

            loc = child_text(item, {"loc"})
            if loc and same_domain(loc, allowed_domain):
                results.append(loc)

    return results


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


def find_jsonld_values(value, date_values, title_values, description_values):
    if isinstance(value, dict):
        for key, item in value.items():
            key_lower = key.lower()

            if key_lower in ("datepublished", "datecreated"):
                if isinstance(item, str):
                    date_values.append(item)

            elif key_lower in ("headline", "name"):
                if isinstance(item, str):
                    title_values.append(item)

            elif key_lower in ("description", "articlebody"):
                if isinstance(item, str) and key_lower == "description":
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
    """
    Extracts metadata from the actual article page.
    Publication dates are taken from page metadata, not URL dates
    or sitemap last-modified values.
    """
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

    for value in parser.time_dates:
        date_candidates.append(value)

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
        (clean_text(x) for x in title_candidates if clean_text(x)),
        "",
    )

    description = next(
        (
            clean_text(x)
            for x in description_candidates
            if clean_text(x)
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
        kind = local_name(element.tag)

        if kind not in ("item", "entry"):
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


def xml_text(parent, tag, value):
    child = ET.SubElement(parent, tag)
    child.text = value or ""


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

    tree = ET.ElementTree(rss)
    tree.write(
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

    print(f"\n=== {outlet} ===")

    records_by_url = {}
    article_urls = []

    # 1. Read a local RSS/Atom archive if supplied.
    if local_file:
        local_path = Path(local_file)
        if not local_path.is_absolute():
            local_path = BASE_DIR / local_path

        if local_path.exists():
            try:
                raw = local_path.read_bytes()
                for item in parse_feed(raw, outlet):
                    if item["url"]:
                        records_by_url[item["url"]] = item
                print(f"  local feed entries: {len(records_by_url)}")
            except Exception as exc:
                print(f"  local feed failed: {exc}")
        else:
            print(f"  local file not found: {local_path}")

    # 2. Read the configured RSS/Atom feed.
    if feed_url:
        try:
            raw = fetch_url(feed_url)
            feed_items = parse_feed(raw, feed_url)

            for item in feed_items:
                if item["url"]:
                    records_by_url[item["url"]] = item

            print(f"  RSS/Atom entries: {len(feed_items)}")

        except Exception as exc:
            print(f"  RSS/Atom feed failed: {exc}")

    # 3. Discover XML sitemaps from the outlet's domain.
    allowed_domain = ""

    if feed_url:
        allowed_domain = urlparse(feed_url).hostname or ""

    if not allowed_domain and sitemap_urls:
        allowed_domain = urlparse(sitemap_urls[0]).hostname or ""

    discovered = []

    if sitemap_urls:
        discovered.extend(sitemap_urls)
    elif feed_url:
        discovered.extend(discover_sitemaps(feed_url))

    sitemap_seen = set()
    sitemap_candidates = []

    for sitemap_url in discovered:
        if sitemap_url in sitemap_seen:
            continue
        sitemap_seen.add(sitemap_url)

        sitemap_candidates.extend(
            extract_sitemap_urls(
                sitemap_url,
                allowed_domain,
            )
        )

    # Unique article URLs, restricted to the outlet's domain.
    seen = set(records_by_url.keys())

    for url in sitemap_candidates:
        if (
            url not in seen
            and same_domain(url, allowed_domain)
        ):
            seen.add(url)
            article_urls.append(url)

    print(f"  sitemap article URLs found: {len(article_urls)}")

    # 4. Fetch actual article pages and extract publication metadata.
    fetched = 0
    page_errors = 0

    for index, url in enumerate(article_urls[:limit], start=1):
        try:
            item = extract_article_page(url)
            fetched += 1

            if item["date"] and item["title"]:
                records_by_url[url] = item

        except Exception as exc:
            page_errors += 1
            if page_errors <= 5:
                print(f"  article fetch failed: {url} ({exc})")

        if index % 100 == 0:
            print(
                f"  article pages checked: {index}/"
                f"{min(len(article_urls), limit)}"
            )

        time.sleep(delay)

    # 5. Filter by actual publication date.
    final_records = []

    for item in records_by_url.values():
        published = item.get("date")

        if not published:
            continue

        if published < start_date:
            continue

        if end_date and published > end_date:
            continue

        if not item.get("title") or not item.get("url"):
            continue

        final_records.append(item)

    # Deduplicate by URL.
    unique_records = {}
    for item in final_records:
        unique_records[item["url"]] = item

    final_records = list(unique_records.values())

    print(f"  article pages fetched: {fetched}")
    print(f"  article page errors: {page_errors}")
    print(f"  qualifying dated articles: {len(final_records)}")

    return final_records


def main():
    parser = argparse.ArgumentParser(
        description="Backfill historical articles from news sources."
    )

    parser.add_argument(
        "--seed",
        default=str(DEFAULT_SEED),
        help="Path to history-seed.json",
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
        help="Maximum sitemap article pages fetched per outlet",
    )

    parser.add_argument(
        "--delay",
        type=float,
        default=DEFAULT_DELAY,
        help="Delay in seconds between article page requests",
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

    if not start_date:
        print("ERROR: Invalid history_start date.")
        return 1

    if not end_date:
        print("ERROR: Invalid history_end date.")
        return 1

    if start_date > end_date:
        print("ERROR: Start date is later than end date.")
        return 1

    output_dir = Path(seed.get("output_dir", "data/history-archives"))
    if not output_dir.is_absolute():
        output_dir = BASE_DIR / output_dir

    sources = [
        source
        for source in seed.get("sources", [])
        if source.get("enabled") is True
    ]

    print("Historical backfill starting")
    print(f"Date range: {start_date} to {end_date}")
    print(f"Enabled sources: {len(sources)}")
    print(f"Output directory: {output_dir}")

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

        try:
            records = collect_source(
                source,
                start_date,
                end_date,
                max(1, args.limit),
                max(0, args.delay),
            )

            output_path = output_dir / f"{safe_name}.xml"
            write_rss(output_path, outlet, records)

            print(f"  saved: {output_path}")
            total += len(records)

        except Exception as exc:
            failed += 1
            print(f"ERROR processing {outlet}: {exc}")

    print("\n=== BACKFILL SUMMARY ===")
    print(f"Date range: {start_date} to {end_date}")
    print(f"Sources processed: {len(sources)}")
    print(f"Sources with errors: {failed}")
    print(f"Total qualifying articles: {total}")
    print(f"Output directory: {output_dir}")

    if total == 0:
        print(
            "\nWARNING: No dated articles were collected. "
            "This does not mean there were no articles. "
            "The source may block access or may not expose "
            "historical XML sitemaps."
        )

    return 0 if failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
