#!/usr/bin/env python3
"""
Historical RSS/Atom backfill preparer.

Reads historical archive sources from history-seed.json.
Downloads or reads RSS/Atom XML, filters articles by publication date,
and writes one normalized RSS XML file per outlet.

The existing collect.py then processes those files using its normal
corruption screening, location tagging, deduplication and review rules.

Supported inputs:
- RSS 2.0 XML
- Atom XML
- Local RSS/Atom XML files

Not supported:
- Ordinary HTML archive pages
- Search-engine result pages
- Sitemap XML
- JavaScript-rendered pages

Usage, from the pipeline directory:

    python3 backfill.py

    python3 backfill.py --start 2022-01-01

    python3 backfill.py --seed history-seed.json

After preparing the files, run the existing collector:

    python3 collect.py --file data/history-archives/manila-bulletin.xml
"""

import argparse
import datetime as dt
import email.utils
import json
import re
import sys
import urllib.request
import xml.etree.ElementTree as ET

from pathlib import Path
from urllib.parse import urlparse


BASE_DIR = Path(__file__).resolve().parent
DEFAULT_SEED = BASE_DIR / "history-seed.json"

USER_AGENT = (
    "Mozilla/5.0 (compatible; CorruptionWatchHistoricalBackfill/1.0)"
)

TIMEOUT_SECONDS = 30
MAX_DOWNLOAD_BYTES = 30 * 1024 * 1024


def parse_date(value):
    """Parse common RSS, Atom and ISO publication-date formats."""

    if not value:
        return None

    value = str(value).strip()

    if not value:
        return None

    # ISO 8601, including timestamps ending in Z.
    try:
        parsed = dt.datetime.fromisoformat(
            value.replace("Z", "+00:00")
        )

        if parsed.tzinfo:
            parsed = parsed.astimezone(dt.timezone.utc)

        return parsed.date()

    except ValueError:
        pass

    # RFC 2822, commonly used by RSS pubDate.
    try:
        parsed = email.utils.parsedate_to_datetime(value)

        if parsed.tzinfo:
            parsed = parsed.astimezone(dt.timezone.utc)

        return parsed.date()

    except (TypeError, ValueError, OverflowError):
        pass

    # Common date-only formats.
    for fmt in (
        "%Y-%m-%d",
        "%Y/%m/%d",
        "%d %b %Y",
        "%B %d, %Y",
    ):
        try:
            return dt.datetime.strptime(value, fmt).date()
        except ValueError:
            continue

    return None


def local_name(tag):
    """Remove an XML namespace from an element name."""

    if "}" in tag:
        return tag.rsplit("}", 1)[-1]

    if ":" in tag:
        return tag.rsplit(":", 1)[-1]

    return tag


def child_text(element, names):
    """Find the first matching child element and return its text."""

    wanted = {name.lower() for name in names}

    for child in element.iter():
        if child is element:
            continue

        if local_name(child.tag).lower() in wanted:
            text = "".join(child.itertext()).strip()

            if text:
                return text

    return ""


def get_atom_link(element):
    """Get an Atom link, preferring an alternate HTML link."""

    links = []

    for child in element:
        if local_name(child.tag).lower() != "link":
            continue

        href = child.attrib.get("href", "").strip()

        if not href:
            continue

        rel = child.attrib.get("rel", "alternate").lower()

        if rel == "alternate":
            return href

        links.append(href)

    return links[0] if links else ""


def extract_entries(xml_bytes):
    """
    Extract basic article fields from RSS or Atom.

    Only title, link, publication date and short summary are retained.
    """

    try:
        root = ET.fromstring(xml_bytes)
    except ET.ParseError as exc:
        raise ValueError(f"Invalid XML: {exc}") from exc

    entries = []

    for element in root.iter():
        tag = local_name(element.tag).lower()

        if tag not in ("item", "entry"):
            continue

        title = child_text(element, ("title",))
        link = child_text(element, ("link",))
        summary = child_text(
            element,
            ("description", "summary", "subtitle", "content"),
        )

        # Atom links commonly store their URL in an href attribute.
        if not link:
            link = get_atom_link(element)

        # RSS publication-date fields and Atom date fields.
        date_text = child_text(
            element,
            (
                "pubdate",
                "published",
                "updated",
                "date",
                "issued",
            ),
        )

        published = parse_date(date_text)

        if not title or not link:
            continue

        entries.append({
            "title": title.strip(),
            "link": link.strip(),
            "date": published,
            "date_text": date_text.strip(),
            "summary": summary.strip(),
        })

    return entries


def read_source(source):
    """Read an archive from a URL or a local XML file."""

    url = str(source.get("url", "")).strip()
    file_value = str(source.get("file", "")).strip()

    if url:
        request = urllib.request.Request(
            url,
            headers={
                "User-Agent": USER_AGENT,
                "Accept": (
                    "application/rss+xml, application/atom+xml, "
                    "application/xml, text/xml, */*"
                ),
            },
        )

        with urllib.request.urlopen(
            request,
            timeout=TIMEOUT_SECONDS,
        ) as response:

            content_length = response.headers.get("Content-Length")

            if content_length:
                try:
                    if int(content_length) > MAX_DOWNLOAD_BYTES:
                        raise ValueError(
                            "Archive exceeds the 30 MB download limit."
                        )
                except ValueError as exc:
                    if "30 MB" in str(exc):
                        raise

            data = response.read(MAX_DOWNLOAD_BYTES + 1)

            if len(data) > MAX_DOWNLOAD_BYTES:
                raise ValueError(
                    "Archive exceeds the 30 MB download limit."
                )

            return data

    if file_value:
        path = Path(file_value)

        if not path.is_absolute():
            path = BASE_DIR / path

        if not path.exists():
            raise FileNotFoundError(f"File not found: {path}")

        if path.stat().st_size > MAX_DOWNLOAD_BYTES:
            raise ValueError(
                "Archive exceeds the 30 MB file limit."
            )

        return path.read_bytes()

    raise ValueError("Source has neither a URL nor a local file path.")


def safe_filename(name):
    """Create a predictable filename from an outlet name."""

    value = re.sub(r"[^a-zA-Z0-9]+", "-", name.lower())
    value = value.strip("-")

    return value or "archive"


def normalize_article(article, outlet):
    """Create a normalized RSS item for the existing collector."""

    item = ET.Element("item")

    ET.SubElement(item, "title").text = article["title"]
    ET.SubElement(item, "link").text = article["link"]

    if article["date"]:
        date_value = dt.datetime.combine(
            article["date"],
            dt.time(12, 0),
            tzinfo=dt.timezone.utc,
        )

        ET.SubElement(item, "pubDate").text = email.utils.format_datetime(
            date_value
        )

    if article["summary"]:
        ET.SubElement(item, "description").text = article["summary"]

    # Retain outlet attribution in the normalized archive.
    ET.SubElement(item, "source").text = outlet

    return item


def write_outlet_feed(outlet, articles, output_path):
    """Write one RSS 2.0 file for a single outlet."""

    rss = ET.Element("rss", {"version": "2.0"})
    channel = ET.SubElement(rss, "channel")

    ET.SubElement(channel, "title").text = (
        f"Historical archive - {outlet}"
    )

    ET.SubElement(channel, "description").text = (
        "Historical articles prepared for Corruption Watch."
    )

    ET.SubElement(channel, "link").text = (
        "https://example.invalid/"
    )

    for article in articles:
        channel.append(normalize_article(article, outlet))

    tree = ET.ElementTree(rss)

    output_path.parent.mkdir(parents=True, exist_ok=True)

    tree.write(
        output_path,
        encoding="utf-8",
        xml_declaration=True,
    )


def load_seed(path):
    """Load and validate the seed JSON file."""

    if not path.exists():
        raise FileNotFoundError(
            f"Seed file not found: {path}"
        )

    with path.open("r", encoding="utf-8") as handle:
        seed = json.load(handle)

    if not isinstance(seed, dict):
        raise ValueError("The seed file must contain a JSON object.")

    if not isinstance(seed.get("sources"), list):
        raise ValueError(
            'The seed file must contain a "sources" array.'
        )

    return seed


def main():
    parser = argparse.ArgumentParser(
        description="Prepare historical RSS/Atom archives for collection."
    )

    parser.add_argument(
        "--seed",
        default=str(DEFAULT_SEED),
        help="Path to history-seed.json.",
    )

    parser.add_argument(
        "--start",
        help="Override the start date, e.g. 2022-01-01.",
    )

    parser.add_argument(
        "--end",
        help="Override the end date, e.g. 2024-12-31.",
    )

    args = parser.parse_args()

    seed_path = Path(args.seed)

    if not seed_path.is_absolute():
        seed_path = BASE_DIR / seed_path

    try:
        seed = load_seed(seed_path)

        start_date = parse_date(
            args.start or seed.get("history_start")
        )

        if not start_date:
            raise ValueError(
                "A valid history_start date is required."
            )

        end_value = args.end or seed.get("history_end", "")
        end_date = parse_date(end_value) if end_value else None

        if end_value and not end_date:
            raise ValueError(
                "history_end must use a valid date such as 2026-12-29."
            )

        if end_date and end_date < start_date:
            raise ValueError(
                "history_end cannot be earlier than history_start."
            )

        output_dir = Path(
            seed.get("output_dir", "data/history-archives")
        )

        if not output_dir.is_absolute():
            output_dir = BASE_DIR / output_dir

        enabled_sources = [
            source
            for source in seed["sources"]
            if isinstance(source, dict)
            and source.get("enabled") is True
        ]

        if not enabled_sources:
            print("No historical sources are enabled.")
            print(
                "Add a verified archive URL or local XML file "
                "to history-seed.json, then set enabled to true."
            )
            return 0

        print("Historical backfill preparation")
        print(f"Date range: {start_date} to {end_date or 'present'}")
        print(f"Enabled sources: {len(enabled_sources)}")
        print()

        total_articles = 0
        successful_sources = 0

        for source in enabled_sources:
            outlet = str(
                source.get("name", "Unknown outlet")
            ).strip()

            tier = str(
                source.get("tier", "National outlet")
            ).strip()

            if not outlet:
                print("Skipping source with no outlet name.")
                continue

            try:
                xml_bytes = read_source(source)
                entries = extract_entries(xml_bytes)

                dated = []
                missing_dates = 0
                outside_range = 0

                for article in entries:
                    article_date = article["date"]

                    if not article_date:
                        missing_dates += 1
                        continue

                    if article_date < start_date:
                        outside_range += 1
                        continue

                    if end_date and article_date > end_date:
                        outside_range += 1
                        continue

                    dated.append(article)

                # Remove duplicate URLs within this outlet.
                unique = {}
                for article in dated:
                    unique[article["link"]] = article

                articles = sorted(
                    unique.values(),
                    key=lambda item: item["date"],
                )

                if not articles:
                    print(
                        f"NO ARTICLES: {outlet} "
                        f"(entries: {len(entries)}, "
                        f"missing dates: {missing_dates})"
                    )
                    continue

                filename = safe_filename(outlet) + ".xml"
                output_path = output_dir / filename

                write_outlet_feed(
                    outlet,
                    articles,
                    output_path,
                )

                successful_sources += 1
                total_articles += len(articles)

                print(f"OK: {outlet}")
                print(f"  Tier: {tier}")
                print(f"  XML entries: {len(entries)}")
                print(f"  Included: {len(articles)}")
                print(f"  Missing dates: {missing_dates}")
                print(f"  Outside date range: {outside_range}")
                print(f"  Output: {output_path.relative_to(BASE_DIR)}")

            except Exception as exc:
                print(f"FAILED: {outlet}: {exc}")

        print()
        print("Backfill preparation complete.")
        print(f"Successful sources: {successful_sources}")
        print(f"Articles prepared: {total_articles}")
        print(f"Output directory: {output_dir}")

        if total_articles == 0:
            print()
            print(
                "No dated historical articles were prepared. "
                "Check that the archive sources are valid RSS/Atom XML."
            )

        return 0

    except Exception as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
