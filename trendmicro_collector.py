
import argparse
import json
import re
import html
from pathlib import Path
from datetime import datetime, timezone

import requests


PSIRT_URL = (
    "https://success.trendmicro.com"
    "/en-US/vulnerability-response/"
)

ADVISORY_BASE = (
    "https://success.trendmicro.com"
    "/en-US/solution/"
)

OUTPUT_DIR = Path("trendmicro_test_results")

PATTERN = re.compile(
    r'"kbId"\s*:\s*"([^"]+)"\s*,\s*'
    r'"title"\s*:\s*`((?:\\.|[^`])*)`\s*,\s*'
    r'"lastUpdatedDate"\s*:\s*"([^"]*)"\s*,\s*'
    r'"firstPublishedDate"\s*:\s*"([^"]*)"\s*,\s*'
    r'"articlepublicnumber"\s*:\s*"(KA-\d+)"',
    re.DOTALL
)


def normalize_date(value):
    value = value.strip()

    for fmt in ("%Y/%m/%d", "%Y-%m-%d"):
        try:
            return datetime.strptime(
                value, fmt
            ).strftime("%Y-%m-%d")
        except ValueError:
            continue

    return None


def fetch_index():
    response = requests.get(
        PSIRT_URL,
        headers={
            "User-Agent": "TrendMicro-Advisory-Collector/1.0",
            "Accept-Language": "en-US,en;q=0.9"
        },
        timeout=45
    )

    response.raise_for_status()

    print(f"HTTP status: {response.status_code}")
    print(f"HTML bytes: {len(response.content)}")

    return response.text


def extract_advisories(page):
    records = {}
    conflicts = []

    for match in PATTERN.finditer(page):
        kb_id, title, updated, published, advisory_id = (
            match.groups()
        )

        record = {
            "Vendor": "Trend Micro",
            "AdvisoryKey": advisory_id,
            "Title": html.unescape(title).strip(),
            "URL": ADVISORY_BASE + advisory_id,
            "OriginalPublishedDate": normalize_date(published),
            "LastUpdated": normalize_date(updated),
            "KBID": kb_id
        }

        if advisory_id in records:
            if records[advisory_id] != record:
                conflicts.append(advisory_id)
            continue

        records[advisory_id] = record

    if conflicts:
        raise RuntimeError(
            f"Conflicting advisory records: {conflicts}"
        )

    return sorted(
        records.values(),
        key=lambda item: item["LastUpdated"] or "",
        reverse=True
    )


def main():
    parser = argparse.ArgumentParser()

    parser.add_argument(
        "--html-file",
        type=Path,
        help="Optional saved PSIRT HTML for offline testing"
    )

    args = parser.parse_args()

    OUTPUT_DIR.mkdir(exist_ok=True)

    if args.html_file:
        page = args.html_file.read_text(encoding="utf-8")
    else:
        page = fetch_index()

    records = extract_advisories(page)

    if not records:
        raise RuntimeError(
            "No structured advisories found. "
            "Check the vendor page structure."
        )

    all_ids = set(
        re.findall(r"\bKA-\d{5,10}\b", page)
    )

    parsed_ids = {
        record["AdvisoryKey"] for record in records
    }

    report = {
        "Vendor": "Trend Micro",
        "CollectorVersion": "1.0-discovery",
        "GeneratedAt": datetime.now(
            timezone.utc
        ).isoformat(),
        "RawKAIDs": len(all_ids),
        "StructuredRecords": len(records),
        "UniqueAdvisoryIDs": len(parsed_ids),
        "UnmatchedKAIDs": sorted(all_ids - parsed_ids),
        "InvalidDateRecords": [
            record["AdvisoryKey"]
            for record in records
            if not record["OriginalPublishedDate"]
            or not record["LastUpdated"]
        ],
        "Advisories": records
    }

    output_file = (
        OUTPUT_DIR / "trendmicro_discovery.json"
    )

    output_file.write_text(
        json.dumps(
            report,
            indent=2,
            ensure_ascii=False
        ),
        encoding="utf-8"
    )

    print(f"Raw KA IDs: {len(all_ids)}")
    print(f"Structured records: {len(records)}")
    print(f"Unique advisory IDs: {len(parsed_ids)}")
    print(f"Results: {output_file}")

    print("\nLatest advisories:")

    for record in records[:10]:
        print(
            record["AdvisoryKey"],
            record["LastUpdated"],
            record["Title"]
        )


if __name__ == "__main__":
    main()
