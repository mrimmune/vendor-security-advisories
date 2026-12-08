
import json
import re
from pathlib import Path
from urllib.parse import urljoin, urlparse

import requests
from bs4 import BeautifulSoup


BASE_URL = (
    "https://success.trendmicro.com"
)

PSIRT_URL = (
    BASE_URL + "/en-US/vulnerability-response/"
)

SAMPLE_URL = (
    BASE_URL + "/en-US/solution/KA-0011637"
)

OUTPUT_DIR = Path("trendmicro_probe_results")
OUTPUT_DIR.mkdir(exist_ok=True)

session = requests.Session()
session.headers.update({
    "User-Agent": "TrendMicro-Advisory-Probe/1.0",
    "Accept": "text/html,application/xhtml+xml",
    "Accept-Language": "en-US,en;q=0.9"
})


def inspect_page(url, name):

    print(f"\n{'=' * 60}")
    print(f"Checking: {url}")

    try:
        response = session.get(
            url,
            timeout=45
        )
    except requests.RequestException as exc:
        print(f"Request failed: {exc}")
        return {
            "url": url,
            "error": str(exc)
        }

    html = response.text
    soup = BeautifulSoup(html, "html.parser")

    (OUTPUT_DIR / f"{name}.html").write_text(
        html,
        encoding="utf-8"
    )

    advisory_ids = sorted(set(
        re.findall(
            r"\bKA-\d{5,10}\b",
            html,
            re.IGNORECASE
        )
    ))

    advisory_links = set()
    pagination_links = set()
    script_urls = set()

    for anchor in soup.find_all("a", href=True):

        href = urljoin(url, anchor["href"])
        text = anchor.get_text(" ", strip=True)

        if (
            urlparse(href).hostname
            == urlparse(BASE_URL).hostname
            and re.search(
                r"KA-\d{5,10}",
                href,
                re.IGNORECASE
            )
        ):
            advisory_links.add(href)

        if (
            re.search(
                r"page=|pageNumber=|offset=|skip=",
                href,
                re.IGNORECASE
            )
            or text.lower() in {
                "next", "previous", "load more"
            }
        ):
            pagination_links.add(href)

    for script in soup.find_all("script", src=True):
        script_urls.add(
            urljoin(url, script["src"])
        )

    tables = []

    for index, table in enumerate(
        soup.find_all("table"), start=1
    ):
        tables.append({
            "table_number": index,
            "rows": len(table.find_all("tr")),
            "headers": [
                th.get_text(" ", strip=True)
                for th in table.find_all("th")
            ]
        })

    page_text = soup.get_text(" ", strip=True)

    result = {
        "requested_url": url,
        "final_url": response.url,
        "status_code": response.status_code,
        "content_type": response.headers.get(
            "Content-Type", ""
        ),
        "html_bytes": len(response.content),
        "page_title": (
            soup.title.get_text(strip=True)
            if soup.title else ""
        ),
        "advisory_ids_count": len(advisory_ids),
        "advisory_ids": advisory_ids,
        "advisory_links_count": len(advisory_links),
        "advisory_links": sorted(advisory_links),
        "pagination_links": sorted(pagination_links),
        "script_urls": sorted(script_urls),
        "tables": tables,
        "no_current_claims": (
            "No Current Claims Found"
            in page_text
        ),
        "no_archived_claims": (
            "No Archived Claims Found"
            in page_text
        ),
        "cve_ids": sorted(set(
            re.findall(
                r"CVE-\d{4}-\d{4,}",
                page_text,
                re.IGNORECASE
            )
        )),
        "text_preview": page_text[:2000]
    }

    print(f"HTTP Status: {response.status_code}")
    print(f"Final URL: {response.url}")
    print(f"HTML Size: {len(response.content)}")
    print(f"Advisory IDs: {len(advisory_ids)}")
    print(f"Advisory Links: {len(advisory_links)}")
    print(f"Tables: {len(tables)}")
    print(f"Scripts: {len(script_urls)}")
    print(f"CVE IDs: {len(result['cve_ids'])}")

    return result


def main():

    results = {
        "vendor": "Trend Micro",
        "probe_version": "1.0",
        "psirt": inspect_page(
            PSIRT_URL,
            "psirt"
        ),
        "sample_advisory": inspect_page(
            SAMPLE_URL,
            "sample_advisory"
        )
    }

    output_file = (
        OUTPUT_DIR / "trendmicro_probe.json"
    )

    output_file.write_text(
        json.dumps(
            results,
            indent=2,
            ensure_ascii=False
        ),
        encoding="utf-8"
    )

    print("\nProbe completed.")
    print(f"Results saved to: {output_file}")


if __name__ == "__main__":
    main()
