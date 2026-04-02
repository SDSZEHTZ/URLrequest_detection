import csv
from io import StringIO
from pathlib import Path
from urllib.parse import parse_qsl, quote, urlencode, urlsplit, urlunsplit

# ===== Configurable options =====
INPUT_FILE = "BrowserHistory_2026_3_24.csv"
OUTPUT_FILE = "malicious_requests.csv"
URL_COLUMN = "url"
CANDIDATE_ENCODINGS = ["utf-8-sig", "utf-8", "gb18030", "gbk"]
URL_COLUMN_CANDIDATES = [
    URL_COLUMN,
    "NavigatedToUrl",
    "navigatedtourl",
    "URL",
    "Url",
    "link",
]


def read_text_with_fallback(file_path: Path, encodings: list[str]) -> tuple[str, str]:
    """Read text with encoding fallback and return (text, encoding)."""
    last_error = None
    for encoding in encodings:
        try:
            return file_path.read_text(encoding=encoding), encoding
        except Exception as exc:
            last_error = exc
    raise RuntimeError(f"Cannot decode input file, last error: {last_error}")


def find_header_index(lines: list[str], candidates: list[str]) -> tuple[int, str] | tuple[None, None]:
    """Find header containing a URL-like column candidate."""
    candidate_set = {c.lower() for c in candidates}

    for idx, line in enumerate(lines):
        if not line.strip():
            continue
        try:
            row = next(csv.reader([line]))
        except Exception:
            continue

        normalized = [col.strip() for col in row]
        for col in normalized:
            if col.lower() in candidate_set:
                return idx, col

    return None, None


def load_rows(input_path: Path) -> tuple[list[dict], str, str]:
    """Load CSV rows robustly even if file has leading non-CSV lines."""
    text, used_encoding = read_text_with_fallback(input_path, CANDIDATE_ENCODINGS)
    lines = text.splitlines()

    header_idx, matched_column = find_header_index(lines, URL_COLUMN_CANDIDATES)
    if header_idx is None or matched_column is None:
        raise KeyError(
            "No URL column found. Checked candidates: "
            f"{URL_COLUMN_CANDIDATES}"
        )

    csv_text = "\n".join(lines[header_idx:])
    reader = csv.DictReader(StringIO(csv_text))
    rows = list(reader)
    return rows, matched_column, used_encoding


def is_valid_http_url(value: str) -> bool:
    """Accept non-empty absolute HTTP/HTTPS URLs only."""
    if value is None:
        return False

    url = value.strip()
    if not url:
        return False

    lower = url.lower()
    if not (lower.startswith("http://") or lower.startswith("https://")):
        return False

    parsed = urlsplit(url)
    return parsed.scheme in {"http", "https"} and bool(parsed.netloc)


def rebuild_url(parts, path=None, query=None, fragment=None, netloc=None) -> str:
    """Rebuild URL by replacing selected components."""
    return urlunsplit((
        parts.scheme,
        parts.netloc if netloc is None else netloc,
        parts.path if path is None else path,
        parts.query if query is None else query,
        parts.fragment if fragment is None else fragment,
    ))


def append_query_payload(parts, payload: str, key: str = "inj") -> str:
    """Append one payload key-value pair to existing query string."""
    params = parse_qsl(parts.query, keep_blank_values=True)
    params.append((key, payload))
    query = urlencode(params, doseq=True)
    return rebuild_url(parts, query=query)


def generate_variants(base_url: str) -> list[str]:
    """Generate malicious URL variants for one normal URL."""
    parts = urlsplit(base_url)
    variants = set()

    # SQL injection variants
    variants.add(append_query_payload(parts, "' OR 1=1 --", "id"))
    variants.add(append_query_payload(parts, "'; DROP TABLE users; --", "q"))

    # XSS variants
    variants.add(append_query_payload(parts, "<script>alert(1)</script>", "q"))
    variants.add(append_query_payload(parts, "<img src=x onerror=alert(1)>", "x"))

    # Path traversal variants
    traversal_path_unix = (parts.path.rstrip("/") + "/../../../../etc/passwd") if parts.path else "/../../../../etc/passwd"
    traversal_path_win = (parts.path.rstrip("/") + "/..\\..\\windows\\win.ini") if parts.path else "/..\\..\\windows\\win.ini"
    variants.add(rebuild_url(parts, path=traversal_path_unix))
    variants.add(rebuild_url(parts, path=traversal_path_win))

    # Command injection variants
    variants.add(append_query_payload(parts, "; ls", "cmd"))
    variants.add(append_query_payload(parts, "| cat /etc/passwd", "cmd"))

    # Open redirect / SSRF-like host confusion variants
    host = parts.netloc.split("@")[-1]
    variants.add(rebuild_url(parts, netloc=f"{host}@evil.com"))
    variants.add(rebuild_url(parts, path="//evil.com" + (parts.path or "/")))

    # Encoding/format bypass variants
    sql_raw = "' OR 1=1 --"
    sql_once = quote(sql_raw, safe="")
    sql_twice = quote(sql_once, safe="")
    variants.add(append_query_payload(parts, sql_once, "id"))
    variants.add(append_query_payload(parts, sql_twice, "id"))

    mixed_case_path = (parts.path or "/") + "/%2e%2E/%2e%2e/%2fetc%2fpasswd"
    variants.add(rebuild_url(parts, path=mixed_case_path))

    return sorted(variants)


def collect_normal_urls(rows: list[dict], url_column: str) -> list[str]:
    """Collect and deduplicate valid normal HTTP/HTTPS URLs."""
    seen = set()
    urls = []
    for row in rows:
        raw_url = row.get(url_column)
        if not is_valid_http_url(raw_url):
            continue
        clean = raw_url.strip()
        if clean in seen:
            continue
        seen.add(clean)
        urls.append(clean)
    return urls


def build_malicious_records(normal_urls: list[str]) -> list[dict]:
    """Generate malicious records with fixed label 1."""
    records = []
    seen = set()

    for normal_url in normal_urls:
        for item in generate_variants(normal_url):
            if item in seen:
                continue
            seen.add(item)
            records.append({"url": item, "label": 1})

    return records


def write_output(output_path: Path, records: list[dict]) -> None:
    """Write output CSV with correct escaping and UTF-8 encoding."""
    with output_path.open("w", encoding="utf-8", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=["url", "label"])
        writer.writeheader()
        writer.writerows(records)


def main() -> None:
    input_path = Path(INPUT_FILE)
    output_path = Path(OUTPUT_FILE)

    if not input_path.exists():
        raise FileNotFoundError(f"Input file not found: {input_path}")

    rows, matched_column, used_encoding = load_rows(input_path)
    normal_urls = collect_normal_urls(rows, matched_column)
    malicious_records = build_malicious_records(normal_urls)
    write_output(output_path, malicious_records)

    print(f"Detected encoding: {used_encoding}")
    print(f"Matched URL column: {matched_column}")
    print(f"Input rows parsed: {len(rows)}")
    print(f"Normal base URLs used: {len(normal_urls)}")
    print(f"Malicious URLs generated: {len(malicious_records)}")
    print(f"Output written: {output_path.resolve()}")


if __name__ == "__main__":
    main()
