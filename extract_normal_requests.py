import csv
from io import StringIO
from pathlib import Path
from urllib.parse import urlsplit

# ===== Configurable options =====
INPUT_FILE = "BrowserHistory_2026_3_24.csv"
OUTPUT_FILE = "normal_requests.csv"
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
    """
    Find the first CSV header line containing any candidate URL column.
    Returns (header_index, matched_column_name) or (None, None).
    """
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
    """Load CSV rows robustly even if the file has leading non-CSV content."""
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


def extract_normal_requests(rows: list[dict], url_column: str) -> list[dict]:
    """Extract valid HTTP/HTTPS URLs and assign label 0."""
    output = []
    for row in rows:
        raw_url = row.get(url_column)
        if is_valid_http_url(raw_url):
            output.append({"url": raw_url.strip(), "label": 0})
    return output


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
    normal_records = extract_normal_requests(rows, matched_column)
    write_output(output_path, normal_records)

    print(f"Detected encoding: {used_encoding}")
    print(f"Matched URL column: {matched_column}")
    print(f"Input rows parsed: {len(rows)}")
    print(f"Normal HTTP/HTTPS URLs: {len(normal_records)}")
    print(f"Output written: {output_path.resolve()}")


if __name__ == "__main__":
    main()
