"""Dataset loading and validation for Indonesian phishing research.

Expected CSV columns: text,label,channel,source_type
Labels: phishing | legitimate
Channels: sms | chat | email

Safety rule for public datasets: never publish live phishing URLs,
real credentials, personal data, or messages copied from private inboxes
without consent and redaction. Defang URLs (hxxps://, example.invalid)
before sharing.
"""

from __future__ import annotations

import csv
import re
from dataclasses import dataclass
from pathlib import Path

REQUIRED_COLUMNS = {"text", "label", "channel", "source_type"}
LABELS = {"phishing", "legitimate"}
CHANNELS = {"sms", "chat", "email"}
LIVE_URL = re.compile(r"https?://(?!example\.invalid\b)[^\s<>\"']+", re.IGNORECASE)
EMAIL = re.compile(r"[\w.+-]+@[\w-]+\.[\w.-]+")
PHONE_ID = re.compile(r"(?:\+62|62|0)8\d{7,12}\b")


@dataclass(frozen=True)
class Row:
    text: str
    label: str
    channel: str
    source_type: str

    @property
    def y(self) -> int:
        return 1 if self.label == "phishing" else 0


def load_csv(path: str | Path) -> list[Row]:
    with open(path, newline="", encoding="utf-8") as handle:
        reader = csv.DictReader(handle)
        missing = REQUIRED_COLUMNS - set(reader.fieldnames or [])
        if missing:
            raise ValueError(f"missing required columns: {sorted(missing)}")
        return [
            Row(
                text=(row["text"] or "").strip(),
                label=(row["label"] or "").strip().lower(),
                channel=(row["channel"] or "").strip().lower(),
                source_type=(row["source_type"] or "").strip(),
            )
            for row in reader
        ]


def validate_rows(rows: list[Row]) -> dict:
    """Return counts plus errors/warnings; empty errors means publishable shape."""
    errors: list[str] = []
    warnings: list[str] = []
    seen: set[str] = set()

    if not rows:
        errors.append("dataset is empty")

    for index, row in enumerate(rows, start=2):  # line 1 is the header
        if not row.text:
            errors.append(f"line {index}: empty text")
        if row.label not in LABELS:
            errors.append(f"line {index}: invalid label {row.label!r}")
        if row.channel not in CHANNELS:
            errors.append(f"line {index}: invalid channel {row.channel!r}")
        if not row.source_type:
            errors.append(f"line {index}: empty source_type")
        normalized = re.sub(r"\s+", " ", row.text.lower()).strip()
        if normalized in seen:
            warnings.append(f"line {index}: duplicate text")
        seen.add(normalized)
        live_urls = [
            url
            for url in LIVE_URL.findall(row.text)
            if "contoh" not in url.lower()
        ]
        if live_urls:
            warnings.append(
                f"line {index}: live-looking URL; defang before publishing"
            )
        if EMAIL.search(row.text) or PHONE_ID.search(row.text):
            warnings.append(
                f"line {index}: possible personal data (email/phone); redact"
            )

    counts = {
        "rows": len(rows),
        "phishing": sum(1 for r in rows if r.label == "phishing"),
        "legitimate": sum(1 for r in rows if r.label == "legitimate"),
    }
    if rows and (counts["phishing"] == 0 or counts["legitimate"] == 0):
        warnings.append("dataset has only one class; metrics will be misleading")
    return {"counts": counts, "errors": errors, "warnings": warnings}
