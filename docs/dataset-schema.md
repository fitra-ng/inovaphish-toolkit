# Dataset schema and sharing safety

## Columns

| Column | Values | Notes |
| --- | --- | --- |
| `text` | free text | Message body. Defang URLs; redact personal data. |
| `label` | `phishing` \| `legitimate` | Ground-truth label and how it was determined belongs in your datasheet. |
| `channel` | `sms` \| `chat` \| `email` | Delivery channel. |
| `source_type` | free text | Provenance, e.g. `synthetic`, `public-report`, `honeypot`, `consented-donation`. |

## Before publishing a corpus

1. Remove or replace live URLs (`hxxps://`, `example.invalid`), phone
   numbers, email addresses, names, account numbers, and OTP codes.
2. Confirm you have the right to share every message (consent, public
   report, or synthetic generation).
3. Run `inovaphish validate your.csv` and resolve every warning you can.
4. Ship a datasheet: collection method, labeling method, known biases,
   date range, and intended use.
5. Version the corpus; never silently edit a released version.

## Labeling guidance

- Label by **intent and provenance**, not by whether a detector flags it.
- Keep ambiguous samples out of the test split, or mark them in your
  datasheet; do not force a label to balance classes.
- Report class balance and channel balance with every evaluation.
