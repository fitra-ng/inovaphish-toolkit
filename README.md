# InovaPhish Toolkit

Explainable, rule-based detection and evaluation tools for
**Indonesian-language phishing messages** — including Indonesian-English
code-mixed messages that often slip past English-only detectors.

Built for universities, CSIRTs, small organizations, and researchers in
Indonesia who need a transparent baseline they can audit, adapt, and teach
with, without sending message content to a third-party API.

> Bahasa Indonesia: toolkit ini mendeteksi sinyal phishing berbahasa
> Indonesia (termasuk campur kode Indonesia-Inggris) secara transparan:
> setiap poin skor berasal dari sinyal bernama dengan bukti tekstual dari
> pesan itu sendiri. Cocok untuk kampus, CSIRT, organisasi kecil, dan
> pembelajaran keamanan siber.

## Why this exists

Most open phishing datasets and detectors are English-first. Indonesian
phishing has its own patterns: OTP requests, account-blocking threats,
prize scams, impersonation of local banks/e-wallets/agencies, shortened
URLs, and code-mixed phrasing such as *"verify akun anda, enter OTP
sekarang juga"*. This toolkit encodes those signals as an auditable
baseline and provides the evaluation and dataset-validation plumbing
around it.

## Features

- **Explainable detector** — 8 weighted signals (suspicious/shortened URL,
  time pressure, OTP/credential request, institution impersonation,
  attachment/download request, sender/content mismatch, prize promise,
  account-blocking threat). Every signal returns its evidence text.
- **Code-mix aware** — Indonesian and Indonesian-English patterns.
- **Institution/domain mismatch check** — flags messages that claim to be
  a known Indonesian institution but link elsewhere.
- **Evaluation metrics** — confusion matrix, accuracy, precision, recall,
  F1, false-positive rate, and threshold sweeps.
- **Dataset validator** — schema checks plus safety warnings for
  live-looking URLs and possible personal data before you publish a corpus.
- **Zero dependencies** — Python 3.10+ standard library only. No network
  calls; message content never leaves your machine.

## Quick start

```bash
git clone https://github.com/fitra-ng/inovaphish-toolkit.git
cd inovaphish-toolkit
pip install -e .

inovaphish analyze "BCA: Akun anda akan diblokir hari ini juga. Segera verifikasi akun anda dan masukkan kode OTP di https://bit.ly/contoh-palsu"
inovaphish evaluate examples/sample.csv --sweep
inovaphish validate examples/sample.csv
```

Or use it as a library:

```python
from inovaphish_toolkit import analyze

result = analyze("Selamat anda menang undian! Klaim hadiah sekarang juga.")
print(result.score, result.label)
for signal in result.signals:
    print(signal.code, signal.weight, signal.evidence)
```

## Dataset format

CSV with columns `text,label,channel,source_type`:

- `label`: `phishing` or `legitimate`
- `channel`: `sms`, `chat`, or `email`
- `source_type`: provenance, e.g. `synthetic`, `public-report`, `honeypot`

See [docs/dataset-schema.md](docs/dataset-schema.md). **Never publish live
phishing URLs, real credentials, personal data, or private messages
without consent and redaction.** Defang URLs before sharing; the
validator warns about live-looking URLs and possible email/phone data.

## Limitations

- This is a transparent **baseline/triage aid**, not a guarantee. A low
  score does not prove a message is safe; a high score does not prove it
  is phishing.
- Signal weights and thresholds are starting points. Calibrate them on
  your own labeled data with `inovaphish evaluate --sweep`.
- The institution/domain list is heuristic and can become outdated.
- It does not check sender authentication (SPF/DKIM/DMARC), URL
  reputation, or attachments. Combine it with those controls.

## Roadmap

- Larger, responsibly curated Indonesian corpus releases with datasheets
- Robustness evaluation (typos, paraphrase, code-mix) as a first-class report
- Optional transformer baseline (e.g. IndoBERT) compared against these rules
- Signal packs for regional languages and new impersonation targets

## Contributing

Issues and pull requests are welcome — especially new signal patterns,
false-positive/false-negative examples (defanged and redacted), and
evaluation reports from real deployments. See
[CONTRIBUTING.md](CONTRIBUTING.md). Security reports: [SECURITY.md](SECURITY.md).

## License

MIT — see [LICENSE](LICENSE).

Maintained by Fitra Nugraha (Universitas Kuningan / UNIKU-CSIRT).
