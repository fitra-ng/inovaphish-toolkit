# Contributing

Thanks for helping improve Indonesian phishing detection.

## Ground rules

- **Defang and redact.** Never paste live phishing URLs, real credentials,
  OTP codes, personal data, or private messages into issues, tests, or
  datasets. Use `example.invalid`, shortened example paths, and invented
  names/numbers.
- **Explainability first.** New signals must return textual evidence from
  the message itself, with a documented weight rationale.
- **Show the trade-off.** Pattern changes should include at least one
  phishing example they catch and one legitimate example they must not flag.

## Development

```bash
pip install -e .
python -m unittest discover -s tests -v
inovaphish evaluate examples/sample.csv --sweep
```

No third-party dependencies: keep it that way unless there is a strong
reason discussed in an issue first.

## Pull requests

1. Add or update tests for behavior changes.
2. Update `CHANGELOG.md` under "Unreleased".
3. Keep commits focused; describe false-positive risk in the PR body.
