# Phishing URL Detector

An offline, rule-based educational tool for identifying suspicious URL characteristics. It parses supplied URL text without resolving, visiting, or downloading from the destination. This is a guided, AI-assisted portfolio project.

## Run

Python 3.12; standard library only.

    python3 url_detector.py 'https://example.com'
    python3 url_detector.py 'https://example.com@192.0.2.10/verify'

The second example is fictional and is never contacted. Use only test URLs without private tokens.

## Detection logic

| Indicator | Points |
|---|---:|
| Embedded user information | 3 |
| IP address as host | 2 |
| HTTP rather than HTTPS | 1 |
| Internationalized host | 1 |
| Five or more hostname labels | 1 |
| URL length at least 100 characters | 1 |
| Encoded path characters | 1 |
| Account-related words | 1 |

The output contains the parsed hostname, score, rating, and reasons. A score of zero means no configured indicators were detected, 1–3 means review, and 4+ means high indicators. These are heuristic labels, not a safety verdict.

## Example result

The fictional second example scores 6 because of embedded user information, an IP host, and account-related words. A legitimate URL may also trigger indicators; inspect the actual domain through trusted channels.

## Tests

    python3 -m unittest -v

9 tests passed for parsing, IP addresses, user information, internationalized domains, encoded paths, invalid URLs, labels, and avoiding query-token output.

## Limitations

The detector cannot check reputation, redirects, content, domain ownership or all deceptive spellings. HTTPS does not prove legitimacy. No network requests or paid APIs are used. Do not pass real confidential URLs on a command line, which may retain shell history.

## Skills demonstrated

URL parsing, input validation, risk scoring, defensive security analysis, and unit testing.
