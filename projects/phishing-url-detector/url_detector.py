"""Offline heuristic URL inspection; never opens or requests a URL."""
import argparse
import ipaddress
import json
import re
from urllib.parse import urlsplit

KEYWORDS = {"login", "verify", "secure", "account", "update", "wallet", "password"}


def analyze_url(url):
    if not url or any(c.isspace() or ord(c) < 32 or ord(c) == 127 for c in url):
        raise ValueError("URL is empty or contains whitespace/control characters.")
    if "\\" in url:
        raise ValueError("Backslashes are not permitted.")
    try:
        parsed = urlsplit(url)
        host = parsed.hostname
        _ = parsed.port
    except ValueError as exc:
        raise ValueError("Malformed URL.") from exc
    if parsed.scheme not in ("http", "https") or not host:
        raise ValueError("Use an absolute HTTP or HTTPS URL.")
    host = host.rstrip(".").lower()
    if not host or "%" in host:
        raise ValueError("Invalid hostname.")
    flags = []
    if parsed.scheme == "http":
        flags.append(("Unencrypted HTTP scheme", 1))
    if parsed.username is not None or parsed.password is not None:
        flags.append(("Embedded user information", 3))
    try:
        ipaddress.ip_address(host)
        flags.append(("IP address instead of hostname", 2))
    except ValueError:
        try:
            ascii_host = host.encode("idna").decode("ascii")
        except UnicodeError as exc:
            raise ValueError("Invalid internationalized hostname.") from exc
        labels = ascii_host.split(".")
        if any(not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label)
               for label in labels):
            raise ValueError("Invalid hostname labels.")
        if any(label.startswith("xn--") for label in labels):
            flags.append(("Internationalized hostname; review spelling", 1))
        if len(labels) >= 5:
            flags.append(("Many hostname labels", 1))
    if len(url) >= 100:
        flags.append(("Long URL", 1))
    if re.search(r"%[0-9a-fA-F]{2}", parsed.path):
        flags.append(("Encoded characters in path", 1))
    if set(re.findall(r"[a-z]+", (host + parsed.path).lower())) & KEYWORDS:
        flags.append(("Account-related words; inspect context", 1))
    score = sum(weight for _, weight in flags)
    return {"hostname": host, "score": score,
            "rating": "High indicators" if score >= 4 else "Review" if score else "No indicators",
            "indicators": [label for label, _ in flags]}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("url", nargs="?", help="Use a fictional URL without tokens")
    args = parser.parse_args()
    try:
        url = args.url if args.url is not None else input("URL: ")
        print(json.dumps(analyze_url(url), indent=2))
    except (ValueError, EOFError) as exc:
        parser.exit(2, f"Invalid input: {exc}\n")


if __name__ == "__main__":
    main()
