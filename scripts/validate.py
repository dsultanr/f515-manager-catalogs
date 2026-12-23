#!/usr/bin/env python3
"""Validate f515-catalogs.json and referenced catalog JSON files."""

import argparse
import ipaddress
import json
import os
import socket
import sys
import urllib.error
import urllib.parse
import urllib.request

MAX_INDEX_BYTES = 256 * 1024
MAX_CATALOGS = 20
MAX_NAME_LEN = 40
MAX_CATALOG_BYTES = 2 * 1024 * 1024
MAX_APPS = 500
DEFAULT_ENTRY = {
    "name": "F515 Lab",
    "url": "https://lab.dsr.su/f515-apps.json",
}


class NoHttpDowngradeRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        resolved = urllib.parse.urljoin(req.full_url, newurl)
        validate_public_https_url(resolved, resolve_dns=True)
        return super().redirect_request(req, fp, code, msg, headers, resolved)


def is_public_ip(ip_str: str) -> bool:
    ip = ipaddress.ip_address(ip_str)
    if (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
    ):
        return False
    # Explicitly block CGNAT 100.64.0.0/10 (also covered by is_private on newer Python)
    if ip.version == 4 and ip in ipaddress.ip_network("100.64.0.0/10"):
        return False
    return True


def validate_public_https_url(url: str, resolve_dns: bool = False) -> None:
    if not isinstance(url, str) or not url.strip():
        raise ValueError("URL must be a non-empty string")
    if url != url.strip():
        raise ValueError(f"URL has leading/trailing whitespace: {url!r}")
    parsed = urllib.parse.urlsplit(url)
    if parsed.scheme != "https":
        raise ValueError(f"URL must use https://: {url}")
    if not parsed.hostname:
        raise ValueError(f"URL has no hostname: {url}")
    if parsed.username is not None or parsed.password is not None:
        raise ValueError(f"URL must not contain credentials: {url}")
    port = parsed.port
    if port is not None and port != 443:
        raise ValueError(f"URL must use standard HTTPS port 443: {url}")
    if resolve_dns:
        try:
            infos = socket.getaddrinfo(parsed.hostname, 443, type=socket.SOCK_STREAM)
        except OSError as exc:
            raise ValueError(f"DNS lookup failed for {parsed.hostname}: {exc}") from exc
        ips = {info[4][0] for info in infos}
        if not ips:
            raise ValueError(f"DNS returned no addresses for {parsed.hostname}")
        for ip_str in sorted(ips):
            if not is_public_ip(ip_str):
                raise ValueError(
                    f"Host {parsed.hostname} resolves to non-public IP {ip_str}"
                )


def load_index(path: str) -> list:
    size = os.path.getsize(path)
    if size > MAX_INDEX_BYTES:
        raise ValueError(f"{path} is {size} bytes (max {MAX_INDEX_BYTES})")
    with open(path, "r", encoding="utf-8") as f:
        data = json.load(f)
    if not isinstance(data, list):
        raise ValueError("Root JSON value must be an array")
    if not data:
        raise ValueError("Catalog list must not be empty")
    if len(data) > MAX_CATALOGS:
        raise ValueError(f"Too many catalogs: {len(data)} (max {MAX_CATALOGS})")
    return data


def validate_index_structure(entries: list, resolve_dns: bool = False) -> list:
    errors = []
    seen_names = set()
    seen_urls = set()

    if entries[0] != DEFAULT_ENTRY:
        errors.append(
            f"First entry must remain {DEFAULT_ENTRY!r}, got {entries[0]!r}"
        )

    for idx, item in enumerate(entries):
        prefix = f"entries[{idx}]"
        if not isinstance(item, dict):
            errors.append(f"{prefix}: expected object")
            continue
        extra_keys = set(item.keys()) - {"name", "url"}
        if extra_keys:
            errors.append(f"{prefix}: unexpected keys {sorted(extra_keys)}")
        name = item.get("name")
        url = item.get("url")
        if not isinstance(name, str) or not name.strip():
            errors.append(f"{prefix}: 'name' must be a non-empty string")
        else:
            if name != name.strip():
                errors.append(f"{prefix}: 'name' has leading/trailing whitespace")
            if len(name) > MAX_NAME_LEN:
                errors.append(
                    f"{prefix}: 'name' is {len(name)} chars (max {MAX_NAME_LEN})"
                )
            key = name.casefold()
            if key in seen_names:
                errors.append(f"{prefix}: duplicate catalog name {name!r}")
            seen_names.add(key)

        try:
            validate_public_https_url(url, resolve_dns=resolve_dns)
        except ValueError as exc:
            errors.append(f"{prefix}: {exc}")
        else:
            if url in seen_urls:
                errors.append(f"{prefix}: duplicate catalog url {url!r}")
            seen_urls.add(url)

    return errors


def fetch_and_validate_catalog(url: str) -> tuple[int, list[str]]:
    errors = []
    validate_public_https_url(url, resolve_dns=True)
    opener = urllib.request.build_opener(NoHttpDowngradeRedirectHandler())
    req = urllib.request.Request(
        url,
        headers={
            "User-Agent": "f515-manager-catalogs-validator/1.0",
            "Accept": "application/json",
        },
    )
    try:
        with opener.open(req, timeout=25) as resp:
            if resp.status != 200:
                return 0, [f"HTTP {resp.status} for {url}"]
            body = resp.read(MAX_CATALOG_BYTES + 1)
    except urllib.error.HTTPError as exc:
        return 0, [f"HTTP {exc.code} for {url}"]
    except Exception as exc:
        return 0, [f"Failed to fetch {url}: {exc}"]

    if len(body) > MAX_CATALOG_BYTES:
        return 0, [f"Catalog exceeds {MAX_CATALOG_BYTES} bytes: {url}"]

    try:
        parsed = json.loads(body.decode("utf-8"))
    except Exception as exc:
        return 0, [f"Invalid UTF-8 JSON at {url}: {exc}"]

    if isinstance(parsed, list):
        apps = parsed
    elif isinstance(parsed, dict):
        apps = parsed.get("apps")
        if not isinstance(apps, list):
            return 0, [f"Catalog object at {url} must contain an 'apps' array"]
    else:
        return 0, [f"Catalog at {url} must be a JSON object or array"]

    if not apps:
        errors.append(f"Catalog at {url} has 0 apps")
    if len(apps) > MAX_APPS:
        errors.append(f"Catalog at {url} has {len(apps)} apps (max {MAX_APPS})")

    valid_apps = 0
    for i, app in enumerate(apps[:MAX_APPS]):
        if not isinstance(app, dict):
            errors.append(f"{url}: apps[{i}] is not an object")
            continue
        app_url = app.get("url")
        try:
            validate_public_https_url(app_url, resolve_dns=True)
        except ValueError as exc:
            errors.append(f"{url}: apps[{i}]: {exc}")
            continue
        valid_apps += 1

    if apps and valid_apps == 0:
        errors.append(f"Catalog at {url} has no valid app entries")

    return valid_apps, errors


def check_pr_body(pr_body: str) -> list[str]:
    required = [
        ("написаны лично мной", "подтверждение личного авторства программ"),
        ("без использования реверс-инжиниринга", "отсутствие реверс-инжиниринга существующих F515 APK"),
        (
            "согласен на анализ добавляемых приложений на отсутствие конфликтов",
            "согласие на анализ приложений на отсутствие конфликтов",
        ),
    ]
    checked_lines = [
        line.strip().lower()
        for line in pr_body.splitlines()
        if line.strip().lower().startswith("- [x]")
    ]
    missing = []
    for needle, label in required:
        if not any(needle in line for line in checked_lines):
            missing.append(f"Не отмечена обязательная галочка в описании PR: {label}")
    return missing


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("index", nargs="?", default="f515-catalogs.json")
    parser.add_argument("--base", help="Path to base f515-catalogs.json for diff checks")
    parser.add_argument("--fetch", action="store_true", help="Fetch and validate catalog URLs")
    parser.add_argument(
        "--strict-all",
        action="store_true",
        help="Treat fetch failures on unchanged entries as errors too",
    )
    parser.add_argument(
        "--check-pr-body-env",
        help="Environment variable containing PR description to check required checkboxes",
    )
    args = parser.parse_args()

    errors = []
    warnings = []

    try:
        entries = load_index(args.index)
    except Exception as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    errors.extend(validate_index_structure(entries, resolve_dns=args.fetch))

    changed_urls = None
    if args.base and os.path.exists(args.base):
        base_entries = load_index(args.base)
        base_by_url = {e["url"]: e["name"] for e in base_entries if isinstance(e, dict) and "url" in e}
        cur_by_url = {e["url"]: e["name"] for e in entries if isinstance(e, dict) and "url" in e}

        added = [u for u in cur_by_url if u not in base_by_url]
        removed = [u for u in base_by_url if u not in cur_by_url]
        renamed = [u for u in cur_by_url if u in base_by_url and cur_by_url[u] != base_by_url[u]]
        changed_urls = set(added) | set(renamed)

        print(f"Diff vs base: +{len(added)} added, ~{len(renamed)} renamed, -{len(removed)} removed")
        for u in added:
            print(f"  + {cur_by_url[u]} -> {u}")
        for u in renamed:
            print(f"  ~ {base_by_url[u]} -> {cur_by_url[u]} ({u})")
        for u in removed:
            print(f"  - {base_by_url[u]} ({u})")

    if args.fetch and not errors:
        for item in entries:
            url = item["url"]
            name = item["name"]
            is_strict = args.strict_all or changed_urls is None or (url in changed_urls)
            count, fetch_errs = fetch_and_validate_catalog(url)
            if fetch_errs:
                if is_strict:
                    errors.extend(fetch_errs)
                else:
                    warnings.extend([f"[unchanged: {name}] {e}" for e in fetch_errs])
            else:
                print(f"OK: {name} ({url}) — {count} apps")

    if args.check_pr_body_env:
        pr_body = os.environ.get(args.check_pr_body_env, "")
        errors.extend(check_pr_body(pr_body))

    for w in warnings:
        print(f"WARNING: {w}", file=sys.stderr)
    for e in errors:
        print(f"ERROR: {e}", file=sys.stderr)

    if errors:
        return 1
    print(f"Validation passed ({len(entries)} catalogs).")
    return 0


if __name__ == "__main__":
    sys.exit(main())
