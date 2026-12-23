#!/usr/bin/env python3
"""Validate catalogs/*.json and optionally build f515-catalogs.json."""

import argparse
import ipaddress
import json
import os
import re
import socket
import sys
import urllib.error
import urllib.parse
import urllib.request

MAX_FILE_BYTES = 16 * 1024
MAX_INDEX_BYTES = 256 * 1024
MAX_CATALOGS = 20
MAX_NAME_LEN = 40
MAX_CATALOG_BYTES = 2 * 1024 * 1024
MAX_APPS = 500
SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,39}\.json$")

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


def load_catalog_files(catalogs_dir: str, resolve_dns: bool = False):
    errors = []
    entries = [dict(DEFAULT_ENTRY)]
    file_entries = []

    if not os.path.isdir(catalogs_dir):
        return entries, file_entries, [f"Directory not found: {catalogs_dir}"]

    seen_names = {DEFAULT_ENTRY["name"].casefold()}
    seen_urls = {DEFAULT_ENTRY["url"]}

    names = sorted(
        f for f in os.listdir(catalogs_dir) if not f.startswith(".")
    )

    for fname in names:
        fpath = os.path.join(catalogs_dir, fname)
        rel = os.path.join("catalogs", fname)
        if not os.path.isfile(fpath):
            errors.append(f"{rel}: expected a regular file")
            continue
        if not SLUG_RE.match(fname):
            errors.append(
                f"{rel}: filename must match ^[a-z0-9][a-z0-9-]{{0,39}}\\.json$"
            )
            continue
        size = os.path.getsize(fpath)
        if size > MAX_FILE_BYTES:
            errors.append(f"{rel}: file is {size} bytes (max {MAX_FILE_BYTES})")
            continue
        try:
            with open(fpath, "r", encoding="utf-8") as f:
                item = json.load(f)
        except Exception as exc:
            errors.append(f"{rel}: invalid UTF-8 JSON: {exc}")
            continue

        if not isinstance(item, dict):
            errors.append(f"{rel}: root JSON value must be an object")
            continue

        extra_keys = set(item.keys()) - {"name", "url"}
        if extra_keys:
            errors.append(f"{rel}: unexpected keys {sorted(extra_keys)}")

        name = item.get("name")
        url = item.get("url")
        ok = True

        if not isinstance(name, str) or not name.strip():
            errors.append(f"{rel}: 'name' must be a non-empty string")
            ok = False
        else:
            if name != name.strip():
                errors.append(f"{rel}: 'name' has leading/trailing whitespace")
                ok = False
            if len(name) > MAX_NAME_LEN:
                errors.append(
                    f"{rel}: 'name' is {len(name)} chars (max {MAX_NAME_LEN})"
                )
                ok = False
            key = name.casefold()
            if key in seen_names:
                errors.append(f"{rel}: duplicate catalog name {name!r}")
                ok = False
            seen_names.add(key)

        try:
            validate_public_https_url(url, resolve_dns=resolve_dns)
        except ValueError as exc:
            errors.append(f"{rel}: {exc}")
            ok = False
        else:
            if url in seen_urls:
                errors.append(f"{rel}: duplicate catalog url {url!r}")
                ok = False
            seen_urls.add(url)

        if ok:
            entry = {"name": name, "url": url}
            entries.append(entry)
            file_entries.append((rel, entry))

    if len(entries) > MAX_CATALOGS:
        errors.append(f"Too many catalogs: {len(entries)} (max {MAX_CATALOGS})")

    return entries, file_entries, errors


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
        (
            "без использования реверс-инжиниринга",
            "отсутствие реверс-инжиниринга существующих F515 APK",
        ),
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
    parser.add_argument(
        "--catalogs-dir",
        default="catalogs",
        help="Directory with per-catalog JSON files (default: catalogs)",
    )
    parser.add_argument(
        "--changed-file",
        action="append",
        default=[],
        help="Changed file path relative to repo root (can be repeated; strict fetch applies to these)",
    )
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
    parser.add_argument(
        "--output",
        help="Write assembled f515-catalogs.json to this path",
    )
    args = parser.parse_args()

    entries, file_entries, errors = load_catalog_files(
        args.catalogs_dir, resolve_dns=args.fetch
    )
    warnings = []

    changed_set = {os.path.normpath(p) for p in args.changed_file}

    if args.fetch and not errors:
        # Always check default catalog on full runs; in PRs strict-check changed catalog files
        targets = [(None, DEFAULT_ENTRY)] + file_entries
        for rel, item in targets:
            url = item["url"]
            name = item["name"]
            if args.strict_all or not changed_set:
                is_strict = True
            else:
                is_strict = rel is not None and os.path.normpath(rel) in changed_set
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

    rendered = json.dumps(entries, ensure_ascii=False, indent=2) + "\n"
    if len(rendered.encode("utf-8")) > MAX_INDEX_BYTES:
        print(
            f"ERROR: assembled f515-catalogs.json exceeds {MAX_INDEX_BYTES} bytes",
            file=sys.stderr,
        )
        return 1

    if args.output:
        with open(args.output, "w", encoding="utf-8") as f:
            f.write(rendered)
        print(f"Wrote {args.output} ({len(entries)} catalogs).")
    else:
        print(f"Validation passed ({len(entries)} catalogs).")

    return 0


if __name__ == "__main__":
    sys.exit(main())
