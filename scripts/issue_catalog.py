#!/usr/bin/env python3
"""Parse, validate, and apply F515 Manager catalog requests submitted via GitHub Issue Forms."""

import argparse
import json
import os
import re
import sys

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
if SCRIPT_DIR not in sys.path:
    sys.path.insert(0, SCRIPT_DIR)

import validate  # noqa: E402

CYR_MAP = {
    "а": "a", "б": "b", "в": "v", "г": "g", "д": "d", "е": "e", "ё": "e",
    "ж": "zh", "з": "z", "и": "i", "й": "y", "к": "k", "л": "l", "м": "m",
    "н": "n", "о": "o", "п": "p", "р": "r", "с": "s", "т": "t", "у": "u",
    "ф": "f", "х": "kh", "ц": "ts", "ч": "ch", "ш": "sh", "щ": "shch",
    "ъ": "", "ы": "y", "ь": "", "э": "e", "ю": "yu", "я": "ya",
}

REQUIRED_CHECKS = [
    ("написаны лично мной", "подтверждение личного авторства программ"),
    (
        "без использования реверс-инжиниринга",
        "отсутствие реверс-инжиниринга других существующих на платформе F515 APK",
    ),
    (
        "согласен на анализ добавляемых приложений на отсутствие конфликтов",
        "согласие на анализ приложений на отсутствие конфликтов",
    ),
    (
        "доступны по общедоступным ссылкам https",
        "подтверждение технических требований HTTPS/размеров",
    ),
]


def parse_issue_sections(body: str) -> dict[str, str]:
    sections: dict[str, list[str]] = {}
    current = None
    for line in body.splitlines():
        m = re.match(r"^###\s+(.+?)\s*$", line)
        if m:
            current = m.group(1)
            sections[current] = []
        elif current is not None:
            sections[current].append(line)
    return {k: "\n".join(v).strip() for k, v in sections.items()}


def clean_field(val: str) -> str:
    val = val.strip()
    if val == "_No response_":
        return ""
    return val


def make_slug(name: str, issue_number: int, catalogs_dir: str) -> str:
    out = []
    for ch in name.lower():
        if ch in CYR_MAP:
            out.append(CYR_MAP[ch])
        elif ch.isascii() and ch.isalnum():
            out.append(ch)
        else:
            out.append("-")
    slug = re.sub(r"-+", "-", "".join(out)).strip("-")
    if not slug or not slug[0].isalnum():
        slug = f"catalog-{issue_number}"
    slug = slug[:40].rstrip("-") or f"catalog-{issue_number}"

    candidate = slug
    suffix = 2
    while os.path.exists(os.path.join(catalogs_dir, f"{candidate}.json")):
        tail = f"-{suffix}"
        candidate = f"{slug[: 40 - len(tail)].rstrip('-')}{tail}"
        suffix += 1
    return candidate


def check_agreements(section_text: str) -> list[str]:
    checked_lines = [
        line.strip().lower()
        for line in section_text.splitlines()
        if line.strip().lower().startswith("- [x]")
    ]
    missing = []
    for needle, label in REQUIRED_CHECKS:
        if not any(needle in line for line in checked_lines):
            missing.append(f"Не отмечен обязательный пункт: {label}")
    return missing


def inspect_catalog_apps(url: str) -> tuple[list[dict], list[str]]:
    """Fetch and validate catalog JSON, returning (app_summaries, errors)."""
    import urllib.error
    import urllib.request

    errors = []
    try:
        validate.validate_public_https_url(url, resolve_dns=True)
    except ValueError as exc:
        return [], [str(exc)]

    opener = urllib.request.build_opener(validate.NoHttpDowngradeRedirectHandler())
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
                return [], [f"HTTP {resp.status} при загрузке {url}"]
            body = resp.read(validate.MAX_CATALOG_BYTES + 1)
    except urllib.error.HTTPError as exc:
        return [], [f"HTTP {exc.code} при загрузке {url}"]
    except Exception as exc:
        return [], [f"Не удалось загрузить {url}: {exc}"]

    if len(body) > validate.MAX_CATALOG_BYTES:
        return [], [f"Размер каталога превышает 2 МБ ({validate.MAX_CATALOG_BYTES} байт)"]

    try:
        parsed = json.loads(body.decode("utf-8"))
    except Exception as exc:
        return [], [f"Некорректный UTF-8 JSON в каталоге: {exc}"]

    if isinstance(parsed, list):
        apps = parsed
    elif isinstance(parsed, dict):
        apps = parsed.get("apps")
        if not isinstance(apps, list):
            return [], ["Корневой JSON-объект каталога должен содержать массив `apps`"]
    else:
        return [], ["Каталог должен быть JSON-объектом или массивом"]

    if not apps:
        errors.append("В каталоге нет ни одного приложения (`apps` пуст)")
    if len(apps) > validate.MAX_APPS:
        errors.append(f"В каталоге {len(apps)} приложений (максимум {validate.MAX_APPS})")

    summaries = []
    for i, app in enumerate(apps[: validate.MAX_APPS]):
        if not isinstance(app, dict):
            errors.append(f"`apps[{i}]` не является JSON-объектом")
            continue
        app_url = app.get("url")
        try:
            validate.validate_public_https_url(app_url, resolve_dns=True)
        except ValueError as exc:
            errors.append(f"`apps[{i}]`: {exc}")
            continue
        summaries.append(
            {
                "name": str(app.get("name") or app.get("pkg") or app_url),
                "pkg": str(app.get("pkg") or ""),
                "version": str(app.get("version") or ""),
                "url": str(app_url),
            }
        )

    if apps and not summaries:
        errors.append("Ни одно приложение в каталоге не прошло проверку URL")

    return summaries, errors


def validate_issue(body: str, catalogs_dir: str, fetch: bool = True):
    sections = parse_issue_sections(body)
    name = clean_field(sections.get("Название каталога", ""))
    url = clean_field(sections.get("URL файла каталога (HTTPS)", ""))
    agreements_text = sections.get("Обязательные условия размещения", "")

    errors = []

    if not name:
        errors.append("Не заполнено поле «Название каталога».")
    elif len(name) > validate.MAX_NAME_LEN:
        errors.append(
            f"Название каталога слишком длинное: {len(name)} знаков (максимум {validate.MAX_NAME_LEN})."
        )

    if not url:
        errors.append("Не заполнено поле «URL файла каталога (HTTPS)».")
    else:
        try:
            validate.validate_public_https_url(url, resolve_dns=fetch)
        except ValueError as exc:
            errors.append(f"Некорректный URL каталога: {exc}")

    errors.extend(check_agreements(agreements_text))

    existing_entries, _, existing_errs = validate.load_catalog_files(
        catalogs_dir, resolve_dns=False
    )
    if existing_errs:
        errors.extend([f"Ошибка текущего реестра: {e}" for e in existing_errs])
    else:
        if len(existing_entries) >= validate.MAX_CATALOGS:
            errors.append(
                f"Достигнут лимит каталогов ({validate.MAX_CATALOGS})."
            )
        if name and any(e["name"].casefold() == name.casefold() for e in existing_entries):
            errors.append(f"Каталог с названием `{name}` уже есть в реестре.")
        if url and any(e["url"] == url for e in existing_entries):
            errors.append(f"Каталог с URL `{url}` уже есть в реестре.")

    apps = []
    if fetch and not errors:
        apps, fetch_errs = inspect_catalog_apps(url)
        errors.extend(fetch_errs)

    return name, url, apps, errors


def format_report(name: str, url: str, apps: list[dict], errors: list[str]) -> str:
    if errors:
        lines = [
            "### ❌ Автопроверка заявки не пройдена",
            "",
            "Исправьте замечания ниже (достаточно отредактировать описание заявки — проверка перезапустится автоматически):",
            "",
        ]
        for err in errors:
            lines.append(f"- {err}")
        return "\n".join(lines) + "\n"

    lines = [
        "### ✅ Автопроверка заявки пройдена",
        "",
        f"- **Название:** `{name}`",
        f"- **URL:** {url}",
        f"- **Найдено приложений:** {len(apps)}",
        "",
    ]
    if apps:
        lines.append("**Приложения в каталоге:**")
        for app in apps[:30]:
            pkg_part = f" (`{app['pkg']}`)" if app["pkg"] else ""
            ver_part = f" — v{app['version']}" if app["version"] else ""
            lines.append(f"- **{app['name']}**{pkg_part}{ver_part}")
        if len(apps) > 30:
            lines.append(f"- …и ещё {len(apps) - 30}")
        lines.append("")
    lines.append(
        "Заявка ожидает модерации. Для одобрения и публикации владелец репозитория поставит метку `approved`."
    )
    return "\n".join(lines) + "\n"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_check = sub.add_parser("check", help="Validate issue body and generate markdown report")
    p_check.add_argument("--catalogs-dir", default="catalogs")
    p_check.add_argument("--body-env", default="ISSUE_BODY")
    p_check.add_argument("--no-fetch", action="store_true")
    p_check.add_argument("--report-file", help="Write markdown report to this path")

    p_apply = sub.add_parser("apply", help="Validate issue and write catalogs/<slug>.json")
    p_apply.add_argument("--catalogs-dir", default="catalogs")
    p_apply.add_argument("--body-env", default="ISSUE_BODY")
    p_apply.add_argument("--issue-number", type=int, required=True)
    p_apply.add_argument("--no-fetch", action="store_true")
    p_apply.add_argument("--github-output", help="Path to $GITHUB_OUTPUT")

    args = parser.parse_args()
    body = os.environ.get(args.body_env, "")
    name, url, apps, errors = validate_issue(
        body, args.catalogs_dir, fetch=not args.no_fetch
    )

    if args.cmd == "check":
        report = format_report(name, url, apps, errors)
        if args.report_file:
            with open(args.report_file, "w", encoding="utf-8") as f:
                f.write(report)
        else:
            print(report)
        return 1 if errors else 0

    if args.cmd == "apply":
        if errors:
            for e in errors:
                print(f"ERROR: {e}", file=sys.stderr)
            return 1
        slug = make_slug(name, args.issue_number, args.catalogs_dir)
        out_path = os.path.join(args.catalogs_dir, f"{slug}.json")
        os.makedirs(args.catalogs_dir, exist_ok=True)
        with open(out_path, "w", encoding="utf-8") as f:
            json.dump({"name": name, "url": url}, f, ensure_ascii=False, indent=2)
            f.write("\n")

        # Sanity check assembled registry
        _, _, reg_errs = validate.load_catalog_files(args.catalogs_dir, resolve_dns=False)
        if reg_errs:
            os.remove(out_path)
            for e in reg_errs:
                print(f"ERROR: {e}", file=sys.stderr)
            return 1

        print(f"Created {out_path} for {name!r} -> {url}")
        if args.github_output:
            with open(args.github_output, "a", encoding="utf-8") as f:
                f.write(f"slug={slug}\n")
                f.write(f"file={out_path}\n")
                f.write(f"name={name}\n")
                f.write(f"url={url}\n")
        return 0

    return 1


if __name__ == "__main__":
    sys.exit(main())
