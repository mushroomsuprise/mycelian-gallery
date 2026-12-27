# Copyright (c) 2024-2026 Mycelian
# SPDX-License-Identifier: MIT
"""Checks submitted template packs and keeps the gallery's list. Python 3.9+, no other packages.

    python tools/gallery.py check FILE        look at a pack on this computer
    python tools/gallery.py index             write index.json again from packs/
    python tools/gallery.py review            (workflow) check the pack attached to a submission
    python tools/gallery.py publish           (workflow) add the pack a maintainer approved

The two workflow commands read what happened from GITHUB_EVENT_PATH, so nothing people type ever
reaches a shell. A pack is published only when its SHA-256 is the one in the maintainer's comment:
an attachment that was swapped after the review doesn't get in.
"""

from __future__ import annotations

import datetime
import hashlib
import io
import json
import os
import re
import stat
import sys
import urllib.request
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
FORMAT, PACK_VERSION = "mycelian-template-bundle", 2
MAX_BYTES, MAX_UNPACKED, MAX_FILES, MAX_JSON = 10 * 1024 * 1024, 80 * 1024 * 1024, 500, 5 * 1024 * 1024
MAX_PREVIEW = 1024 * 1024
CATEGORIES = ("Theme", "Alerts", "Goals", "Screens", "Speedrun", "Subathon", "Games", "Other")
LIMITS = {"title": 60, "author": 40, "description": 400}
ASSETS = {".png", ".jpg", ".jpeg", ".gif", ".webp", ".apng", ".avif", ".bmp", ".ico", ".svg", ".mp3", ".wav", ".ogg", ".oga", ".m4a", ".aac",
          ".flac", ".opus", ".mp4", ".webm", ".mov", ".m4v", ".ttf", ".otf", ".woff", ".woff2", ".json", ".txt", ".css"}
PICTURES = ((b"\x89PNG\r\n\x1a\n", "png"), (b"\xff\xd8\xff", "jpg"), (b"RIFF", "webp"))
KNOWN = re.compile(r"manifest\.json|looks\.json|preview\.(?:png|jpe?g|webp)|scenes/\d{1,3}\.json|templates/\d{1,3}/(?:model\.json|config\.json|assets/.+)")
ATTACHMENT = re.compile(r"https://github\.com/(?:user-attachments/files/\d+|[\w.-]+/[\w.-]+/files/\d+)/[\w.%-]+\.zip")
HTML = re.compile(r"<\s*[a-zA-Z!/]|\bon[a-z]{3,}\s*=|javascript:", re.I)
HOST = re.compile(r"(?:https?:|wss?:)?//([A-Za-z0-9.-]+\.[A-Za-z]{2,}|\d+\.\d+\.\d+\.\d+)", re.I)
MARK = "<!-- mycelian-gallery-report -->"


class Problem(Exception):
    """The pack can't be listed; the text is for its creator."""


def clean(value, key):
    return re.sub(r"[\x00-\x1f\x7f]+", " ", str(value or "")).strip()[:LIMITS[key]]


def strings(value):
    if isinstance(value, dict):
        for k, v in value.items():
            yield str(k)
            yield from strings(v)
    elif isinstance(value, list):
        for v in value:
            yield from strings(v)
    elif isinstance(value, str):
        yield value


def members_of(zf):
    out, total = {}, 0
    for info in zf.infolist():
        if info.is_dir():
            continue
        name = info.filename.replace("\\", "/")
        if name.startswith("/") or re.match(r"[A-Za-z]:", name) or ".." in name.split("/") or "\x00" in name or stat.S_ISLNK(info.external_attr >> 16):
            raise Problem(f"Unsafe path in the file: {name[:80]!r}.")
        if info.flag_bits & 1:
            raise Problem("The file is protected with a password.")
        total += info.file_size
        if name in out or len(out) >= MAX_FILES or total > MAX_UNPACKED:
            raise Problem("The file lists something twice, has too many files, or unpacks to too much.")
        out[name] = info
    return out


def read_json(zf, members, name):
    if name not in members:
        raise Problem(f"{name} is missing.")
    if members[name].file_size > MAX_JSON:
        raise Problem(f"{name} is too large.")
    try:
        return json.loads(zf.read(members[name]).decode("utf-8"))
    except (ValueError, RuntimeError, zipfile.BadZipFile) as exc:
        raise Problem(f"{name} isn't valid.") from exc


def inspect(data: bytes) -> dict:
    """Everything the list and the reviewer need to know about a pack. Raises Problem."""
    if len(data) > MAX_BYTES:
        raise Problem(f"The file is larger than {MAX_BYTES // 1048576} MB.")
    try:
        zf = zipfile.ZipFile(io.BytesIO(data))
    except zipfile.BadZipFile as exc:
        raise Problem("The attachment isn't a template pack.") from exc
    with zf:
        members = members_of(zf)
        manifest = read_json(zf, members, "manifest.json")
        if not isinstance(manifest, dict) or manifest.get("format") != FORMAT or manifest.get("format_version") != PACK_VERSION:
            raise Problem("The attachment isn't a template pack. Use Share → Send to the gallery in Mycelian to make one.")
        unknown = [n for n in members if not KNOWN.fullmatch(n) or ("/assets/" in n and Path(n).suffix.lower() not in ASSETS)]
        if unknown:
            raise Problem("These files don't belong in a pack: " + ", ".join(repr(n[:80]) for n in unknown[:10]) + ".")
        info = {key: clean(manifest.get(key), key) for key in LIMITS}
        missing = [key for key in LIMITS if not info[key]]
        if missing:
            raise Problem(f"The pack has no {' and no '.join(missing)}.")
        info["category"] = manifest.get("category") if manifest.get("category") in CATEGORIES else "Other"
        version = str(manifest.get("app_version") or "")
        info["min_app"] = version if re.fullmatch(r"\d+(\.\d+){1,3}", version) else ""
        picture = next((zf.read(m) for n, m in members.items() if n.startswith("preview.") and m.file_size <= MAX_PREVIEW), b"")
        info["picture"] = next((kind for magic, kind in PICTURES if picture.startswith(magic) and (kind != "webp" or picture[8:12] == b"WEBP")), "")
        if not info["picture"]:
            raise Problem("The pack needs a picture (PNG, JPEG or WebP, up to 1 MB).")
        info["picture_data"] = picture
        numbers = sorted({n.split("/")[1] for n in members if n.startswith("templates/")}, key=int)
        info["scripts"], info["notes"], info["names"] = {}, [], []
        for n in numbers:
            model = read_json(zf, members, f"templates/{n}/model.json")
            if not isinstance(model, dict) or not isinstance(model.get("elements"), list):
                raise Problem("A template in the pack isn't valid.")
            name = str(model.get("template_name") or "")[:80]
            info["names"].append(name)
            if str(model.get("advanced_js") or "").strip():
                info["scripts"][name] = str(model["advanced_js"])
            config = read_json(zf, members, f"templates/{n}/config.json") if f"templates/{n}/config.json" in members else {}
            values = [e.get("value") for e in (config.get("elements") or []) if isinstance(e, dict)] if isinstance(config, dict) else []
            texts = list(strings([{k: v for k, v in model.items() if k != "advanced_js"}, values]))
            if any(HTML.search(t) for t in texts):
                info["notes"].append(f"{name}: HTML code in its texts")
            if any(re.search(r"\{[{%#]", t) for t in texts):
                info["notes"].append(f"{name}: template code ({{{{ or {{%) in its texts. Mycelian turns it off, but nobody needs it")
            hosts = sorted({h.lower() for t in texts for h in HOST.findall(t)})
            if hosts:
                info["notes"].append(f"{name}: loads from {', '.join(hosts[:20])}")
        for n, m in members.items():
            if n.lower().endswith(".svg") and re.search(rb"<script|\bon\w+\s*=|javascript:", zf.read(m), re.I):
                raise Problem(f"{n.rsplit('/', 1)[-1]!r} is a picture with a script in it.")
        scenes = [n for n in members if n.startswith("scenes/")]
        looks = read_json(zf, members, "looks.json") if "looks.json" in members else {}
        info["templates"], info["scenes"], info["looks"] = len(numbers), len(scenes), len(looks) if isinstance(looks, dict) else 0
        if not numbers and not info["looks"]:
            raise Problem("There is nothing in the pack.")
        broken = zf.testzip()
        if broken:
            raise Problem(f"{broken!r} is damaged.")
    info.update(sha256=hashlib.sha256(data).hexdigest(), size=len(data), custom_code=bool(info["scripts"] or info["notes"]),
                files=sorted(n for n in members if "/assets/" in n))
    return info


# ----- the list -------------------------------------------------------------------------


def entry(pack_id, info, added):
    keys = ("title", "author", "description", "category", "sha256", "size", "templates", "scenes", "looks", "custom_code", "min_app", "picture")
    return {"id": pack_id, **{k: info[k] for k in keys}, "added": added}


def rebuild(root: Path, today: str) -> list:
    """Write index.json and previews/ from the files in packs/. Dates of packs that stay are kept."""
    path = root / "index.json"
    try:
        old = {p["id"]: p for p in json.loads(path.read_text(encoding="utf-8"))["packs"]}
    except (OSError, ValueError, KeyError, TypeError):
        old = {}
    packs, pictures = [], set()
    (root / "previews").mkdir(exist_ok=True)
    for file in sorted((root / "packs").glob("*.mycelian")):
        info = inspect(file.read_bytes())
        before = old.get(file.stem, {})
        packs.append(entry(file.stem, info, before.get("added") if before.get("sha256") == info["sha256"] else today))
        picture = root / "previews" / f"{file.stem}.{info['picture']}"
        picture.write_bytes(info["picture_data"])
        pictures.add(picture.name)
    for file in (root / "previews").iterdir():
        if file.name not in pictures and file.name != ".gitkeep":
            file.unlink()
    path.write_text(json.dumps({"format": "mycelian-gallery", "version": 1, "packs": packs}, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
    return packs


def add(root: Path, data: bytes, today: str, replace: bool = False) -> str:
    """Put a pack in the gallery and return its id."""
    info = inspect(data)
    base = re.sub(r"[^a-z0-9]+", "-", info["title"].lower()).strip("-")[:50] or "pack"
    pack_id, n = base, 2
    while not replace and (root / "packs" / f"{pack_id}.mycelian").exists():
        pack_id, n = f"{base}-{n}", n + 1
    (root / "packs" / f"{pack_id}.mycelian").write_bytes(data)
    rebuild(root, today)
    return pack_id


# ----- the workflows --------------------------------------------------------------------


def fenced(text: str) -> str:
    """Text someone else wrote, as a code block it can't break out of."""
    longest = max((len(run) for run in re.findall(r"`+", text)), default=0)
    fence = "`" * max(3, longest + 1)
    return f"{fence}\n{text}\n{fence}"


def report(info: dict) -> str:
    facts = [f"Name: {info['title']}", f"By: {info['author']}", f"Category: {info['category']}", f"About: {info['description']}",
             f"Size: {info['size'] / 1048576:.1f} MB", f"Templates: {', '.join(info['names']) or 'none'}", f"Scenes: {info['scenes']}, restyled overlays: {info['looks']}",
             f"Media files: {len(info['files'])}"]
    lines = [MARK, "The automatic checks passed. A person looks at it next.", "", fenced("\n".join(facts))]
    if info["notes"]:
        lines += ["", "**Look at these:**", fenced("\n".join(info["notes"]))]
    for name, code in info["scripts"].items():
        lines += ["", "**This template runs its own JavaScript:**", fenced(f"{name}\n\n{code[:15000]}{' … (cut off, read the rest in the file)' if len(code) > 15000 else ''}")]
    if info["files"]:
        lines += ["", "<details><summary>Media files</summary>", "", fenced("\n".join(info["files"][:200])), "</details>"]
    lines += ["", "Maintainer: install the attached file in Mycelian and look at it. To list it, comment exactly this (add ` replace` to update a pack with the same name):", "",
              fenced(f"/publish {info['sha256']}")]
    return "\n".join(lines)[:60000]


def attached(body: str) -> bytes:
    found = sorted(set(ATTACHMENT.findall(body or "")))
    if len(found) != 1:
        raise Problem("Attach exactly one .zip file that Mycelian made. Edit your submission to change it.")
    with urllib.request.urlopen(urllib.request.Request(found[0], headers={"User-Agent": "mycelian-gallery"}), timeout=60) as reply:
        data = reply.read(MAX_BYTES + 1)
    if len(data) > MAX_BYTES:
        raise Problem(f"The file is larger than {MAX_BYTES // 1048576} MB.")
    return data


def workflow(command: str, root: Path = ROOT) -> str:
    """The comment to post. Raises Problem when the answer is no."""
    event = json.loads(Path(os.environ["GITHUB_EVENT_PATH"]).read_text(encoding="utf-8"))
    body = event["issue"].get("body") or ""
    if command == "review":
        return report(inspect(attached(body)))
    asked = re.fullmatch(r"/publish ([0-9a-f]{64})( replace)?", event["comment"]["body"].strip())
    if not asked or event["comment"].get("author_association") not in ("OWNER", "MEMBER", "COLLABORATOR"):
        raise Problem("To list a pack, a maintainer comments the /publish line from the report.")
    data = attached(body)
    if hashlib.sha256(data).hexdigest() != asked.group(1):
        raise Problem("The attached file isn't the one that was reviewed, so it wasn't published. Look at the newest report.")
    pack_id = add(root, data, datetime.date.today().isoformat(), replace=bool(asked.group(2)))
    return f"Published as `{pack_id}`. It shows up in Mycelian within a few minutes. Thank you for sharing!"


def main(argv: list) -> int:
    command = argv[1] if len(argv) > 1 else ""
    try:
        if command == "check" and len(argv) == 3:
            print(report(inspect(Path(argv[2]).read_bytes())))
        elif command == "index":
            print(f"{len(rebuild(ROOT, datetime.date.today().isoformat()))} packs listed")
        elif command in ("review", "publish"):
            Path(os.environ["REPLY_FILE"]).write_text(workflow(command), encoding="utf-8")
        else:
            print(__doc__)
            return 2
    except Problem as exc:
        text = f"{MARK}\nThis pack can't be listed yet:\n\n{fenced(str(exc))}"
        if command in ("review", "publish"):
            Path(os.environ["REPLY_FILE"]).write_text(text, encoding="utf-8")
        print(text)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
