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
import urllib.parse
import urllib.request
import xml.etree.ElementTree
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
FORMAT, PACK_VERSION = "mycelian-template-bundle", 2
MAX_BYTES, MAX_UNPACKED, MAX_FILES, MAX_JSON = 10 * 1024 * 1024, 80 * 1024 * 1024, 500, 5 * 1024 * 1024
MAX_PREVIEW = 1024 * 1024
MAX_REPORT = 60000  # GitHub takes comments of up to 65536 characters
CATEGORIES = ("Theme", "Alerts", "Goals", "Screens", "Speedrun", "Subathon", "Games", "Other")
LIMITS = {"title": 60, "author": 40, "description": 400}
ASSETS = {".png", ".jpg", ".jpeg", ".gif", ".webp", ".apng", ".avif", ".bmp", ".ico", ".svg", ".mp3", ".wav", ".ogg", ".oga", ".m4a", ".aac",
          ".flac", ".opus", ".mp4", ".webm", ".mov", ".m4v", ".ttf", ".otf", ".woff", ".woff2", ".json", ".txt", ".css"}
PICTURES = ((b"\x89PNG\r\n\x1a\n", "png"), (b"\xff\xd8\xff", "jpg"), (b"RIFF", "webp"))
KNOWN = re.compile(r"manifest\.json|looks\.json|preview\.(?:png|jpe?g|webp)|scenes/\d{1,3}\.json|templates/\d{1,3}/(?:model\.json|config\.json|assets/.+)")
ATTACHMENT = re.compile(r"https://github\.com/(?:user-attachments/files/\d+|[\w.-]+/[\w.-]+/files/\d+)/[\w.%-]+\.zip")
HTML = re.compile(r"<\s*(?:[a-zA-Z!/?{]|$)|\bon[a-z]{3,}\s*=|javascript:|data:[^,]*(?:html|xml)", re.I)
_ADDRESS = re.compile(r"(?:(?:https?|wss?):/*|(?<![\w:/])//)([^/?#\s\"'()<>]+)", re.I)
PACK_ID = re.compile(r"[a-z0-9][a-z0-9-]{0,59}")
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


def hosts_in(text):
    """Internet addresses a browser would open from this text. It forgives a lot: tabs and line breaks inside,
    backslashes, missing slashes, names in front of an @, and escapes in CSS."""
    text = re.sub(r"[\t\r\n]", "", text)
    as_css = re.sub(r"\\([0-9a-fA-F]{1,6})\s?", lambda m: chr(int(m.group(1), 16)) if int(m.group(1), 16) < 0x110000 else "", text)
    out = set()
    for found in _ADDRESS.findall(as_css.replace("\\", "/")) + (_ADDRESS.findall(text.replace("\\", "/")) if as_css != text else []):
        host = urllib.parse.unquote(found).rsplit("@", 1)[-1].lower()
        host = host if host.startswith("[") else host.split(":")[0]
        out.add(host if re.fullmatch(r"(?:[\w-]+\.)+[^\W\d][\w-]+|\d+(?:\.\d+){3}", host) else "an unusual address")
    return out


def dicts(value):
    if isinstance(value, dict):
        yield value
    for v in value.values() if isinstance(value, dict) else value if isinstance(value, list) else ():
        yield from dicts(v)


def check_svg(name, data):
    """A picture must be only a picture: no scripts, no HTML inside, no handlers."""
    try:
        text = data.decode("utf-8-sig")
        if re.search(r"<!ENTITY|<!DOCTYPE[^>]*\[", text, re.I):
            raise ValueError("entities")
        for node in xml.etree.ElementTree.fromstring(text).iter():
            tag = str(node.tag).rsplit("}", 1)[-1].lower()
            values = "".join("".join(v.split()) for v in node.attrib.values()).lower()
            if tag in ("script", "foreignobject", "handler", "iframe") or "javascript:" in values or "data:text/html" in values or any(
                    key.rsplit("}", 1)[-1].lower().startswith("on") for key in node.attrib):
                raise Problem(f"{name!r} is a picture with a script or a web page in it.")
    except (ValueError, xml.etree.ElementTree.ParseError) as exc:
        raise Problem(f"{name!r} can't be checked. Save it again as a plain SVG, or use a PNG.") from exc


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
        info["scripts"], info["notes"], info["names"] = [], [], []
        for n in numbers:
            model = read_json(zf, members, f"templates/{n}/model.json")
            if not isinstance(model, dict) or not isinstance(model.get("elements"), list):
                raise Problem("A template in the pack isn't valid.")
            name = str(model.get("template_name") or "").strip()
            if not name or len(name) > 80:
                raise Problem("Every template needs a name of up to 80 characters.")
            if name.lower() in {n.lower() for n in info["names"]}:
                raise Problem(f"Two templates are called {name!r}.")
            info["names"].append(name)
            if str(model.get("advanced_js") or "").strip():
                info["scripts"].append((name, str(model["advanced_js"])))
            config = read_json(zf, members, f"templates/{n}/config.json") if f"templates/{n}/config.json" in members else {}
            values = [e.get("value") for e in (config.get("elements") or []) if isinstance(e, dict)] if isinstance(config, dict) else []
            texts = list(strings([{k: v for k, v in model.items() if k != "advanced_js"}, values]))
            if any(HTML.search(t) for t in texts):
                info["notes"].append(f"{name}: HTML code in its texts")
            if any(re.search(r"\{[{%#]", t) for t in texts):
                info["notes"].append(f"{name}: template code ({{{{ or {{%) in its texts. Mycelian turns it off, but nobody needs it")
            if any(e.get("type") == "embed" for e in model["elements"] if isinstance(e, dict)):
                info["notes"].append(f"{name}: shows another web page in a block")
            if any(str(d.get("method") or "").strip().upper() in ("POST", "PUT", "PATCH", "DELETE") for d in dicts(model["elements"])):
                info["notes"].append(f"{name}: sends commands to Twitch from the user's account")
            hosts = sorted(set().union(*map(hosts_in, texts)))
            if hosts:
                info["notes"].append(f"{name}: loads from {', '.join(hosts[:20])}")
        for n, m in members.items():
            if n.lower().endswith(".svg"):
                check_svg(n.rsplit("/", 1)[-1], zf.read(m))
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
    """Write index.json and previews/ from the files in packs/. Dates of packs that stay are kept.

    A file that can't be listed is left out and printed, so it doesn't hold up everyone else's packs."""
    path = root / "index.json"
    try:
        old = {p["id"]: p for p in json.loads(path.read_text(encoding="utf-8"))["packs"]}
    except (OSError, ValueError, KeyError, TypeError):
        old = {}
    packs, pictures = [], set()
    (root / "previews").mkdir(exist_ok=True)
    for file in sorted((root / "packs").glob("*.mycelian")):
        if not PACK_ID.fullmatch(file.stem):
            print(f"Left out {file.name}: use only small letters, digits and dashes in its name.")
            continue
        try:
            info = inspect(file.read_bytes())
        except Problem as exc:
            print(f"Left out {file.name}: {exc}")
            continue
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


def base_id(title: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", title.lower()).strip("-")[:50].strip("-") or "pack"


def add(root: Path, data: bytes, today: str, replace: str = "") -> str:
    """Put a pack in the gallery and return its id. ``replace``: the id of the pack it is a new version of."""
    info = inspect(data)
    base = base_id(info["title"])
    pack_id, n = replace or base, 2
    if replace and not (root / "packs" / f"{replace}.mycelian").exists():
        raise Problem(f"There is no pack {replace!r} to replace.")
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


def same_name(root: Path, title: str) -> list:
    """Listed packs this one may be a new version of."""
    try:
        packs = json.loads((root / "index.json").read_text(encoding="utf-8"))["packs"]
        return [p for p in packs if base_id(p["title"]) == base_id(title)]
    except (OSError, ValueError, KeyError, TypeError):
        return []


def report(info: dict, root: Path = ROOT) -> str:
    facts = [f"Name: {info['title']}", f"By: {info['author']}", f"Category: {info['category']}", f"About: {info['description']}",
             f"Size: {info['size'] / 1048576:.1f} MB", f"Templates: {', '.join(info['names']) or 'none'}", f"Scenes: {info['scenes']}, restyled overlays: {info['looks']}",
             f"Media files: {len(info['files'])}"]
    lines = [MARK, "The automatic checks passed. A person looks at it next.", "", fenced("\n".join(facts))]
    if info["notes"]:
        lines += ["", "**Look at these:**", fenced("\n".join(info["notes"]))]
    for name, code in info["scripts"]:
        lines += ["", "**This template runs its own JavaScript:**", fenced(f"{name}\n\n{code[:15000]}{' … (cut off, read the rest in the file)' if len(code) > 15000 else ''}")]
    if info["files"]:
        lines += ["", "<details><summary>Media files</summary>", "", fenced("\n".join(info["files"][:200])), "</details>"]
    lines += ["", "Maintainer: install the attached file in Mycelian and look at it. To list it, comment exactly this:", "",
              fenced(f"/publish {info['sha256']}")]
    for old in same_name(root, info["title"]):
        lines += ["", "To put it in the place of this listed pack instead. **Check that it is the same creator:**",
                  fenced(f"{old['title']}, by {old['author']}\n\n/publish {info['sha256']} replace {old['id']}")]
    text = "\n".join(lines)
    if len(text) > MAX_REPORT:
        raise Problem("The pack has too much code to show in a report, so nobody can check it. Split it into smaller packs.")
    return text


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
    asked = re.fullmatch(r"/publish ([0-9a-f]{64})(?: replace ([a-z0-9-]{1,60}))?", event["comment"]["body"].strip())
    if not asked or event["comment"].get("author_association") not in ("OWNER", "MEMBER", "COLLABORATOR"):
        raise Problem("To list a pack, a maintainer comments the /publish line from the report.")
    data = attached(body)
    if hashlib.sha256(data).hexdigest() != asked.group(1):
        raise Problem("The attached file isn't the one that was reviewed, so it wasn't published. Look at the newest report.")
    pack_id = add(root, data, datetime.date.today().isoformat(), replace=asked.group(2) or "")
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
