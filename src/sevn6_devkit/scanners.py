"""Bounded, read-only static checks. Never execute or import scanned code."""
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import stat
from xml.etree import ElementTree as ET

MAX_READ = 1_048_576
MAX_ENTRIES = 25_000
SKIP = {".git", ".gradle", ".venv", "node_modules", "binaries", "intermediate",
        "__pycache__", "library", "deriveddatacache", ".idea", "build", ".cache", ".svn"}
PRIVATE_PATH = re.compile(r"(?i)(?:(?:gh[pousr]_|github_pat_|sk-(?:proj-)?|xox[bp]-|AKIA)[A-Za-z0-9_-]{6,}|[\w.+-]+@[\w.-]+\.[A-Za-z]{2,}|[0-9]{10,})")
SENSITIVE_NAMES = {".npmrc", ".pypirc", "credentials.json", "id_ed25519", "id_rsa"}
REPARSE = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)
ANDROID_NS = "{http://schemas.android.com/apk/res/android}"


def report(code, message, severity="warning", path=None, **fields):
    return dict(code=code, severity=severity, message=message, path=path, **fields)


def label(root, path):
    return PRIVATE_PATH.sub("[redacted]", path.relative_to(root).as_posix())


def protected(path):
    n = path.name.lower()
    return n in SENSITIVE_NAMES or n.endswith((".jks", ".keystore", ".p12", ".pfx", ".pem", ".key")) or (
        (n.startswith(".env.") or n == ".env") and n not in {".env.example", ".env.sample", ".env.template"})


def inventory(root, max_entries=MAX_ENTRIES):
    if not 1 <= max_entries <= MAX_ENTRIES:
        raise ValueError("invalid entry limit")
    root = Path(root).absolute()
    starting = root.lstat()
    if not stat.S_ISDIR(starting.st_mode) or getattr(starting, "st_file_attributes", 0) & REPARSE:
        raise ValueError("not a regular project directory")
    files, notes, stack = [], [], [root]
    seen = 0
    while stack:
        p = stack.pop()
        try:
            if p != root:
                st = p.lstat()
                if not stat.S_ISDIR(st.st_mode) or getattr(st, "st_file_attributes", 0) & REPARSE:
                    notes.append(report("scan.link", "Link or reparse point not followed.", "info", label(root, p)))
                    continue
            with os.scandir(p) as entries:
                for e in entries:
                    seen += 1
                    if seen > max_entries:
                        notes.append(report("scan.limit", "Entry limit reached; coverage is partial.", "warning"))
                        return root, sorted(files), notes
                    q = Path(e.path)
                    try:
                        st = e.stat(follow_symlinks=False)
                    except OSError:
                        notes.append(report("scan.unreadable", "Entry could not be read.", "warning", label(root, q)))
                        continue
                    if stat.S_ISLNK(st.st_mode) or getattr(st, "st_file_attributes", 0) & REPARSE:
                        notes.append(report("scan.link", "Link or reparse point not followed.", "info", label(root, q)))
                    elif stat.S_ISDIR(st.st_mode) and e.name.lower() not in SKIP:
                        stack.append(q)
                    elif stat.S_ISREG(st.st_mode):
                        files.append((q, st.st_size))
        except OSError:
            notes.append(report("scan.unreadable", "Directory could not be read.", "warning", label(root, p)))
    return root, sorted(files), notes


def read_bytes(path, max_read=MAX_READ):
    try:
        st = path.lstat()
        if not stat.S_ISREG(st.st_mode) or st.st_size > max_read or getattr(st, "st_file_attributes", 0) & REPARSE:
            return None
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
        with os.fdopen(os.open(path, flags), "rb") as f:
            fst = os.fstat(f.fileno())
            if not stat.S_ISREG(fst.st_mode) or (fst.st_dev, fst.st_ino) != (st.st_dev, st.st_ino):
                return None
            data = f.read(max_read + 1)
        return data if len(data) <= max_read else None
    except OSError:
        return None


def read_text(p):
    b = read_bytes(p)
    if b is None or b"\x00" in b:
        return None
    try:
        return b.decode("utf-8-sig")
    except UnicodeDecodeError:
        return None


def check_project(root, max_entries=MAX_ENTRIES):
    root, files, issues = inventory(root, max_entries)
    names = {p.name.lower() for p, _ in files if p.parent == root}
    for stem, code, msg in [("readme", "project.readme", "Root README not found."),
                            ("license", "project.license", "Root license file not found.")]:
        if not any(n.split(".")[0] == stem for n in names):
            issues.append(report(code, msg))
    index = {}
    for p, size in files:
        if size >= 10 * 1024 * 1024:
            issues.append(report("project.large", "Large file; confirm it belongs in source control.", path=label(root, p), size_bytes=size))
        if p.name in {"package.json", "pyproject.toml", "requirements.txt"} and not protected(p):
            issues.append(report("project.dependencies", "Dependency manifest found; versions and licenses need review.", "info", label(root, p)))
            if p.name == "package.json":
                doc = parse_json(p)
                if doc is None:
                    issues.append(report("project.bad_json", "Malformed or unreadable JSON configuration.", "error", label(root, p)))
                elif any(k in doc for k in ("dependencies", "devDependencies")) and not (
                    {"package-lock.json", "pnpm-lock.yaml", "yarn.lock"} & names
                ):
                    issues.append(report("project.lockfile", "No recognized root npm-compatible lockfile.", path=label(root, p)))
        if 0 < size <= MAX_READ and not protected(p):
            index.setdefault(size, []).append(p)
    budget = 32 * MAX_READ
    duplicate_budget_seen = False
    for size, paths in sorted(index.items()):
        if len(paths) < 2:
            continue
        matches = {}
        for p in paths:
            if size > budget:
                duplicate_budget_seen = True
                break
            budget -= size
            data = read_bytes(p)
            if data is not None:
                matches.setdefault(hashlib.sha256(data).digest(), []).append(label(root, p))
        for same in matches.values():
            if len(same) > 1:
                issues.append(report("project.duplicate", "Byte-identical files in bounded scan.", "info", same[0], matches=same))
    if duplicate_budget_seen:
        issues.append(report("scan.bytes", "Duplicate hashing budget reached; coverage is partial."))
    return issues


def parse_json(p):
    t = read_text(p)
    try:
        v = json.loads(t) if t is not None else None
        return v if isinstance(v, dict) else None
    except (ValueError, RecursionError):
        return None


def xml_document(p):
    t = read_text(p)
    if t is None or re.search(r"<!\s*(?:DOCTYPE|ENTITY)", t, re.I):
        return None
    try:
        return ET.fromstring(t)
    except ET.ParseError:
        return None


def check_android(root, max_entries=MAX_ENTRIES):
    root, files, issues = inventory(root, max_entries)
    paths = {p for p, _ in files}
    manifests = [p for p in paths if p.name == "AndroidManifest.xml" and ("/src/main/" in "/" + p.relative_to(root).as_posix() or p.parent == root)]
    if not manifests:
        issues.append(report("android.manifest_missing", "No main Android manifest found.", "error"))
    gradle = [p for p in paths if p.name in {"build.gradle", "build.gradle.kts"}]
    if not gradle:
        issues.append(report("android.gradle_missing", "No Gradle build file found.", "error"))
    for m in sorted(manifests):
        item = label(root, m)
        x = xml_document(m)
        if x is None or x.tag != "manifest":
            issues.append(report("android.manifest_invalid", "Invalid or unsupported manifest XML.", "error", item))
            continue
        app = x.find("application")
        if app is None:
            issues.append(report("android.app_missing", "No application element in source manifest.", path=item))
        else:
            icon = app.get(ANDROID_NS + "icon", "")
            if not icon:
                issues.append(report("android.icon_unknown", "Application icon not set in this source manifest; verify merged resources.", path=item))
            elif re.fullmatch(r"@(?:drawable|mipmap)/[a-z][a-z0-9_]*", icon):
                kind, name = icon[1:].split("/")
                if not any(q.stem == name and q.parent.name.split("-")[0] == kind for q in paths):
                    issues.append(report("android.icon_unresolved", "Referenced icon not found locally; verify merged resources.", path=item))
        sensitive = {"CAMERA", "RECORD_AUDIO", "ACCESS_FINE_LOCATION", "ACCESS_BACKGROUND_LOCATION",
                     "READ_CONTACTS", "READ_SMS", "QUERY_ALL_PACKAGES", "MANAGE_EXTERNAL_STORAGE", "REQUEST_INSTALL_PACKAGES"}
        for elt in x:
            name = (elt.get(ANDROID_NS + "name") or "").removeprefix("android.permission.")
            if elt.tag.startswith("uses-permission") and name in sensitive:
                issues.append(report("android.permission", "Sensitive permission; confirm feature need and disclosure.", path=item, permission=name))
        t = read_text(m) or ""
        if re.search(r"ca-app-pub-3940256099942544[~/][0-9]+", t):
            issues.append(report("android.test_ads", "Known Google test ad identifier in source; replace before production.", path=item))
    wanted = ("applicationId", "versionCode", "versionName", "minSdk", "targetSdk", "compileSdk")
    literal = re.compile(r"""(?m)^\s*(applicationId|versionCode|versionName|minSdk(?:Version)?|targetSdk(?:Version)?|compileSdk(?:Version)?)\s*(?:=\s*|\(\s*|\s+)("[^"\n]*"|'[^'\n]*'|[0-9]+)(?=\s*(?:[)\s#/;]|$))""")
    found, sign = {}, False
    for g in sorted(gradle):
        txt = read_text(g)
        if txt is None:
            issues.append(report("android.gradle_unreadable", "Gradle configuration not read (size, encoding or permissions).", path=label(root, g)))
            continue
        if "signingConfigs" in txt:
            sign = True
        if re.search(r"ca-app-pub-3940256099942544[~/][0-9]+", txt):
            issues.append(report("android.test_ads", "Known Google test ad identifier in Gradle.", path=label(root, g)))
        for k, val in literal.findall(txt):
            found.setdefault(k.removesuffix("Version"), set()).add(val.strip("\"'"))
    if gradle:
        for k in wanted:
            v = found.get(k, set())
            if len(v) != 1:
                issues.append(report("android.value_unresolved", "Static value missing, dynamic or ambiguous; check merged release configuration.", field=k))
            elif k == "applicationId" and not re.fullmatch(r"[A-Za-z][A-Za-z0-9_]*(?:\.[A-Za-z][A-Za-z0-9_]*)+", next(iter(v))):
                issues.append(report("android.application_id", "Application ID is not a valid dotted identifier.", "error", field=k))
            elif k == "versionCode" and not (next(iter(v)).isdigit() and 1 <= int(next(iter(v))) <= 2_100_000_000):
                issues.append(report("android.version_code", "versionCode must be a positive publishing integer in range.", "error", field=k))
            elif k == "versionName" and not next(iter(v)).strip():
                issues.append(report("android.version_name", "Blank versionName.", "error", field=k))
        val = [next(iter(found[k])) if len(found.get(k, ())) == 1 else "" for k in ("minSdk", "targetSdk", "compileSdk")]
        if all(x.isdigit() for x in val) and not (1 <= int(val[0]) <= int(val[1]) <= int(val[2])):
            issues.append(report("android.sdk_order", "Expected positive minSdk ≤ targetSdk ≤ compileSdk.", "error"))
        issues.append(report("android.signing", "Signing block marker seen; release key and signed output not inspected." if sign else
                             "Signing block not seen; configuration may be external. Verify in release pipeline.", "info"))
    issues.append(report("android.play_manual", "Verify current Play target API, signing, Data safety, store assets and release bundle manually. This is not Play approval.", "info"))
    return issues


def check_game(root, max_entries=MAX_ENTRIES):
    root, files, issues = inventory(root, max_entries)
    m = {p.relative_to(root).as_posix(): p for p, _ in files}
    formats = []
    if "project.godot" in m:
        formats.append("Godot")
        t = read_text(m["project.godot"]) or ""
        found = re.search(r'(?m)^\s*run/main_scene\s*=\s*"res://([^"\n]+)"', t)
        if found and found[1] not in m and ".." not in PurePosixPath(found[1]).parts:
            issues.append(report("game.godot_scene", "Godot main scene path not found in covered files.", path="project.godot"))
        elif not found:
            issues.append(report("game.godot_unresolved", "Godot main scene not a resolvable res:// literal.", "info", "project.godot"))
    if "ProjectSettings/ProjectVersion.txt" in m or "Packages/manifest.json" in m and any(k.startswith("Assets/") for k in m):
        formats.append("Unity")
        p = m.get("Packages/manifest.json")
        if p is None or parse_json(p) is None:
            issues.append(report("game.unity_manifest", "Unity package manifest missing or malformed.", path="Packages/manifest.json"))
        unmatched = sum(1 for k in m if k.startswith("Assets/") and not k.endswith(".meta") and k + ".meta" not in m)
        if unmatched:
            issues.append(report("game.unity_meta", "Unity asset metadata missing in covered files.", count=unmatched))
    for k, p in sorted(m.items()):
        if k.endswith(".uproject"):
            if "Unreal Engine" not in formats:
                formats.append("Unreal Engine")
            if parse_json(p) is None:
                issues.append(report("game.unreal_descriptor", "Unreal project descriptor malformed or not readable.", "error", label(root, p)))
    home = m.get("index.html")
    if home:
        formats.append("HTML5")
        t = read_text(home) or ""
        for a in re.findall(r'''(?i)<(?:script|img|link)\b[^>]*?\s(?:src|href)=["']([^"'\n]+)''', t)[:100]:
            key = a.split("?", 1)[0].split("#", 1)[0].removeprefix("./")
            if key and not re.match(r"(?:[a-z][a-z0-9+.-]*:|/)", key, re.I) and ".." not in PurePosixPath(key).parts and key not in m:
                issues.append(report("game.html_reference", "A relative script, style or image in index.html is missing.", path="index.html"))
    pj = parse_json(m["package.json"]) if "package.json" in m else {}
    if isinstance(pj, dict) and any(isinstance(pj.get(k), dict) and "three" in pj[k] for k in ("dependencies", "devDependencies")):
        formats.append("Three.js")
    if not formats:
        issues.append(report("game.unknown", "Game engine not recognized by root project markers.", "info"))
    else:
        issues.append(report("game.engines", "Recognized project markers; no engine or performance tests ran.", "info", engines=formats))
    for p, size in files:
        if size >= 10 * 1024 * 1024:
            issues.append(report("game.large", "Large asset; confirm compression and license.", path=label(root, p), size_bytes=size))
    if not any(x.lower().split(".")[0] in {"license", "licenses", "third-party-notices", "credits"} for x in m):
        issues.append(report("game.license", "Add project and third-party asset license records."))
    return issues

# Deliberately high-signal local heuristics. Match values are never returned.
SECRET_RULES = {
    "credentials.private_key": re.compile(r"-----BEGIN (?:[A-Z0-9]+ )?PRIVATE KEY-----"),
    "credentials.token_like": re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{25,}|github_pat_[A-Za-z0-9_]{25,}|sk-(?:proj-)?[A-Za-z0-9_-]{20,}|xox[bp]-[A-Za-z0-9-]{10,}|AKIA[A-Z0-9]{16})\b"),
    "credentials.inline": re.compile(r'''(?im)(?:^|[\s{,;])["']?(?:api[_-]?key|password|passwd|secret|access[_-]?token)["']?\s*[:=]\s*["']([^"'\n]{8,})["']'''),
}
EMAIL = re.compile(r"\b[\w.+-]+@[\w.-]+\.[A-Za-z]{2,}\b")
TEXT_TYPES = {".py", ".js", ".mjs", ".cjs", ".ts", ".tsx", ".java", ".kt", ".kts", ".gradle", ".sh",
              ".ps1", ".json", ".yml", ".yaml", ".xml", ".txt", ".toml", ".ini", ".conf", ".md", ".html", ".properties", ".csv"}


def check_secrets(root, max_entries=MAX_ENTRIES):
    root, files, raw_notes = inventory(root, max_entries)
    notes = [dict(n, path=None) for n in raw_notes]
    covered = 0
    ignore = next((read_text(p) for p, _ in files if p == root / ".gitignore"), None) or ""
    obvious_ignores = {x.strip() for x in ignore.splitlines() if x.strip() and not x.lstrip().startswith(("#", "!"))}
    budget = 32 * MAX_READ
    for i, (p, size) in enumerate(files, 1):
        marker = f"file-{i:05d}"  # A path itself may be a credential or contain PII.
        if protected(p):
            notes.append(report("credentials.sensitive_file", "Sensitive filename detected; contents not opened.", "warning", marker, extension=p.suffix.lower() if p.suffix.lower() in {".jks", ".env", ".pem", ".key", ".p12", ".pfx", ".keystore"} else None))
            if not {p.name, "/" + p.name, "*" + p.suffix.lower(), ".env.*" if p.name.startswith(".env.") else ""} & obvious_ignores:
                notes.append(report("credentials.ignore", "No obvious ignore rule; verify Git index and effective ignore rules manually.", path=marker))
            continue
        if p.suffix.lower() not in TEXT_TYPES:
            continue
        if size > MAX_READ:
            notes.append(report("credentials.skip_large", "Text file exceeds scanner size cap; coverage is partial.", path=marker))
            continue
        if size > budget:
            notes.append(report("scan.bytes", "Byte budget reached; coverage is partial."))
            break
        budget -= size
        t = read_text(p)
        if t is None:
            notes.append(report("scan.unreadable", "Text was not read; coverage is partial.", path=marker))
            continue
        covered += 1
        for code, rx in SECRET_RULES.items():
            for m in rx.finditer(t):
                if code.endswith("inline") and re.match(r"(?i)^(?:example|replace[_ -]?me|placeholder|your[_ -]|test[_ -]|\$\{|<)", m[1]):
                    continue
                notes.append(report(code, "Potential hard-coded secret; value and filename withheld.", "error", marker, line=t.count("\n", 0, m.start(1) if code.endswith("inline") else m.start()) + 1))
                break
        mail = next((m for m in EMAIL.finditer(t) if "@example." not in m[0].lower() and
                     not m[0].lower().endswith("@users.noreply.github.com")), None)
        if mail:
            notes.append(report("credentials.pii", "Possible personal email; value and filename withheld.", path=marker, line=t.count("\n", 0, mail.start()) + 1))
    notes.append(report("credentials.scope", "Local working tree only. No history, remote verification, or exhaustive detection.", "info", scanned_text_files=covered))
    return notes
