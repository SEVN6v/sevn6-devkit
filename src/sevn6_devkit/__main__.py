"""Run the local CLI: python -m sevn6_devkit --help."""
import argparse
import html
import json
from pathlib import Path
import sys

from . import __version__
from .scanners import check_android, check_game, check_project, check_secrets, parse_json

LABELS = {
 "en": {"title": "SEVN6 DevKit report", "scope": "Local static review, not a certification.", "findings": "Findings",
        "tests": "Tests", "changes": "Changes", "issues": "Known issues", "checklist": "Release checklist", "release": "Release"},
 "ar": {"title": "تقرير سيفن6 لأدوات المطورين", "scope": "مراجعة محلية ساكنة، وليست شهادة اعتماد.", "findings": "النتائج",
        "tests": "الاختبارات", "changes": "التغييرات", "issues": "المشكلات المعروفة", "checklist": "قائمة تحقق الإصدار", "release": "الإصدار"},
}
AR = {
 "project.readme":"لم يُعثر على README في جذر المشروع.", "project.license":"لم يُعثر على ترخيص في الجذر.",
 "project.large":"ملف كبير؛ تحقق من الحاجة لإدراجه في المستودع.", "project.dependencies":"ملف اعتماديات وجد؛ راجع الإصدارات والتراخيص.",
 "project.duplicate":"ملفات متطابقة في نطاق الفحص.","project.bad_json":"ملف JSON غير صالح أو غير قابل للقراءة.",
 "project.lockfile":"لم يُعثر على ملف قفل npm متوافق في الجذر.",
 "android.manifest_missing":"لم يُعثر على بيان Android رئيسي.", "android.manifest_invalid":"بيان Android غير صالح أو غير مدعوم.",
 "android.app_missing":"عنصر application غير موجود في البيان.", "android.gradle_missing":"لم يُعثر على ملف Gradle.",
 "android.icon_unknown":"الأيقونة غير محددة في البيان المصدري؛ افحص الناتج المدمج.", "android.icon_unresolved":"مرجع الأيقونة غير موجود محليًا.",
 "android.permission":"إذن حساس؛ تحقق من الحاجة إليه والإفصاح عنه.","android.test_ads":"معرف إعلان تجريبي معروف؛ راجعه قبل الإنتاج.",
 "android.gradle_unreadable":"تعذرت قراءة إعداد Gradle.","android.value_unresolved":"قيمة غير محسومة؛ راجع إعداد الإصدار المدمج.",
 "android.application_id":"معرّف التطبيق لا يطابق الصيغة المتوقعة.","android.version_code":"versionCode خارج المجال المتوقع.",
 "android.version_name":"versionName فارغ.","android.sdk_order":"ترتيب قيم SDK غير صالح.",
 "android.signing":"راجع إعداد توقيع الإصدار والناتج الموقّع. لم تُفتح مفاتيح.",
 "android.play_manual":"تحقّق من متطلبات Google Play الحالية، أمان البيانات والتوقيع والحزمة. الفحص لا يضمن القبول.",
 "game.godot_scene":"مشهد Godot الرئيسي غير موجود في نطاق الفحص.","game.godot_unresolved":"تعذر حسم مسار مشهد Godot الرئيسي.",
 "game.unity_manifest":"بيان حزم Unity مفقود أو تالف.","game.unity_meta":"ملفات Unity الوصفية ناقصة في نطاق الفحص.",
 "game.unreal_descriptor":"ملف تعريف Unreal غير صالح أو غير مقروء.","game.html_reference":"مرجع محلي في index.html غير موجود.",
 "game.unknown":"لم يُتعرف على نوع مشروع اللعبة.","game.engines":"تعرّف الفحص على علامات المشروع؛ لم يُشغّل أي محرك.",
 "game.large":"أصل كبير؛ راجع الحجم والترخيص.","game.license":"أضف سجلاً لتراخيص المشروع والأصول الخارجية.",
 "credentials.private_key":"مفتاح خاص محتمل؛ القيمة والاسم محجوبان.","credentials.token_like":"رمز سري محتمل؛ القيمة والاسم محجوبان.",
 "credentials.inline":"سر محتمل داخل الشيفرة؛ القيمة والاسم محجوبان.","credentials.sensitive_file":"اسم ملف حساس؛ لم يُفتح محتواه.",
 "credentials.pii":"بريد شخصي محتمل؛ القيمة والاسم محجوبان.","credentials.ignore":"تحقق من قواعد التجاهل الفعلية وحالة Git.",
 "credentials.scope":"فحص محلي لشجرة العمل؛ لا يفحص التاريخ ولا يضمن اكتشاف جميع الأسرار.",
 "credentials.skip_large":"تجاوز الملف حد حجم القراءة.","scan.link":"لم يُتبع رابط أو نقطة إعادة توجيه.",
 "scan.unreadable":"عنصر غير مقروء؛ التغطية جزئية.","scan.limit":"بلغ الفحص حد العناصر؛ التغطية جزئية.",
 "scan.bytes":"بلغ الفحص حد القراءة؛ التغطية جزئية.",
}


def ordered(items, lang):
    return [{**x, "message": AR.get(x["code"], x["message"]) if lang == "ar" else x["message"]}
            for x in sorted(items, key=lambda x: (x["code"], x.get("path") or "", x.get("line") or 0))]


def input_report(path):
    data = parse_json(path)
    groups = ("changes", "tests", "issues", "checklist")
    if data is None or not isinstance(data.get("release"), str) or not 1 <= len(data["release"]) <= 120:
        raise ValueError("expected a release JSON object")
    # Intentionally small, explicit schema; free text is supplied by the report author.
    for group in groups:
        value = data.get(group, [])
        if not isinstance(value, list) or len(value) > 200 or not all(isinstance(x, str) and len(x) <= 1000 for x in value):
            raise ValueError("invalid release list")
    return {"release": data["release"], **{k: data.get(k, []) for k in groups}}


def render(doc, fmt, lang):
    titles = LABELS[lang]
    sections = []
    if "findings" in doc:
        lines = []
        for x in doc["findings"]:
            path = (" · " + x["path"]) if x.get("path") else ""
            if x.get("line"):
                path += ":" + str(x["line"])
            lines.append(f'{x["code"]} [{x["severity"]}]{path} · {x["message"]}')
        sections.append((titles["findings"], lines))
    else:
        sections.append((titles["release"], [doc["release"]]))
        sections.extend((titles[k], doc[k]) for k in ("changes", "tests", "issues", "checklist"))
    if fmt == "json":
        return json.dumps(doc, ensure_ascii=False, indent=2)
    if fmt == "markdown":
        def safe_md(s):
            return html.escape(s, quote=False).translate(str.maketrans({c: "\\" + c for c in "\\`*_{}[]()#+-.!|>"})).replace("\r", " ").replace("\n", " ")
        return "# " + titles["title"] + "\n\n" + titles["scope"] + "\n" + "\n".join(
            "\n## " + title + "\n" + "\n".join("- " + safe_md(x) for x in lines) + "\n" for title, lines in sections)
    direction = "rtl" if lang == "ar" else "ltr"
    return (f'<!doctype html><html lang="{lang}" dir="{direction}"><meta charset="utf-8">'
            '<meta name="viewport" content="width=device-width,initial-scale=1">'
            '<meta http-equiv="Content-Security-Policy" content="default-src \'none\'; style-src \'unsafe-inline\'">'
            f'<title>{html.escape(titles["title"])}</title><style>body{{font:1rem system-ui;max-width:54rem;margin:2rem auto;padding:1rem;color:#102740}}'
            'h1{border-block-end:4px solid #25b7dc;padding-block-end:1rem}li{margin-block:.65rem;overflow-wrap:anywhere}</style>'
            f'<h1>{html.escape(titles["title"])}</h1><p>{html.escape(titles["scope"])}</p>' +
            "".join(f'<h2>{html.escape(title)}</h2><ul>' + "".join(f'<li>{html.escape(x)}</li>' for x in lines) + '</ul>'
                    for title, lines in sections) + '</html>')


def configure_output():
    # Use the native Unicode console, but emit UTF-8 for log pipes and files
    # even when the host defaults to a legacy Windows code page.
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if reconfigure is not None and not stream.isatty():
            reconfigure(encoding="utf-8", errors="backslashreplace")


def main(argv=None):
    if argv is None:
        configure_output()
    p = argparse.ArgumentParser(prog="sevn6-devkit", description="Offline, read-only project preflight and release reports.")
    p.add_argument("--version", action="version", version=__version__)
    p.add_argument("tool", choices=("inspect", "android", "privacy", "release", "game"))
    p.add_argument("target", type=Path, help="Project directory, or JSON file for release.")
    p.add_argument("--lang", choices=("en", "ar"), default="en")
    p.add_argument("--format", choices=("markdown", "json", "html"), default="markdown")
    p.add_argument("--max-entries", type=int, default=25_000)
    p.add_argument("--fail-on", choices=("warning", "error", "never"), default="error")
    ns = p.parse_args(argv)
    scanners = {"inspect": check_project, "android": check_android, "privacy": check_secrets, "game": check_game}
    try:
        if ns.tool == "release":
            doc = input_report(ns.target)
        else:
            doc = {"tool": ns.tool, "findings": ordered(scanners[ns.tool](ns.target, ns.max_entries), ns.lang)}
        doc.update({"schema_version": 1, "language": ns.lang, "scope": LABELS[ns.lang]["scope"]})
        print(render(doc, ns.format, ns.lang))
    except (OSError, ValueError, RecursionError):
        print("Invalid or unreadable input; no input paths or values are shown." if ns.lang == "en" else "المدخل غير صالح أو غير مقروء؛ لم تُعرض بياناته.", file=sys.stderr)
        return 1
    levels = {"error": {"error"}, "warning": {"error", "warning"}, "never": set()}
    return 2 if any(x["severity"] in levels[ns.fail_on] for x in doc.get("findings", [])) else 0


if __name__ == "__main__":
    raise SystemExit(main())
