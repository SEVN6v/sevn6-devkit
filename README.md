# SEVN6 DevKit

[العربية](README.ar.md) · [Development](CONTRIBUTING.md) · [Limits](docs/limits.md)

A local preflight for solo developers and small studios. Run it on a copy before you share or prepare a release. Python 3.10+; no runtime dependencies, server, account, AI key, or telemetry.

| Command | What it checks |
|---|---|
| `inspect` | Root docs, dependency markers, JSON config, large files and bounded exact duplicates |
| `android` | Android/Gradle source declarations, obvious SDK/version issues, sensitive permissions, icon references and known test ads |
| `privacy` | Common hard-coded secret or PII patterns and sensitive filenames, with values and filenames redacted |
| `release` | An authored JSON release summary rendered to Markdown, JSON or offline HTML |
| `game` | Godot, Unity, Unreal, HTML5 and Three.js root markers and selected references/licenses |

Install from a previously built local wheel with `python -m pip install --no-index --no-deps path/to/wheel.whl`. For source without downloading build tools, set `PYTHONPATH=src` and use `python -m sevn6_devkit` instead of `sevn6-devkit` (PowerShell: `$env:PYTHONPATH = "src"`). A source installation via pip needs the pinned build dependency; the CLI itself does not use the network.

```sh
sevn6-devkit android examples/android --lang ar --format html > release-preflight.html
sevn6-devkit release examples/release.json --format json
sevn6-devkit privacy examples --fail-on warning
```

The CLI only reads supplied inputs and writes to stdout; keep redirected reports outside a scanned directory. Exit codes: 0 no failing finding, 1 invalid/unreadable input, 2 a finding meets the selected threshold. Reports do not certify Play eligibility, detect all secrets, run Gradle/engines, or measure game performance. Review findings locally before sharing. The examples are synthetic, not application templates or supported release builds.

MIT applies to the covered code and documentation, not the right to use the SEVN6 name, marks or logos. See [branding](docs/branding.md).
