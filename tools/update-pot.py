#!/usr/bin/env python3
"""Update the translation template and report missing translations."""

import pathlib
import re

ROOT = pathlib.Path(__file__).resolve().parent.parent
BASE = ROOT / "usr/share/openmediavault"
NAME = "openmediavault-remotestatus"
HEADER = f"""msgid ""
msgstr ""
"Project-Id-Version: {NAME}\\n"
"Report-Msgid-Bugs-To: \\n"
"MIME-Version: 1.0\\n"
"Content-Type: text/plain; charset=UTF-8\\n"
"Content-Transfer-Encoding: 8bit\\n"
"""


def main():
    messages = set()
    for path in sorted((BASE / "workbench").rglob("*.yaml")):
        messages.update(re.findall(r'_\("(.+?)"\)', path.read_text("utf-8")))
    for path in sorted((BASE / "engined").rglob("*.inc")):
        messages.update(re.findall(r'gettext\("(.+?)"\)', path.read_text("utf-8")))
    body = "".join(f'\nmsgid "{m}"\nmsgstr ""\n' for m in sorted(messages))
    with open(BASE / f"locale/{NAME}.pot", "w", encoding="utf-8", newline="\n") as f:
        f.write(HEADER + body)
    print(len(messages), "messages")
    for path in sorted((BASE / "locale").glob("*/*.po")):
        found = set(re.findall(r'^msgid "(.+)"\nmsgstr ".+"$', path.read_text("utf-8"), re.M))
        print(path.parent.name, "missing:", sorted(messages - found))
        print(path.parent.name, "obsolete:", sorted(found - messages))


if __name__ == "__main__":
    main()
