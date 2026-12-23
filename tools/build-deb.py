#!/usr/bin/env python3
"""Build the binary package without the Debian tools (e.g. on Windows).

The reference way to build the package is 'dpkg-buildpackage -us -uc -b' on
Debian. This script produces an equivalent package, it only relies on the
Python standard library. The result is reproducible.
"""

import calendar
import email.utils
import gzip
import hashlib
import io
import pathlib
import re
import sys
import tarfile

ROOT = pathlib.Path(__file__).resolve().parent.parent
DEBIAN = ROOT / "debian"
MAINTAINER_SCRIPTS = ("postinst", "prerm", "postrm")


def read(path):
    return path.read_bytes().replace(b"\r\n", b"\n")


def make_tar(files, mtime):
    """:param files: Map of path to (content, mode)."""
    directories = set()
    for name in files:
        for parent in pathlib.PurePosixPath(name).parents:
            if str(parent) != ".":
                directories.add(str(parent))
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w", format=tarfile.GNU_FORMAT) as tar:

        def add(name, content, mode):
            info = tarfile.TarInfo(name)
            info.mtime = mtime
            info.mode = mode
            info.uname = info.gname = "root"
            if content is None:
                info.type = tarfile.DIRTYPE
                tar.addfile(info)
            else:
                info.size = len(content)
                tar.addfile(info, io.BytesIO(content))

        add("./", None, 0o755)
        entries = {name: (None, 0o755) for name in directories}
        entries.update(files)
        for name in sorted(entries):
            content, mode = entries[name]
            add("./" + name + ("/" if content is None else ""), content, mode)
    return gzip.compress(buffer.getvalue(), 9, mtime=mtime)


def make_ar(members, mtime):
    result = b"!<arch>\n"
    for name, content in members:
        header = f"{name:<16}{mtime:<12}{0:<6}{0:<6}{'100644':<8}{len(content):<10}`\n"
        result += header.encode("ascii") + content
        if len(content) % 2:
            result += b"\n"
    return result


def parse_control(text):
    """Get the source and the binary package stanza."""
    stanzas = []
    for block in re.split(r"\n\s*\n", text.strip()):
        fields = {}
        name = None
        for line in block.split("\n"):
            if line[0] in " \t":
                fields[name] += "\n" + line
            else:
                name, value = line.split(":", 1)
                fields[name] = value.strip()
        stanzas.append(fields)
    return stanzas


def main():
    source, package = parse_control(read(DEBIAN / "control").decode())
    changelog = read(DEBIAN / "changelog")
    name = package["Package"]
    match = re.match(r"(\S+) \((\S+)\)", changelog.decode())
    if match.group(1) != source["Source"]:
        sys.exit("The package name in debian/changelog is wrong.")
    version = match.group(2)
    date = re.search(r"^ -- .*>  (.*)$", changelog.decode(), re.MULTILINE).group(1)
    mtime = calendar.timegm(email.utils.parsedate_to_datetime(date).utctimetuple())

    data = {}
    for line in read(DEBIAN / f"{name}.install").decode().splitlines():
        pattern, target = line.split()
        base = ROOT / pattern.removesuffix("*")
        for path in sorted(base.rglob("*")):
            if path.is_file() and "__pycache__" not in path.parts:
                key = target + path.relative_to(base).as_posix()
                executable = "/sbin/" in key or "/confdb/" in key
                data[key] = (read(path), 0o755 if executable else 0o644)
    doc = f"usr/share/doc/{name}/"
    data[doc + "changelog.gz"] = (gzip.compress(changelog, 9, mtime=mtime), 0o644)
    data[doc + "copyright"] = (read(DEBIAN / "copyright"), 0o644)

    fields = {
        "Package": name,
        "Version": version,
        "Architecture": package["Architecture"],
        "Maintainer": source["Maintainer"],
        "Installed-Size": sum((len(c) + 1023) // 1024 for c, _ in data.values()),
        "Depends": re.sub(r"\s*\n\s*", " ", package["Depends"]),
        "Section": source["Section"],
        "Priority": source["Priority"],
        "Homepage": source["Homepage"],
        "Plugin-Section": source["XB-Plugin-Section"],
        "Description": package["Description"],
    }
    control = {
        "control": (
            "".join(f"{k}: {v}\n" for k, v in fields.items()).encode(),
            0o644,
        ),
        "md5sums": (
            "".join(
                f"{hashlib.md5(data[k][0]).hexdigest()}  {k}\n" for k in sorted(data)
            ).encode(),
            0o644,
        ),
        "triggers": (read(DEBIAN / f"{name}.triggers"), 0o644),
    }
    for script in MAINTAINER_SCRIPTS:
        content = read(DEBIAN / f"{name}.{script}")
        control[script] = (content.replace(b"#DEBHELPER#\n\n", b""), 0o755)

    dist = ROOT / "dist"
    dist.mkdir(exist_ok=True)
    target = dist / f"{name}_{version}_{package['Architecture']}.deb"
    target.write_bytes(
        make_ar(
            [
                ("debian-binary", b"2.0\n"),
                ("control.tar.gz", make_tar(control, mtime)),
                ("data.tar.gz", make_tar(data, mtime)),
            ],
            mtime,
        )
    )
    print(target.name, hashlib.sha256(target.read_bytes()).hexdigest())


if __name__ == "__main__":
    main()
