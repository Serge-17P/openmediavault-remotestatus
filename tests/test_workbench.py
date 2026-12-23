#!/usr/bin/env python3
"""Check the workbench manifests and their references to each other.

PyYAML is used if it is available. Otherwise a parser is used that only
accepts the simple subset of YAML used by the manifests.
"""

import json
import pathlib
import re
import unittest
import uuid

ROOT = pathlib.Path(__file__).resolve().parent.parent / "usr/share/openmediavault"
WORKBENCH = ROOT / "workbench"


def parse_scalar(text):
    if text.startswith('"'):
        return json.loads(text)
    if text.startswith("'"):
        if not re.fullmatch(r"'(?:[^']|'')*'", text):
            raise ValueError(f"Bad string: {text}")
        return text[1:-1].replace("''", "'")
    if text[0] in "[]{}&*!|>%@`,?#" or ": " in text or " #" in text or text[-1] == ":":
        raise ValueError(f"Bad plain scalar: {text}")
    if text in ("true", "false"):
        return text == "true"
    if text.lower() in ("yes", "no", "on", "off", "null", "~"):
        raise ValueError(f"Ambiguous scalar: {text}")
    return int(text) if re.fullmatch(r"-?\d+", text) else text


def parse_block(lines, indent):
    if lines[0][1].startswith("- "):
        result = []
        while lines and lines[0][0] == indent and lines[0][1].startswith("- "):
            text = lines[0][1][2:]
            if re.match(r"[\w-]+:( |$)", text):
                lines[0] = (indent + 2, text)
                result.append(parse_block(lines, indent + 2))
            else:
                lines.pop(0)
                result.append(parse_scalar(text))
    else:
        result = {}
        while lines and lines[0][0] == indent and not lines[0][1].startswith("- "):
            match = re.fullmatch(r"([\w-]+):(?: (.+))?", lines.pop(0)[1])
            if match is None or match.group(1) in result:
                raise ValueError("Bad or duplicate key")
            if match.group(2) is not None:
                result[match.group(1)] = parse_scalar(match.group(2))
            else:
                if not lines or lines[0][0] <= indent:
                    raise ValueError(f"Missing value: {match.group(1)}")
                result[match.group(1)] = parse_block(lines, lines[0][0])
    if lines and lines[0][0] > indent:
        raise ValueError(f"Bad indentation: {lines[0]}")
    return result


def load(path):
    text = path.read_text("utf-8")
    if "\t" in text:
        raise ValueError("Tabs are not allowed.")
    try:
        import yaml

        return yaml.safe_load(text)
    except ImportError:
        pass
    lines = []
    for line in text.splitlines():
        if line.strip() and not line.lstrip().startswith("#"):
            lines.append((len(line) - len(line.lstrip()), line.strip()))
    result = parse_block(lines, 0)
    if lines:
        raise ValueError(f"Unexpected content: {lines[0]}")
    return result


def walk(value):
    yield value
    if isinstance(value, dict):
        value = list(value.values())
    if isinstance(value, list):
        for item in value:
            yield from walk(item)


class WorkbenchTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.files = {p: load(p) for p in sorted(WORKBENCH.rglob("*.yaml"))}
        cls.data = {}
        for path, content in cls.files.items():
            cls.data.setdefault(content["type"], []).append(content["data"])
        source = (ROOT / "engined/rpc/remotestatus.inc").read_text("utf-8")
        cls.methods = set(re.findall(r'registerMethod\("(\w+)"', source))

    def test_types(self):
        types = {
            "component.d": "component",
            "dashboard.d": "dashboard-widget",
            "navigation.d": "navigation-item",
            "route.d": "route",
        }
        for path, content in self.files.items():
            self.assertEqual(content["version"], "1.0")
            self.assertEqual(content["type"], types[path.parent.name])

    def test_references(self):
        components = {c["name"] for c in self.data["component"]}
        self.assertEqual(components, {r["component"] for r in self.data["route"]})
        routes = [re.sub(r":\w+", "*", r["url"]) for r in self.data["route"]]
        self.assertEqual(len(routes), len(set(routes)))
        used = set()
        for value in walk([self.data["component"], self.data["dashboard-widget"],
                           self.data["navigation-item"]]):
            if isinstance(value, dict) and isinstance(value.get("url"), str):
                used.add(re.sub(r"{{.*?}}", "*", value["url"]))
        self.assertLessEqual(used, set(routes))

    def test_methods(self):
        used = set()
        for value in walk(list(self.files.values())):
            if isinstance(value, dict) and "service" in value:
                self.assertEqual(value["service"], "RemoteStatus")
                for item in (value, value.get("get", {}), value.get("post", {})):
                    if "method" in item:
                        used.add(item["method"])
        self.assertEqual(used, self.methods)

    def test_identifiers(self):
        ids = [w["id"] for w in self.data["dashboard-widget"]]
        ids += [c["config"]["stateId"] for c in self.data["component"]
                if c["type"] == "datatablePage"]
        self.assertEqual(len(ids), len(set(ids)))
        for value in ids:
            self.assertEqual(uuid.UUID(value).version, 4)

    def test_constraints(self):
        # The operator `truthy` only accepts values like true, 1 or "yes". It
        # is never fulfilled by any other string, `notEmpty` must be used.
        operators = set()
        for value in walk(list(self.files.values())):
            if isinstance(value, dict) and "operator" in value:
                operators.add(value["operator"])
                if value["operator"] in ("truthy", "falsy"):
                    self.assertIn(value["arg0"]["prop"], ("enable", "rebootrequired"))
        self.assertLessEqual(operators, {"truthy", "falsy", "notEmpty", "empty", "eq", "ne"})

    def test_columns(self):
        # Since openmediavault 8.9 columns are displayed as text by default.
        # HTML must never be rendered without the escaping of the templates.
        for value in walk(list(self.files.values())):
            if isinstance(value, dict) and "columns" in value:
                for column in value["columns"]:
                    self.assertIn("cellTemplateName", column)
                    self.assertNotIn(column["cellTemplateName"], ("html", "join"))

    def test_templates(self):
        for path, content in self.files.items():
            for value in walk(content):
                if not isinstance(value, str):
                    continue
                self.assertEqual(value.count("{{"), value.count("}}"), path)
                self.assertNotIn("| safe", value)
                stack = []
                for tag in re.findall(r"{%\s*(\w+)", value):
                    if tag in ("if", "for"):
                        stack.append(tag)
                    elif tag.startswith("end"):
                        self.assertEqual("end" + stack.pop(), tag, path)
                self.assertEqual(stack, [], path)


if __name__ == "__main__":
    unittest.main()
