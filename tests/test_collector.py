#!/usr/bin/env python3
"""Tests of the collector. Run with 'python3 tests/test_collector.py'.

No server is contacted: 'ssh' and 'ssh-keyscan' are replaced, only the tests
of the class RealSshTest use the real client against unreachable addresses.
"""

import importlib.machinery
import importlib.util
import json
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile
import time
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.dont_write_bytecode = True
loader = importlib.machinery.SourceFileLoader(
    "collector", str(ROOT / "usr/sbin/omv-remotestatus")
)
spec = importlib.util.spec_from_loader("collector", loader)
collector = importlib.util.module_from_spec(spec)
loader.exec_module(collector)
if "SYSTEMROOT" in os.environ:  # Windows, required to use the network
    collector.ENVIRONMENT["SYSTEMROOT"] = os.environ["SYSTEMROOT"]
collector.PROBE_FILE = str(ROOT / "usr/share/openmediavault/remotestatus/probe.sh")

ED25519 = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl"
ED25519_FP = "SHA256:+DiY3wvvV6TuJJhbpZisF/zLDA0zPMSvHdkr4UvCOqU"
REPLY = """Welcome banner
OMV-REMOTESTATUS 1
R forced
H backup
U 273845.12 1000000.00
A 0.10 0.20 0.30 1/234 5678
N 4
C cpu 100 0 100 800 0 0 0 0 0 0
C cpu 130 0 120 950 0 0 0 0 0 0
M MemTotal: 8000000 kB MemAvailable: 6000000 kB
V 8.9.4-1
L /dev/sda1\x20
L /dev/sdb1 Off\\x20site
D Filesystem Type 1-blocks Used Available Capacity Mounted on
D /dev/sda1 ext4 100000000000 20000000000 80000000000 20% /
D /dev/sda2 vfat 500000000 1000000 499000000 1% /boot/efi
D /dev/sdb1 btrfs 4000000000000 1000000000000 3000000000000 25% /srv/dev-disk-by-uuid-1
D pool/my data zfs 2000 1000 1000 50% /my data
E
"""


def make_host(**kwargs):
    return {
        "uuid": "11111111-2222-4333-8444-555555555555",
        "enable": True,
        "name": "Off-site",
        "address": "backup.example.com",
        "sshport": 22,
        "username": "omvstatus",
        "sshcertificateref": "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee",
        "hostkey": ED25519,
        **kwargs,
    }


class ParserTest(unittest.TestCase):
    def test_reply(self):
        data = collector.parse_reply(REPLY)
        self.assertEqual(data["cpu"], 25.0)
        self.assertEqual(data["uptime"], 273845)
        self.assertEqual(data["memory"], 25.0)
        self.assertEqual(data["cores"], 4)
        self.assertEqual(data["load"], [0.1, 0.2, 0.3])
        self.assertEqual(data["version"], "8.9.4-1")
        self.assertTrue(data["restricted"])
        self.assertEqual(
            [f["name"] for f in data["filesystems"]], ["System", "Off site", "my data"]
        )
        self.assertEqual(data["filesystems"][1]["available"], 3000000000000)
        self.assertEqual(data["filesystems"][2]["device"], "pool/my data")

    def test_name_without_label(self):
        data = collector.parse_reply(REPLY.replace("L /dev/sdb1 Off\\x20site\n", ""))
        self.assertEqual(data["filesystems"][1]["name"], "sdb1")

    def test_unrestricted_key(self):
        data = collector.parse_reply(REPLY.replace("R forced", "R"))
        self.assertFalse(data["restricted"])

    def test_missing_values(self):
        data = collector.parse_reply("OMV-REMOTESTATUS 1\nU 5\nE\n")
        self.assertIsNone(data["cpu"])
        self.assertIsNone(data["memory"])
        self.assertEqual(data["filesystems"], [])

    def test_bad_replies(self):
        for text in (
            "",
            "This account is currently not available.",
            "OMV-REMOTESTATUS 1\nU 5\n",
            "OMV-REMOTESTATUS 2\nU 5\nE",
            "OMV-REMOTESTATUS 1\nU nan\nE",
            "OMV-REMOTESTATUS 1\nU -1\nE",
            "OMV-REMOTESTATUS 1\nU 1e999\nE",
        ):
            with self.assertRaises(collector.ProbeError, msg=text) as e:
                collector.parse_reply(text)
            self.assertEqual(e.exception.reason, "badreply")

    def test_malicious_values(self):
        evil = "<script>alert(1)</script>{{7*7}}\x1b[31m\u202e'\""
        text = REPLY.replace("H backup", "H " + evil.replace(" ", ""))
        text = text.replace("V 8.9.4-1", "V " + evil)
        text = text.replace("Off\\x20site", evil + "\\x3cimg\\x20onerror=x\\x3e")
        text = text.replace("/srv/dev-disk-by-uuid-1", "/srv/" + evil)
        dump = json.dumps(collector.parse_reply(text), ensure_ascii=False)
        for value in dump.split('"'):
            self.assertNotRegex(value, "[<>&'`\x00-\x1f\x7f\u202e]")
            self.assertNotIn("{{7", value)

    def test_garbage(self):
        noise = os.urandom(20000).decode("utf-8", "replace")
        for text in (noise, "OMV-REMOTESTATUS 1\nU 5\n" + noise + "\nE\n"):
            try:
                json.dumps(collector.parse_reply(text))
            except collector.ProbeError:
                pass

    def test_slow_regular_expression(self):
        line = "D " + "a " * 2000 + "\n"
        start = time.monotonic()
        collector.parse_reply("OMV-REMOTESTATUS 1\nU 5\n" + line * 50 + "E\n")
        self.assertLess(time.monotonic() - start, 5)

    def test_number_of_filesystems_is_limited(self):
        line = "D /dev/x ext4 10 5 5 50% /x\n"
        data = collector.parse_reply(
            "OMV-REMOTESTATUS 1\nU 5\n" + line * 1000 + "E\n"
        )
        self.assertEqual(len(data["filesystems"]), collector.MAX_FILESYSTEMS)

    def test_host_keys(self):
        ecdsa_as_ed25519 = "host ssh-ed25519 " + "AAAAB3NzaC1yc2E="
        output = f"# comment\n{ecdsa_as_ed25519}\nhost foo bar\nhost {ED25519}\n"
        self.assertEqual(collector.parse_host_keys(output), ED25519)
        self.assertIsNone(collector.parse_host_keys(ecdsa_as_ed25519))
        self.assertEqual(collector.get_fingerprint(ED25519), ED25519_FP)


class HealthTest(unittest.TestCase):
    MDSTAT = """S Personalities : [raid1] [raid6] [raid5] [raid4]
S md0 : active raid5 sdd[4] sdc[2] sdb[1] sda[0]
S       11720658432 blocks super 1.2 level 5, 512k chunk, algorithm 2 [4/4] [UUUU]
S       [==>..................]  check = 12.6% (1/2) finish=1min speed=1K/sec
S 
S md1 : active (auto-read-only) raid1 sdf[2] sde[0]
S       976630464 blocks super 1.2 [2/1] [U_]
S       [=>...................]  recovery =  8.5% (1/2) finish=1min speed=1K/sec
S md2 : inactive sdg[0](S)
S       976630464 blocks super 1.2
S md3 : active raid0 sdh[0] sdi[1]
S       976630464 blocks super 1.2 512k chunks
S unused devices: <none>
Z /proc/spl/kstat/zfs/tank/state:ONLINE
Z /proc/spl/kstat/zfs/old/state:DEGRADED
T coretemp 45000
T coretemp 51400
T nvme 80000
T x86_pkg_temp -5
T acpitz 99000
T 
B required
P 12
"""

    def test_health(self):
        data = collector.parse_reply(REPLY.replace("E\n", self.MDSTAT + "E\n"))
        self.assertEqual(
            [(a["name"], a["degraded"], a["recovering"]) for a in data["arrays"]],
            [
                ("md0", False, False),
                ("md1", True, True),
                ("md2", True, False),
                ("md3", False, False),
                ("tank", False, False),
                ("old", True, False),
            ],
        )
        self.assertEqual(data["temperature"], 51)
        self.assertEqual(data["updates"], 12)
        self.assertTrue(data["rebootrequired"])

    def test_unknown(self):
        data = collector.parse_reply(REPLY)
        self.assertEqual(data["arrays"], [])
        self.assertIsNone(data["temperature"])
        self.assertIsNone(data["updates"])
        self.assertFalse(data["rebootrequired"])

    def test_number_of_arrays_is_limited(self):
        lines = "S md0 : active raid1 a b\n" * 1000
        data = collector.parse_reply(REPLY.replace("E\n", lines + "E\n"))
        self.assertEqual(len(data["arrays"]), collector.MAX_ARRAYS)


class NotifyTest(unittest.TestCase):
    UUID = "11111111-2222-4333-8444-555555555555"

    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.dir)
        for name in ("RUN_DIR", "ALERTS_FILE", "load_config", "send_mail",
                     "is_notification_enabled"):
            self.addCleanup(setattr, collector, name, getattr(collector, name))
        self.addCleanup(setattr, collector.time, "time", time.time)
        collector.RUN_DIR = self.dir
        collector.ALERTS_FILE = os.path.join(self.dir, "lib", "alerts.json")
        settings = {"notifydelay": 15, "usagewarnthreshold": 85}
        self.hosts = [make_host()]
        collector.load_config = lambda: (settings, self.hosts)
        collector.is_notification_enabled = lambda: True
        collector.send_mail = lambda messages: self.sent.extend(messages)
        self.now = 1000000

    def notify(self, minutes=5, state="online", reason="", usage=50, degraded=False):
        self.now += minutes * 60
        collector.time.time = lambda: self.now
        collector.write_state(self.UUID, {
            "state": state, "reason": reason, "data": {
                "arrays": [{"name": "md0", "level": "raid1", "degraded": degraded}],
                "filesystems": [{"name": "Data", "mountpoint": "/x", "percentage": usage}],
            },
        })
        self.sent = []
        self.assertEqual(collector.main(["notify"]), 0)
        return self.sent

    def test_offline(self):
        self.assertEqual(self.notify(), [])
        self.assertEqual(self.notify(state="offline"), [])
        self.assertEqual(self.notify(10, state="offline"), [])
        self.assertEqual(
            self.notify(5, state="offline"), ["Off-site: The server is offline."])
        self.assertEqual(self.notify(60, state="offline"), [])
        self.assertEqual(self.notify(), ["Off-site: Resolved: The server is offline."])
        self.assertEqual(self.notify(), [])

    def test_short_interruption(self):
        self.assertEqual(self.notify(state="offline"), [])
        self.assertEqual(self.notify(), [])
        self.assertEqual(self.notify(20, state="offline"), [])

    def test_usage(self):
        self.assertEqual(self.notify(usage=84.9), [])
        self.assertEqual(
            self.notify(usage=85), ["Off-site: The file system Data (/x) is 85 % full."])
        self.assertEqual(self.notify(usage=84), [])
        self.assertEqual(self.notify(usage=86), [])
        self.assertEqual(len(self.notify(usage=82)), 1)

    def test_raid(self):
        self.assertEqual(
            self.notify(degraded=True), ["Off-site: The RAID md0 is degraded."])
        # The problem is not solved because the server is offline.
        self.assertEqual(self.notify(state="offline"), [])
        self.assertEqual(self.notify(degraded=True), [])
        self.assertEqual(
            self.notify(), ["Off-site: Resolved: The RAID md0 is degraded."])

    def test_host_key(self):
        self.assertEqual(self.notify(state="hostkey", reason="unknown"), [])
        self.assertEqual(self.notify(60, state="hostkey", reason="unknown"), [])
        self.notify(state="hostkey", reason="changed")
        self.assertEqual(len(self.notify(20, state="hostkey", reason="changed")), 1)

    def test_retry_if_the_mail_could_not_be_sent(self):
        def fail(messages):
            raise OSError("no mail")

        works, collector.send_mail = collector.send_mail, fail
        with self.assertRaises(OSError):
            self.notify(degraded=True)
        collector.send_mail = works
        self.assertEqual(len(self.notify(degraded=True)), 1)

    def test_disabled(self):
        self.assertEqual(len(self.notify(degraded=True)), 1)
        self.hosts[0]["enable"] = False
        self.assertEqual(self.notify(degraded=True), [])
        self.hosts[0]["enable"] = True
        self.assertEqual(len(self.notify(degraded=True)), 1)
        collector.is_notification_enabled = lambda: False
        self.assertEqual(self.notify(degraded=True), [])
        self.assertFalse(os.path.exists(collector.ALERTS_FILE))

    def test_corrupt_file(self):
        os.mkdir(os.path.dirname(collector.ALERTS_FILE))
        for content in ("", "[]", '{"a": 1}', '{"a": {"b": {"since": "x"}}}'):
            pathlib.Path(collector.ALERTS_FILE).write_text(content)
            self.assertEqual(len(self.notify(degraded=True)), 1)

    def test_mail_command(self):
        calls = []
        self.addCleanup(setattr, collector.subprocess, "run", subprocess.run)
        collector.subprocess.run = lambda argv, **kw: calls.append((argv, kw))
        real = [c for c in self._cleanups if c[1][1:2] == ("send_mail",)][0][1][2]
        real(["Off-site: x"])
        real(["a", "b"])
        self.assertEqual(calls[0][0], ["mail", "-E", "-s", "Off-site: x", "root"])
        self.assertEqual(calls[1][0][3], "Remote Status: 2 messages")
        self.assertTrue(calls[1][1]["input"].startswith(b"- a\n- b\n"))


class HostTest(unittest.TestCase):
    def test_valid(self):
        for address in ("backup.example.com", "100.64.0.10", "fd7a:115c::1", "nas"):
            collector.assert_valid_host(make_host(address=address))

    def test_malicious(self):
        for kwargs in (
            {"address": "-oProxyCommand=touch /tmp/x"},
            {"address": "a;reboot"},
            {"address": "a b"},
            {"address": "a\n"},
            {"address": "user@host"},
            {"address": "$(reboot)"},
            {"address": ""},
            {"username": "-oProxyCommand=x"},
            {"username": "a b"},
            {"username": "a\n"},
            {"sshport": 0},
            {"sshport": 65536},
            {"uuid": "../../etc/passwd"},
            {"sshcertificateref": "../ssh_host_rsa_key"},
            {"hostkey": ED25519 + "\nevil ssh-rsa AAAA"},
            {"hostkey": "foo AAAA"},
        ):
            with self.assertRaises(collector.ProbeError, msg=kwargs):
                collector.assert_valid_host(make_host(**kwargs))


class PollTest(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.dir)
        collector.RUN_DIR = self.dir
        self.key = os.path.join(self.dir, "key")
        pathlib.Path(self.key).write_text("SECRET-PRIVATE-KEY")
        self.addCleanup(setattr, collector, "run_limited", collector.run_limited)
        self.addCleanup(setattr, collector, "get_key_file", collector.get_key_file)
        self.addCleanup(setattr, collector, "load_config", collector.load_config)
        collector.get_key_file = lambda uuid: self.key
        collector.run_limited = self.fake_run
        self.results = {"ssh": (0, REPLY, ""), "ssh-keyscan": (0, "", "")}
        self.commands = []

    def fake_run(self, argv, timeout, limit=0):
        self.commands.append(argv)
        return self.results[argv[0]]

    def poll(self, **kwargs):
        state = collector.poll_host(make_host(**kwargs), 5)
        self.assertEqual(
            state, collector.read_state("11111111-2222-4333-8444-555555555555")
        )
        # There must be no leftovers, e.g. the known hosts file.
        self.assertEqual(
            sorted(os.listdir(self.dir)),
            ["11111111-2222-4333-8444-555555555555.json", "key"],
        )
        self.assertNotIn("SECRET", json.dumps(state))
        return state

    def test_online_then_offline(self):
        state = self.poll()
        self.assertEqual(state["state"], "online")
        seen = state["lastseen"]
        self.results["ssh"] = (255, "", "ssh: connect to host x: Connection timed out")
        state = self.poll()
        self.assertEqual((state["state"], state["reason"]), ("offline", "timeout"))
        self.assertEqual(state["lastseen"], seen)
        self.assertEqual(state["data"]["uptime"], 273845)

    def test_errors(self):
        for result, expected in (
            ((None, "", ""), ("offline", "timeout")),
            ((255, "", "Connection refused"), ("offline", "refused")),
            ((255, "", "No route to host"), ("offline", "noroute")),
            ((255, "", "Could not resolve hostname x"), ("offline", "dns")),
            ((255, "", "u@h: Permission denied (publickey)."), ("error", "auth")),
            ((255, "", "whatever"), ("offline", "failed")),
            ((1, "This account is not available", ""), ("error", "badreply")),
            ((0, "hello", ""), ("error", "badreply")),
        ):
            self.results["ssh"] = result
            state = self.poll()
            self.assertEqual((state["state"], state["reason"]), expected)

    def test_unknown_host_key(self):
        self.results["ssh-keyscan"] = (0, f"host {ED25519}\n", "")
        state = self.poll(hostkey="")
        self.assertEqual((state["state"], state["reason"]), ("hostkey", "unknown"))
        self.assertEqual(state["pending"], {"key": ED25519, "fingerprint": ED25519_FP})
        # Nobody must log in as long as the host key is not trusted.
        self.assertEqual([c[0] for c in self.commands], ["ssh-keyscan"])

    def test_unknown_host_key_offline(self):
        state = self.poll(hostkey="")
        self.assertEqual((state["state"], state["reason"]), ("offline", "noanswer"))

    def test_changed_host_key(self):
        self.results["ssh"] = (255, "", "Host key verification failed.")
        self.results["ssh-keyscan"] = (0, f"host {ED25519}\n", "")
        state = self.poll()
        self.assertEqual((state["state"], state["reason"]), ("hostkey", "changed"))
        self.assertEqual(state["pending"]["fingerprint"], ED25519_FP)

    def test_missing_key(self):
        collector.get_key_file = lambda uuid: "/nonexistent"
        self.assertEqual(self.poll()["reason"], "nokey")
        self.assertEqual(self.commands, [])

    def test_malicious_configuration(self):
        state = self.poll(address="-oProxyCommand=reboot")
        self.assertEqual((state["state"], state["reason"]), ("error", "config"))
        self.assertEqual(self.commands, [])

    def test_internal_error(self):
        def fail(*args):
            raise RuntimeError("SECRET")

        collector.run_limited = fail
        self.assertEqual(self.poll()["reason"], "internal")

    def test_poll_all(self):
        uuids = [f"0000000{i}-2222-4333-8444-555555555555" for i in range(4)]
        hosts = [make_host(uuid=u, enable=u != uuids[3]) for u in uuids]
        collector.load_config = lambda: ({"timeout": 5}, hosts)
        obsolete = os.path.join(self.dir, "99999999-2222-4333-8444-555555555555.json")
        pathlib.Path(obsolete).write_text("{}")
        self.assertEqual(collector.main(["poll"]), 0)
        self.assertEqual(
            sorted(os.listdir(self.dir)), [u + ".json" for u in uuids[:3]] + ["key"]
        )
        self.commands.clear()
        collector.main(["poll", "--uuid", uuids[1]])
        self.assertEqual(len(self.commands), 1)
        with self.assertRaises(SystemExit):
            collector.main(["poll", "--uuid", "; reboot"])

    def test_corrupt_state_file(self):
        path = collector.get_state_file("11111111-2222-4333-8444-555555555555")
        for content in ("", "{", "[]", "null"):
            pathlib.Path(path).write_text(content)
            self.assertEqual(self.poll()["state"], "online")


class RunTest(unittest.TestCase):
    def test_output(self):
        code = "import sys; print('out'); print('err', file=sys.stderr); sys.exit(3)"
        result = collector.run_limited([sys.executable, "-c", code], 20)
        self.assertEqual((result[0], result[1].strip(), result[2].strip()), (3, "out", "err"))

    def test_timeout(self):
        start = time.monotonic()
        result = collector.run_limited(
            [sys.executable, "-c", "import time; time.sleep(30)"], 1
        )
        self.assertIsNone(result[0])
        self.assertLess(time.monotonic() - start, 10)

    def test_endless_output(self):
        code = "import sys\nwhile True: sys.stdout.write('x' * 65536)"
        start = time.monotonic()
        result = collector.run_limited([sys.executable, "-c", code], 20)
        self.assertNotEqual(result[0], 0)
        self.assertLess(time.monotonic() - start, 15)


@unittest.skipUnless(shutil.which("ssh"), "ssh is not installed")
class RealSshTest(unittest.TestCase):
    def setUp(self):
        self.ssh = shutil.which("ssh")

    def run_ssh(self, address, port, timeout=3):
        host = make_host(address=address, sshport=port)
        argv = collector.build_ssh_command(
            host, "nonexistent-key", "nonexistent-hosts", timeout, "true"
        )
        result = collector.run_limited([self.ssh] + argv[1:], timeout + 10)
        return collector.classify_error(result[0], result[2]).reason

    def test_options(self):
        argv = collector.build_ssh_command(make_host(), "k", "h", 7, "true")
        output = subprocess.run(
            [self.ssh, "-G"] + argv[1:], capture_output=True, text=True, check=True
        ).stdout.lower()
        for line in (
            "hostname backup.example.com",
            "user omvstatus",
            "port 22",
            "stricthostkeychecking true",
            "batchmode yes",
            "passwordauthentication no",
            "forwardagent no",
            "identitiesonly yes",
            "connecttimeout 7",
            "hostkeyalias 11111111-2222-4333-8444-555555555555",
            "hostkeyalgorithms ssh-ed25519",
        ):
            self.assertIn("\n" + line + "\n", "\n" + output)

    def test_refused(self):
        # Port 1 of the local host, nothing listens there.
        self.assertIn(self.run_ssh("127.0.0.1", 1), ("refused", "timeout"))

    def test_unreachable(self):
        # Reserved for documentation, see RFC 5737.
        self.assertIn(self.run_ssh("192.0.2.1", 22), ("timeout", "noroute"))

    def test_unknown_name(self):
        self.assertEqual(self.run_ssh("does-not-exist.invalid", 22), "dns")


if __name__ == "__main__":
    unittest.main()
