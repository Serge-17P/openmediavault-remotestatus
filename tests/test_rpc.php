<?php

/**
 * Tests of the RPC service using the classes of the openmediavault core, but
 * a temporary configuration database. Usage:
 *   php tests/test_rpc.php <openmediavault>/deb/openmediavault/usr/share
 */

$core = rtrim($argv[1] ?? "/usr/share", "/");
$root = dirname(__DIR__);
$tmp = sys_get_temp_dir()."/remotestatus-test-".getmypid();
mkdir("$tmp/datamodels", 0700, true);
mkdir("$tmp/run", 0700);
register_shutdown_function(function () use ($tmp) {
    foreach (["datamodels/*", "run/*", "*"] as $pattern) {
        foreach (glob("$tmp/$pattern") as $path) {
            is_dir($path) ? rmdir($path) : unlink($path);
        }
    }
    @rmdir($tmp);
});

// Functions that do not exist on every platform.
if (!function_exists("sem_get")) {
    function sem_get($key) { return $key; }
    function sem_acquire($id) { return true; }
    function sem_release($id) { return true; }
}
if (!function_exists("posix_access")) {
    define("POSIX_F_OK", 0);
    define("POSIX_R_OK", 4);
    function posix_access($path, $flags = 0) { return is_readable($path); }
}
if (!function_exists("gettext")) {
    function gettext($message) { return $message; }
}

error_reporting(E_ALL & ~E_DEPRECATED);
set_error_handler(function ($no, $message, $file, $line) {
    if (!(error_reporting() & $no)) {
        return false;
    }
    echo "PHP: $message ($file:$line)\n";
    exit(1);
});
set_include_path("$core/php");
foreach (
    array_merge(
        glob("$core/openmediavault/datamodels/*.json"),
        glob("$root/usr/share/openmediavault/datamodels/*.json")
    ) as $path
) {
    copy($path, "$tmp/datamodels/".basename($path));
}
define("SSH_UUID", "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee");
define("NEW_UUID", "fa4b1c66-ef79-11e5-87a0-0002b3a176b4");
define("PUBLIC_KEY", "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl");
define("FINGERPRINT", "SHA256:+DiY3wvvV6TuJJhbpZisF/zLDA0zPMSvHdkr4UvCOqU");
file_put_contents("$tmp/config.xml", '<?xml version="1.0" encoding="UTF-8"?>
<config><system><certificates><sshcertificate><uuid>'.SSH_UUID.'</uuid>
<publickey>'.PUBLIC_KEY.' some comment</publickey>
<privatekey>-----BEGIN EC PRIVATE KEY-----
TOPSECRET
-----END EC PRIVATE KEY-----</privatekey><comment>test</comment>
</sshcertificate></certificates></system><services><remotestatus><settings>
<enable>1</enable><interval>5</interval><timeout>10</timeout>
<usagewarnthreshold>85</usagewarnthreshold></settings><hosts></hosts>
</remotestatus></services></config>');
require_once("openmediavault/globals.inc");
require_once("openmediavault/functions.inc");
$GLOBALS['OMV_DATAMODELS_DIR'] = "$tmp/datamodels";
$GLOBALS['OMV_CONFIG_FILE'] = "$tmp/config.xml";
$GLOBALS['OMV_CONFIGOBJECT_NEW_UUID'] = NEW_UUID;
$GLOBALS['OMV_DEBUG_PHP'] = "no";
\OMV\DataModel\Manager::getInstance()->load();

// The original method executes the command 'uuid'.
file_put_contents("$tmp/uuid.inc", str_replace(
    ["class Uuid", "final "],
    ["class UuidBase", ""],
    file_get_contents("$core/php/openmediavault/uuid.inc")
));
require_once("$tmp/uuid.inc");
eval('namespace OMV; class Uuid extends UuidBase {
    public static function uuid4() {
        $b = random_bytes(16);
        $b[6] = chr(ord($b[6]) & 0x0f | 0x40);
        $b[8] = chr(ord($b[8]) & 0x3f | 0x80);
        return vsprintf("%s%s-%s-%s-%s-%s%s%s", str_split(bin2hex($b), 4));
    }
}');

// Use other paths and do not fork.
$source = file_get_contents("$root/usr/share/openmediavault/engined/rpc/remotestatus.inc");
$source = str_replace("/run/openmediavault-remotestatus", "$tmp/run", $source);
$source = str_replace("/usr/share/openmediavault/", "$root/usr/share/openmediavault/", $source);
file_put_contents("$tmp/remotestatus.inc", $source);
require_once("$tmp/remotestatus.inc");
require_once("$root/usr/share/openmediavault/engined/module/remotestatus.inc");
class TestService extends \Engined\Rpc\RemoteStatus
{
    public $polls = 0;

    public function execBgProc(
        \Closure $childFn,
        ?\Closure $errorFn = null,
        ?\Closure $finallyFn = null
    ) {
        $this->polls++;
        return "bgstatus";
    }
}

$count = 0;
function check($condition, $message)
{
    global $count;
    $count++;
    if (!$condition) {
        echo "FAILED: $message\n";
        exit(1);
    }
}
function fails($fn, $message)
{
    try {
        $fn();
    } catch (\Exception $e) {
        check(true, $message);
        return $e->getMessage();
    }
    check(false, "$message (no exception)");
}

$admin = ["username" => "admin", "role" => OMV_ROLE_ADMINISTRATOR];
$user = ["username" => "test", "role" => OMV_ROLE_USER];
$list = ["start" => 0, "limit" => -1];
$rpc = new TestService();
$rpc->initialize();
$host = [
    "uuid" => NEW_UUID, "enable" => true, "name" => "Off-site é",
    "address" => "backup.example.com", "sshport" => 22,
    "username" => "omvstatus", "sshcertificateref" => SSH_UUID
];

// Every method must be restricted to administrators.
foreach (
    ["getSettings", "setSettings", "getHostList", "getHost", "setHost",
    "deleteHost", "trustHostKey", "getSetup", "getStatus", "getFilesystems",
    "refresh"] as $method
) {
    check($rpc->hasMethod($method), "$method is registered");
    $message = fails(fn () => $rpc->$method([], $user), "$method as user");
    check(str_contains($message, "role"), "$method: $message");
    // Must not be callable via the download entrypoint.
    check(!$rpc->isMethodAllowed($method, ["entrypoint" => "download"]), $method);
}

// Settings
$rpc->setSettings(["enable" => true, "interval" => 7, "timeout" => 3,
    "usagewarnthreshold" => 90, "notifydelay" => 15], $admin);
check(7 === $rpc->getSettings(null, $admin)['interval'], "interval");
foreach ([["interval", 0], ["interval", "1; reboot"], ["timeout", 61], ["usagewarnthreshold", 101], ["notifydelay", -1]] as [$k, $v]) {
    fails(fn () => $rpc->setSettings([$k => $v] + $rpc->getSettings(null, $admin), $admin), "$k=$v");
}

// Empty lists
check(0 === $rpc->getStatus($list, $admin)['total'], "empty status");
check(0 === $rpc->getFilesystems($list, $admin)['total'], "empty file systems");
check(0 === $rpc->getHostList($list, $admin)['total'], "empty hosts");

// Malicious or invalid servers
foreach (
    [
        ["address", "-oProxyCommand=reboot"], ["address", "a;reboot"],
        ["address", "a b"], ["address", "a\nb"], ["address", "a\n"],
        ["address", "user@host"], ["address", '$(reboot)'], ["address", ""],
        ["address", "../x"], ["address", str_repeat("a", 254)],
        ["address", str_repeat("a", 200)."!"], ["address", "'"],
        ["username", "root"], ["username", "a b"], ["username", "a'b"],
        ["username", "-x"], ["username", "a\n"], ["username", ""],
        ["username", '$(id)'], ["name", "<img src=x onerror=alert(1)>"],
        ["name", "{{ 7*7 }}"], ["name", "a\nb"], ["name", ""],
        ["name", str_repeat("a", 65)], ["sshport", 0], ["sshport", 65536],
        ["sshport", "22; reboot"], ["sshcertificateref", ""],
        ["sshcertificateref", "../../etc/shadow"],
        ["sshcertificateref", "bbbbbbbb-bbbb-4ccc-8ddd-eeeeeeeeeeee"],
        ["uuid", "../../x"], ["uuid", "'"]
    ] as [$k, $v]
) {
    fails(fn () => $rpc->setHost([$k => $v] + $host, $admin), "$k=$v");
}
check(0 === $rpc->getHostList($list, $admin)['total'], "nothing stored");

// Valid addresses
foreach (["nas", "backup.example.com", "100.64.0.10", "fd7a:115c:a1e0::1", "::1", "my_nas.lan"] as $address) {
    $object = $rpc->setHost(["address" => $address] + $host, $admin);
    check($address === $object['address'], $address);
    $rpc->deleteHost(["uuid" => $object['uuid']], $admin);
}

// Add, modify; a host key can not be injected
$object = $rpc->setHost($host + ["hostkey" => PUBLIC_KEY], $admin);
$uuid = $object['uuid'];
check($uuid !== NEW_UUID, "uuid");
$object = $rpc->setHost(["uuid" => $uuid, "sshport" => 2222] + $host, $admin);
check(2222 === $object['sshport'], "port");
fails(fn () => $rpc->setHost($host, $admin), "the name must be unique");
check(1 === $rpc->getHostList($list, $admin)['total'], "one host");
check("unknown" === $rpc->getStatus($list, $admin)['data'][0]['state'], "unknown");

// Host key
$write = function ($state) use ($tmp, $uuid) {
    file_put_contents("$tmp/run/$uuid.json", is_string($state) ? $state : json_encode($state));
};
$write(["state" => "hostkey", "reason" => "unknown", "time" => time(), "lastseen" => null,
    "data" => null, "pending" => ["key" => PUBLIC_KEY, "fingerprint" => FINGERPRINT]]);
$status = $rpc->getStatus($list, $admin)['data'][0];
check("hostkey" === $status['state'] && [] === $status['filesystems'], "hostkey");
check(FINGERPRINT === $rpc->getHostList($list, $admin)['data'][0]['newfingerprint'], "fingerprint");
$other = "SHA256:".str_repeat("A", 43);
fails(fn () => $rpc->trustHostKey(["uuid" => $uuid, "fingerprint" => $other], $admin), "other key");
$rpc->trustHostKey(["uuid" => $uuid, "fingerprint" => FINGERPRINT], $admin);
check(PUBLIC_KEY === $rpc->getHost(["uuid" => $uuid], $admin)['hostkey'], "trusted");
check(1 === $rpc->polls, "poll");
$rpc->setHost(["uuid" => $uuid, "hostkey" => ""] + $host, $admin);
check(PUBLIC_KEY === $rpc->getHost(["uuid" => $uuid], $admin)['hostkey'], "host key is preserved");
$write(["state" => "online", "pending" => null]);
fails(fn () => $rpc->trustHostKey(["uuid" => $uuid, "fingerprint" => FINGERPRINT], $admin), "no pending key");

// Status
$data = ["hostname" => "backup", "version" => "8.9.4", "restricted" => true, "uptime" => 100,
    "cpu" => 12.5, "cores" => 4, "load" => [0, 0, 0], "memory" => 10, "filesystems" => [
    ["name" => "Data", "device" => "/dev/sda1", "type" => "ext4", "mountpoint" => "/srv/x",
    "size" => 100, "used" => 25, "available" => 75, "percentage" => 25]]];
$state = ["state" => "online", "reason" => "", "time" => time(), "lastseen" => time(),
    "data" => $data, "pending" => null];
$write($state);
$status = $rpc->getStatus($list, $admin)['data'][0];
check("online" === $status['state'] && 12.5 === $status['cpu'], "online");
$write(["state" => "offline", "reason" => "timeout"] + $state);
$status = $rpc->getStatus($list, $admin)['data'][0];
check("offline" === $status['state'] && null === $status['cpu'], "offline");
check("The connection timed out." === $status['message'], "message");
$fs = $rpc->getFilesystems($list, $admin)['data'];
check(1 === count($fs) && "offline" === $fs[0]['state'] && 75 === $fs[0]['available'], "old values");
$write(["time" => time() - 86400] + $state);
check("unknown" === $rpc->getStatus($list, $admin)['data'][0]['state'], "outdated");
foreach (["", "{", "[]", "null", '{"state":1}', '{"state":"online"}'] as $content) {
    $write($content);
    check("unknown" === $rpc->getStatus($list, $admin)['data'][0]['state'], "corrupt: $content");
}
$write($state);
$rpc->setHost(["uuid" => $uuid, "enable" => false] + $host, $admin);
check("disabled" === $rpc->getStatus($list, $admin)['data'][0]['state'], "disabled");
check(0 === $rpc->getFilesystems($list, $admin)['total'], "disabled file systems");

// Setup script
$setup = $rpc->getSetup(["uuid" => $uuid], $admin);
check(1 === preg_match("/<<'EOF'\n(.+)\nEOF\n/", $setup, $matches), "one line");
check(str_starts_with($matches[1], 'restrict,command="LC_ALL=C;'), "restrict");
check(str_ends_with($matches[1], '" '.PUBLIC_KEY.' omv-remotestatus'), "key");
check(!preg_match('/@[A-Z_]+@/', $setup), "placeholders");
if (isset($argv[2])) {
    file_put_contents($argv[2], $setup);
}

// No secret must leave the system
foreach (
    [$setup, $rpc->getHostList($list, $admin), $rpc->getStatus($list, $admin),
    $rpc->getHost(["uuid" => $uuid], $admin)] as $response
) {
    check(!str_contains(json_encode($response), "TOPSECRET"), "secret");
    check(!str_contains(json_encode($response), "PRIVATE KEY"), "secret");
}

// The SSH key must be protected against deletion while it is used
$db = \OMV\Config\Database::getInstance();
check($db->isReferenced($db->get("conf.system.certificate.ssh", SSH_UUID)), "referenced");

// Refresh
$rpc->refresh(["uuid" => ""], $admin);
$rpc->refresh(["uuid" => $uuid], $admin);
check(3 === $rpc->polls, "refresh");
fails(fn () => $rpc->refresh(["uuid" => "; reboot"], $admin), "refresh with invalid uuid");

// Delete
$rpc->deleteHost(["uuid" => $uuid], $admin);
check(!file_exists("$tmp/run/$uuid.json"), "state file is removed");
check(0 === $rpc->getHostList($list, $admin)['total'], "no host");
check(7 === $rpc->getSettings(null, $admin)['interval'], "settings are still there");

$module = new \Engined\Module\RemoteStatus();
check("remotestatus" === $module->getName(), "module name");
echo "OK, $count checks\n";
