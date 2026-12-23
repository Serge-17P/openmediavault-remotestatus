<?php

/**
 * This file is part of openmediavault-remotestatus.
 *
 * @license   https://www.gnu.org/licenses/gpl.html GPL Version 3
 * @author    Serge-17P
 * @copyright Copyright (c) 2026 Serge-17P
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program. If not, see <https://www.gnu.org/licenses/>.
 */

namespace Engined\Rpc;

require_once("openmediavault/functions.inc");

class RemoteStatus extends \OMV\Rpc\ServiceAbstract
{
    private const RUN_DIR = "/run/openmediavault-remotestatus";
    private const PROBE_FILE = "/usr/share/openmediavault/remotestatus/probe.sh";
    private const SETUP_FILE = "/usr/share/openmediavault/remotestatus/setup.sh.in";

    public function getName()
    {
        return "RemoteStatus";
    }

    public function initialize()
    {
        $this->registerMethod("getSettings");
        $this->registerMethod("setSettings");
        $this->registerMethod("getHostList");
        $this->registerMethod("getHost");
        $this->registerMethod("setHost");
        $this->registerMethod("deleteHost");
        $this->registerMethod("trustHostKey");
        $this->registerMethod("getSetup");
        $this->registerMethod("getStatus");
        $this->registerMethod("getFilesystems");
        $this->registerMethod("refresh");
    }

    public function getSettings($params, $context)
    {
        $this->validateMethodContext($context, [
            "role" => OMV_ROLE_ADMINISTRATOR
        ]);
        $db = \OMV\Config\Database::getInstance();
        return $db->getAssoc("conf.service.remotestatus");
    }

    public function setSettings($params, $context)
    {
        $this->validateMethodContext($context, [
            "role" => OMV_ROLE_ADMINISTRATOR
        ]);
        $this->validateMethodParams($params, "rpc.remotestatus.setsettings");
        $db = \OMV\Config\Database::getInstance();
        $object = $db->get("conf.service.remotestatus");
        $object->setAssoc($params);
        $db->set($object);
        return $object->getAssoc();
    }

    /**
     * Get the configured servers.
     */
    public function getHostList($params, $context)
    {
        $this->validateMethodContext($context, [
            "role" => OMV_ROLE_ADMINISTRATOR
        ]);
        $this->validateMethodParams($params, "rpc.common.getlist");
        $db = \OMV\Config\Database::getInstance();
        $result = [];
        foreach ($db->getAssoc("conf.service.remotestatus.host") as $host) {
            $state = $this->readState($host['uuid']);
            $host['fingerprint'] = $this->getFingerprint($host['hostkey']);
            $host['newfingerprint'] = $state['pending']['fingerprint'] ?? "";
            $result[] = $host;
        }
        return $this->applyFilter(
            $result,
            $params['start'],
            $params['limit'],
            $params['sortfield'] ?? null,
            $params['sortdir'] ?? null
        );
    }

    public function getHost($params, $context)
    {
        $this->validateMethodContext($context, [
            "role" => OMV_ROLE_ADMINISTRATOR
        ]);
        $this->validateMethodParams($params, "rpc.common.objectuuid");
        $db = \OMV\Config\Database::getInstance();
        return $db->getAssoc("conf.service.remotestatus.host", $params['uuid']);
    }

    public function setHost($params, $context)
    {
        $this->validateMethodContext($context, [
            "role" => OMV_ROLE_ADMINISTRATOR
        ]);
        $this->validateMethodParams($params, "rpc.remotestatus.sethost");
        if ("root" === $params['username']) {
            throw new \OMV\HttpErrorException(
                400,
                "The user 'root' must not be used. Please use a dedicated ".
                "unprivileged user."
            );
        }
        $db = \OMV\Config\Database::getInstance();
        // Make sure the SSH key exists.
        $db->get("conf.system.certificate.ssh", $params['sshcertificateref']);
        $object = new \OMV\Config\ConfigObject("conf.service.remotestatus.host");
        $object->setAssoc($params);
        if (!$object->isNew()) {
            // The host key can only be changed via `trustHostKey`.
            $oldObject = $db->get(
                "conf.service.remotestatus.host",
                $object->getIdentifier()
            );
            $object->set("hostkey", $oldObject->get("hostkey"));
        }
        $db->assertIsUnique($object, "name");
        $db->set($object);
        return $object->getAssoc();
    }

    public function deleteHost($params, $context)
    {
        $this->validateMethodContext($context, [
            "role" => OMV_ROLE_ADMINISTRATOR
        ]);
        $this->validateMethodParams($params, "rpc.common.objectuuid");
        $db = \OMV\Config\Database::getInstance();
        $object = $db->get("conf.service.remotestatus.host", $params['uuid']);
        $db->delete($object);
        @unlink($this->getStateFile($params['uuid']));
        return $object->getAssoc();
    }

    /**
     * Trust the host key that has been presented by the server.
     * @param params An array containing the following fields:
     *   \em uuid The UUID of the server.
     *   \em fingerprint The fingerprint that has been confirmed by the user.
     * @return The name of the background process status file.
     */
    public function trustHostKey($params, $context)
    {
        $this->validateMethodContext($context, [
            "role" => OMV_ROLE_ADMINISTRATOR
        ]);
        $this->validateMethodParams($params, "rpc.remotestatus.trusthostkey");
        $db = \OMV\Config\Database::getInstance();
        $object = $db->get("conf.service.remotestatus.host", $params['uuid']);
        $state = $this->readState($params['uuid']);
        $key = $state['pending']['key'] ?? "";
        // The key might have been changed since it was displayed.
        if (
            empty($key) ||
            $this->getFingerprint($key) !== $params['fingerprint']
        ) {
            throw new \OMV\HttpErrorException(
                400,
                "The host key is not available anymore. Please refresh the ".
                "status and check the fingerprint again."
            );
        }
        $object->set("hostkey", $key);
        $db->set($object);
        return $this->poll($params['uuid']);
    }

    /**
     * Get the script that prepares the remote server.
     */
    public function getSetup($params, $context)
    {
        $this->validateMethodContext($context, [
            "role" => OMV_ROLE_ADMINISTRATOR
        ]);
        $this->validateMethodParams($params, "rpc.common.objectuuid");
        $db = \OMV\Config\Database::getInstance();
        $host = $db->getAssoc("conf.service.remotestatus.host", $params['uuid']);
        // Only the public key is used here.
        $publicKey = $db->get(
            "conf.system.certificate.ssh",
            $host['sshcertificateref']
        )->get("publickey");
        if (
            1 !== preg_match(
                '/^((?:ssh|ecdsa|sk)-[a-z0-9@.-]+ [A-Za-z0-9+\/]+={0,2})(?:\s|$)/',
                trim($publicKey),
                $matches
            )
        ) {
            throw new \OMV\Exception("The SSH public key is not supported.");
        }
        $probe = trim(file_get_contents(self::PROBE_FILE));
        $authorizedKey = sprintf(
            'restrict,command="%s" %s omv-remotestatus',
            str_replace('"', '\"', $probe),
            $matches[1]
        );
        return strtr(file_get_contents(self::SETUP_FILE), [
            "@USERNAME@" => $host['username'],
            "@AUTHORIZED_KEY@" => $authorizedKey
        ]);
    }

    /**
     * Get the cached status of all servers. No connection is opened here.
     */
    public function getStatus($params, $context)
    {
        $this->validateMethodContext($context, [
            "role" => OMV_ROLE_ADMINISTRATOR
        ]);
        $this->validateMethodParams($params, "rpc.common.getlist");
        return $this->applyFilter(
            $this->collectStatus(),
            $params['start'],
            $params['limit'],
            $params['sortfield'] ?? null,
            $params['sortdir'] ?? null
        );
    }

    /**
     * Get the cached file systems of all servers. The last known values
     * are returned if a server is not reachable.
     */
    public function getFilesystems($params, $context)
    {
        $this->validateMethodContext($context, [
            "role" => OMV_ROLE_ADMINISTRATOR
        ]);
        $this->validateMethodParams($params, "rpc.common.getlist");
        $result = [];
        foreach ($this->collectStatus(true) as $status) {
            foreach ($status['filesystems'] as $index => $filesystem) {
                $result[] = array_merge($filesystem, [
                    "id" => sprintf("%s-%d", $status['uuid'], $index),
                    "server" => $status['name'],
                    "state" => $status['state'],
                    "lastseen" => $status['lastseen'],
                    "usagewarnthreshold" => $status['usagewarnthreshold']
                ]);
            }
        }
        return $this->applyFilter(
            $result,
            $params['start'],
            $params['limit'],
            $params['sortfield'] ?? null,
            $params['sortdir'] ?? null
        );
    }

    /**
     * Query one or all servers now.
     * @return The name of the background process status file.
     */
    public function refresh($params, $context)
    {
        $this->validateMethodContext($context, [
            "role" => OMV_ROLE_ADMINISTRATOR
        ]);
        $this->validateMethodParams($params, "rpc.remotestatus.refresh");
        return $this->poll($params['uuid'] ?? "");
    }

    private function poll(string $uuid)
    {
        return $this->execBgProc(function ($bgStatusFilename, $bgOutputFilename) use ($uuid) {
            $cmdArgs = ["poll"];
            if (!empty($uuid)) {
                $cmdArgs[] = "--uuid";
                $cmdArgs[] = escapeshellarg($uuid);
            }
            $cmd = new \OMV\System\Process("omv-remotestatus", $cmdArgs);
            $cmd->setRedirect2to1();
            $cmd->execute();
            return null;
        });
    }

    private function collectStatus(bool $keepOldValues = false): array
    {
        $db = \OMV\Config\Database::getInstance();
        $settings = $db->getAssoc("conf.service.remotestatus");
        // Do not show outdated values if the servers are not queried
        // anymore for whatever reason.
        $maxAge = $settings['interval'] * 60 * 2 + 180;
        $result = [];
        foreach ($db->getAssoc("conf.service.remotestatus.host") as $host) {
            $state = $this->readState($host['uuid']);
            if (!$host['enable']) {
                $state['state'] = "disabled";
                $state['reason'] = "";
            } elseif (
                empty($state['time']) ||
                abs(time() - $state['time']) > $maxAge
            ) {
                $state['state'] = "unknown";
                $state['reason'] = "outdated";
            }
            $online = ("online" === $state['state']);
            $data = is_array($state['data'] ?? null) ? $state['data'] : [];
            $current = $online ? $data : [];
            $row = [
                "uuid" => $host['uuid'],
                "name" => $host['name'],
                "address" => $host['address'],
                "state" => $state['state'],
                "message" => $this->getMessage($state['reason'] ?? ""),
                "lastseen" => $state['lastseen'] ?? null,
                "hostname" => $data['hostname'] ?? "",
                "version" => $data['version'] ?? "",
                "restricted" => $current['restricted'] ?? null,
                "uptime" => $current['uptime'] ?? null,
                "cpu" => $current['cpu'] ?? null,
                "cores" => $current['cores'] ?? null,
                "load" => $current['load'] ?? null,
                "memory" => $current['memory'] ?? null,
                "temperature" => $current['temperature'] ?? null,
                "updates" => $current['updates'] ?? null,
                "rebootrequired" => $current['rebootrequired'] ?? false,
                "arrays" => $current['arrays'] ?? [],
                "filesystems" => ($keepOldValues && $host['enable'] ?
                    $data : $current)['filesystems'] ?? [],
                "usagewarnthreshold" => $settings['usagewarnthreshold']
            ];
            $row['health'] = ($online && $this->hasProblem($row)) ?
                "warning" : $row['state'];
            $result[] = $row;
        }
        return $result;
    }

    /**
     * Is there something that requires the attention of the administrator?
     */
    private function hasProblem(array $row): bool
    {
        if (in_array(true, array_column($row['arrays'], "degraded"), true)) {
            return true;
        }
        $threshold = $row['usagewarnthreshold'];
        foreach ($row['filesystems'] as $filesystem) {
            if ($threshold > 0 && $filesystem['percentage'] >= $threshold) {
                return true;
            }
        }
        return false;
    }

    private function getMessage(string $reason): string
    {
        $messages = [
            "" => "",
            "auth" => gettext("The server rejected the user or the SSH key."),
            "badreply" => gettext("Unexpected reply. Run the setup script on the server again."),
            "changed" => gettext("The host key has changed. Check this before you trust the new key."),
            "closed" => gettext("The server closed the connection."),
            "config" => gettext("The configuration of the server is invalid."),
            "dns" => gettext("The host name could not be resolved."),
            "internal" => gettext("Internal error. See the system log for details."),
            "noanswer" => gettext("The server does not answer."),
            "nokey" => gettext("The SSH key is not installed yet. Apply the pending configuration changes."),
            "noroute" => gettext("There is no route to the server. Is the VPN connected?"),
            "outdated" => gettext("The server has not been queried recently."),
            "refused" => gettext("The connection was refused. Check the SSH port."),
            "timeout" => gettext("The connection timed out."),
            "unknown" => gettext("Check the host key on the Servers page, then select the server and click the shield button.")
        ];
        return $messages[$reason] ?? gettext("The connection failed.");
    }

    private function getStateFile(string $uuid): string
    {
        if (!is_uuid($uuid)) {
            throw new \OMV\Exception("Invalid UUID.");
        }
        return sprintf("%s/%s.json", self::RUN_DIR, strtolower($uuid));
    }

    private function readState(string $uuid): array
    {
        $content = @file_get_contents($this->getStateFile($uuid));
        $state = is_string($content) ? json_decode($content, true) : null;
        if (!is_array($state) || !is_string($state['state'] ?? null)) {
            return ["state" => "unknown", "reason" => "outdated"];
        }
        return $state;
    }

    /**
     * Get the SHA256 fingerprint of a '<type> <base64>' public key.
     */
    private function getFingerprint(string $key): string
    {
        $parts = explode(" ", $key);
        $blob = base64_decode($parts[1] ?? "", true);
        if (empty($blob)) {
            return "";
        }
        return "SHA256:".rtrim(base64_encode(hash("sha256", $blob, true)), "=");
    }
}
