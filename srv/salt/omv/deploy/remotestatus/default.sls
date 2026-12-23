# This file is part of openmediavault-remotestatus.
#
# @license   https://www.gnu.org/licenses/gpl.html GPL Version 3
# @author    Serge-17P
# @copyright Copyright (c) 2026 Serge-17P
#
# This program is free software: you can redistribute it and/or modify
# it under the terms of the GNU General Public License as published by
# the Free Software Foundation, either version 3 of the License, or
# (at your option) any later version.
#
# This program is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
# GNU General Public License for more details.
#
# You should have received a copy of the GNU General Public License
# along with this program. If not, see <https://www.gnu.org/licenses/>.

{% set config = salt['omv_conf.get']('conf.service.remotestatus') %}

{% if config.enable | to_bool %}

configure_remotestatus_timer:
  file.managed:
    - name: "/etc/systemd/system/openmediavault-remotestatus.timer"
    - contents: |
        {{ pillar['headers']['auto_generated'] }}
        {{ pillar['headers']['warning'] }}
        [Unit]
        Description=Query the status of the remote servers periodically

        [Timer]
        OnActiveSec=30s
        OnUnitActiveSec={{ config.interval | int }}min
        AccuracySec=10s

        [Install]
        WantedBy=timers.target
    - user: root
    - group: root
    - mode: '0644'

remotestatus_systemctl_daemon_reload:
  module.run:
    - service.systemctl_reload:

start_remotestatus_timer:
  service.running:
    - name: openmediavault-remotestatus.timer
    - enable: True
    - watch:
      - file: configure_remotestatus_timer

{% else %}

stop_remotestatus_timer:
  service.dead:
    - name: openmediavault-remotestatus.timer
    - enable: False

remove_remotestatus_timer:
  file.absent:
    - name: "/etc/systemd/system/openmediavault-remotestatus.timer"

remotestatus_systemctl_daemon_reload:
  module.run:
    - service.systemctl_reload:

{% endif %}
