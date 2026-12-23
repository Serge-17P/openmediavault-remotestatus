#!/usr/bin/env dash
#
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

set -e

. /usr/share/openmediavault/scripts/helper-functions

########################################################################
# Update the configuration.
# <config>
#   <services>
#     <remotestatus>
#       <settings>
#         <enable>0|1</enable>
#         <interval>5</interval>
#         <timeout>10</timeout>
#         <usagewarnthreshold>85</usagewarnthreshold>
#       </settings>
#       <hosts>
#         <host>
#           <uuid>xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx</uuid>
#           <enable>0|1</enable>
#           <name>xxx</name>
#           <address>xxx</address>
#           <sshport>22</sshport>
#           <username>xxx</username>
#           <sshcertificateref>xxx</sshcertificateref>
#           <hostkey>xxx</hostkey>
#         </host>
#       </hosts>
#     </remotestatus>
#   </services>
# </config>
########################################################################
XPATH="/config/services/remotestatus"

if ! omv_config_exists "${XPATH}"; then
	omv_config_add_node "/config/services" "remotestatus"
fi
if ! omv_config_exists "${XPATH}/settings"; then
	omv_config_add_node "${XPATH}" "settings"
	omv_config_add_key "${XPATH}/settings" "enable" "1"
	omv_config_add_key "${XPATH}/settings" "interval" "5"
	omv_config_add_key "${XPATH}/settings" "timeout" "10"
	omv_config_add_key "${XPATH}/settings" "usagewarnthreshold" "85"
fi
if ! omv_config_exists "${XPATH}/settings/notifydelay"; then
	omv_config_add_key "${XPATH}/settings" "notifydelay" "15"
fi
if ! omv_config_exists "${XPATH}/hosts"; then
	omv_config_add_node "${XPATH}" "hosts"
fi

exit 0
