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

include:
  - .{{ salt['pillar.get']('deploy_remotestatus', 'default') }}
