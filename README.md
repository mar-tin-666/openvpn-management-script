# openvpn-management-script

Simple bash script to manage OpenVPN server(s).

- requires dedicated configuration
- use at your own risk

## Requirements

- OpenVPN with Easy-RSA
- `systemctl` (systemd-based Linux)
- `openssl`, `curl`, `whois`

## Installation

```bash
curl -o openvpn-mgmt.sh https://raw.githubusercontent.com/mar-tin-666/openvpn-management-script/refs/heads/main/bash.script/openvpn-mgmt.sh
chmod +x openvpn-mgmt.sh
```

Run as root:

```bash
sudo ./openvpn-mgmt.sh <command>
```

## Usage

```
Usage: openvpn-mgmt.sh <command>

Commands:
  profile add {profileName} {profileBaseConfig} - Adds a new client profile.
  profile remove {profileName}                  - Removes a client profile.
  profile copy {localUserName}                  - Copies client profiles to the user's home directory.
  profile check {numberOfDays}                  - Checks certificates expiring within the given number of days.
  profile list                                  - Displays the list of user profiles.
  profile configs                               - Displays the list of base configurations.
  profile log {profileName}                     - Displays the login and disconnection history of a user.
  profile config view {profileName}             - Client config file (view).
  profile config edit {profileName}             - Client config file (edit).
  profile info {profileName}                    - Displays information about a client profile.
  profile edit {profileName}                    - Edits client profile configuration file.
  server list                                   - Displays the list of servers.
  server status                                 - Displays the status of OpenVPN servers.
  server start {option: serverName}             - Starts all or a given OpenVPN server.
  server stop {option: serverName}              - Stops all or a given OpenVPN server.
  server restart {option: serverName}           - Restarts all or a given OpenVPN server.
  server edit {serverName}                      - Edits server configuration file.
  server info                                   - Shows currently connected users.
  update                                        - Checks for updates and updates the script.
```

`profile log {profileName}` reads server log file paths from each server config file (`log` or `log-append` directive) and then shows matching connect/disconnect events for that user.

If timestamped events are missing, the script tries `journalctl` as a fallback. If no timestamp can be detected in matching events, it prints a hint with recovery steps.

## Troubleshooting timestamps

If OpenVPN logs do not contain timestamps, check whether the service is started with `--suppress-timestamps`.

```bash
systemctl show -p ExecStart openvpn-server@eventa
```

If needed, edit the OpenVPN systemd template and remove `--suppress-timestamps` from `ExecStart`:

```bash
systemctl edit --force --full openvpn-server@.service
systemctl daemon-reload
systemctl restart openvpn-server@eventa
```

Then reconnect a client and verify new log lines in your `log-append` target file.

## Configuration file

The script supports an optional configuration file `openvpn-mgmt.conf` that overrides built-in path defaults. When a config file is detected, the script displays a notice on startup:

```
Using configuration file: /path/to/openvpn-mgmt.conf
```

### File location

The script looks for the config file in two locations (in order):

1. Same directory as the script: `<script-dir>/openvpn-mgmt.conf`
2. `/etc/openvpn/openvpn-mgmt.conf`

The first file found is used.

### Available variables

#### Primary variables

Changing these automatically propagates to all derived paths below.

| Variable | Default | Description |
|---|---|---|
| `openvpnConfigPath` | `/etc/openvpn` | Base OpenVPN configuration directory |
| `clientProfilesDir` | `/openvpn-client-profiles` | Subdirectory name under user home for `profile copy` |
| `logsPath` | `/var/log/openvpn` | OpenVPN logs directory |

#### Derived path overrides

These are calculated from `openvpnConfigPath` / `easyRsaPath` automatically. Override only if you use a non-standard layout.

| Variable | Default |
|---|---|
| `serverConfigPath` | `$openvpnConfigPath/server` |
| `easyRsaPath` | `$openvpnConfigPath/easy-rsa` |
| `configClientPath` | `$openvpnConfigPath/ccd` |
| `outputClientPath` | `$openvpnConfigPath/client-profiles` |
| `removedClientPath` | `$openvpnConfigPath/client-removed` |
| `baseClientPath` | `$openvpnConfigPath/client-base` |
| `crlPemFile` | `$easyRsaPath/pki/crl.pem` |
| `openvpnCrlFile` | `$openvpnConfigPath/crl.pem` |
| `caCertFile` | `$easyRsaPath/pki/ca.crt` |
| `taKeyFile` | `$easyRsaPath/pki/ta.key` |
| `reqPath` | `$easyRsaPath/pki/reqs` |
| `issuedPath` | `$easyRsaPath/pki/issued` |
| `privatePath` | `$easyRsaPath/pki/private` |

### Example config file

```bash
# /etc/openvpn/openvpn-mgmt.conf

# Use a custom base directory (all derived paths update automatically)
openvpnConfigPath="/etc/openvpn"

# Override a single derived path if needed
# easyRsaPath="/opt/easy-rsa"
```

A sample config file with all variables documented is included in the repository: [`bash.script/openvpn-mgmt.conf`](bash.script/openvpn-mgmt.conf).

## Directory structure expected

```
/etc/openvpn/
├── server/             # Server .conf files (one per VPN instance)
├── easy-rsa/           # Easy-RSA installation
│   └── pki/
│       ├── ca.crt
│       ├── ta.key
│       ├── crl.pem
│       ├── reqs/
│       ├── issued/
│       └── private/
├── ccd/                # Per-client config files
├── client-profiles/    # Generated .ovpn profiles
├── client-removed/     # Backup of removed profiles
├── client-base/        # Base .ovpn templates
└── crl.pem             # CRL copy used by OpenVPN
```
