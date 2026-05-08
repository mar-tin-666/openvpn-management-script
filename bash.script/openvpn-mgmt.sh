#!/bin/bash

# Terminal text formatting definitions
bold=$(tput bold 2>/dev/null || echo "")
normal=$(tput sgr0 2>/dev/null || echo "")

# Get the script filename and full path
scriptFile=$(basename "$BASH_SOURCE")
scriptFilePath=$(realpath "$BASH_SOURCE")

# Script version
scriptVersion="v1.2.0"

# Script to check for updates on GitHub and update the script if a new version is available.
scriptOnGitHub="https://raw.githubusercontent.com/mar-tin-666/openvpn-management-script/refs/heads/main/bash.script/openvpn-mgmt.sh"

# Primary configurable variables (defaults — can be overridden in config file)
openvpnConfigPath="/etc/openvpn"
clientProfilesDir="/openvpn-client-profiles"
logsPath="/var/log/openvpn"

# Load configuration file if it exists (searched in script dir, then /etc/openvpn/)
configFileLoaded=""
for _cfgCandidate in "$(dirname "$scriptFilePath")/openvpn-mgmt.conf" "/etc/openvpn/openvpn-mgmt.conf"; do
    if [[ -f "$_cfgCandidate" ]]; then
        configFileLoaded="$_cfgCandidate"
        # shellcheck source=/dev/null
        source "$_cfgCandidate"
        break
    fi
done
unset _cfgCandidate

# Derived paths (set after config file load so primary overrides propagate automatically)
serverConfigPath="${serverConfigPath:-$openvpnConfigPath/server}"
easyRsaPath="${easyRsaPath:-$openvpnConfigPath/easy-rsa}"
configClientPath="${configClientPath:-$openvpnConfigPath/ccd}"
outputClientPath="${outputClientPath:-$openvpnConfigPath/client-profiles}"
removedClientPath="${removedClientPath:-$openvpnConfigPath/client-removed}"
baseClientPath="${baseClientPath:-$openvpnConfigPath/client-base}"
crlPemFile="${crlPemFile:-$easyRsaPath/pki/crl.pem}"
openvpnCrlFile="${openvpnCrlFile:-$openvpnConfigPath/crl.pem}"
caCertFile="${caCertFile:-$easyRsaPath/pki/ca.crt}"
taKeyFile="${taKeyFile:-$easyRsaPath/pki/ta.key}"
reqPath="${reqPath:-$easyRsaPath/pki/reqs}"
issuedPath="${issuedPath:-$easyRsaPath/pki/issued}"
privatePath="${privatePath:-$easyRsaPath/pki/private}"

# Ensure required directories exist
for dir in "$configClientPath" "$outputClientPath" "$removedClientPath"; do
    [[ ! -d "$dir" ]] && mkdir -p "$dir"
done

# Script header
cat <<EOF

- - - - - - - - - - - - - - - - - - - - - - - - - - - - - -
  ${bold}OpenVPN Management Tool $scriptVersion${normal}
  https://github.com/mar-tin-666/openvpn-management-script
- - - - - - - - - - - - - - - - - - - - - - - - - - - - - -

EOF
[[ -n "$configFileLoaded" ]] && echo "  Using configuration file: $configFileLoaded"

# Check if the script is run as root
if [[ "$EUID" -ne 0 ]]; then
    echo "Error: You must run this script as root."
    exit 1
fi

# Function to display usage information
usage() {
    cat <<EOF
 Usage: $scriptFile <command>

 Commands:
  profile add {profileName} {profileBaseConfig} - Adds a new client profile.
  profile remove {profileName}                  - Removes a client profile.
  profile copy {localUserName}                  - Copies client profiles to the user's home directory.
  profile check {numberOfDays}                  - Checks certificates expiring within the given number of days.
  profile list                                  - Displays the list of user profiles.
  profile configs                               - Displays the list of base configurations.
  profile log {profileName}                     - Displays the login and disconnection history of a user.
  profile config view {profileName}             - Clienct config file.
  profile config edit {profileName}             - Clienct config file.
  profile info {profileName}                    - Displays information about a client profile.
  profile edit {profileName}                    - Edits client profile configuration file.
  server list                                   - Displays the list of servers.
  server status                                 - Displays the status of OpenVPN servers.
  server start {option: serverName}             - Restarts the OpenVPN all or given servers.
  server stop {option: serverName}              - Restarts the OpenVPN all or given servers.
  server restart {option: serverName}           - Restarts the OpenVPN all or given servers.
  server edit {serverName}                      - Edits server configuration file.
  server info                                   - Shows currently connected users.
  update                                        - Checks for updates and updates the script.

EOF
    exit 1
}

# Function to check server status
checkServerStatus() {
    echo "Checking OpenVPN server statuses..."
    for file in "$serverConfigPath"/*.conf; do
        if [[ -f "$file" ]]; then
            filename="$(basename "$file" .conf)"
            serviceName="openvpn-server@$filename"
            if systemctl is-active --quiet "$serviceName"; then
                echo "  • [Running] $filename"
            else
                logFile=$(getServerLogPath "$file")

                if [[ -n "$logFile" && ! -f "$logFile" && -f "$logsPath/$logFile" ]]; then
                    logFile="$logsPath/$logFile"
                fi

                logEntry="No log file found"
                if [[ -f "$logFile" ]]; then
                    logEntry=$(tail -n 1 "$logFile")
                fi
                echo "  • [Stopped] $filename: $logEntry"
            fi
        fi
    done
}

# Function to check for updates and update the script
checkAndUpdateScript() {
    echo "Checking for updates..."

    # Fetch remote file content
    remoteFileContent=$(curl -s -w "%{http_code}" "$scriptOnGitHub")

    # Extract HTTP status code (last 3 characters of the response)
    httpStatus="${remoteFileContent: -3}"
    remoteFileContent="${remoteFileContent:0:-3}"

    if [[ "$httpStatus" != "200" ]]; then
        echo "Error: Failed to fetch the file from GitHub (HTTP $httpStatus)."
        exit 1
    fi

    # Compare local and remote versions
    if diff -q <(printf '%s' "$remoteFileContent") "$scriptFilePath" >/dev/null; then
        echo "Your script is up to date."
    else
        echo "A new version of the script is available! Do you want to update? (y/n)"
        read -r answer
        if [[ "$answer" =~ ^[Yy]$ ]]; then
            cp "$scriptFilePath" "${scriptFilePath}.bak"  # Backup old version
            printf '%s' "$remoteFileContent" > "$scriptFilePath"
            chmod +x "$scriptFilePath"  # Ensure the file remains executable
            echo "Update complete! Backup created: ${scriptFilePath}.bak"
            exit 0  # Terminate script after update
        else
            echo "Update canceled. You are using an outdated version."
        fi
    fi
}

# Function to check certificates expiring soon
checkCertificates() {
    local days="$1"
    echo "Checking certificates expiring within $days days..."
    local currentTimestamp
    currentTimestamp=$(date +%s)

    for certFile in "$issuedPath"/*.crt; do
        [[ ! -f "$certFile" ]] && continue

        expiryDate=$(openssl x509 -enddate -noout -in "$certFile" 2>/dev/null | cut -d= -f2)
        [[ -z "$expiryDate" ]] && echo "Error: Cannot read certificate $certFile" && continue

        expiryTimestamp=$(date -d "$expiryDate" +%s)
        daysLeft=$(( (expiryTimestamp - currentTimestamp) / 86400 ))

        profileName=$(basename "$certFile" .crt)
        if [[ "$daysLeft" -lt 0 ]]; then
            echo "🚨 Certificate for profile '$profileName' has EXPIRED on $expiryDate."
        elif [[ "$daysLeft" -le "$days" ]]; then
            echo "⚠️ Certificate for profile '$profileName' expires in $daysLeft days ($expiryDate)."
        fi
    done
}

# Function to list user profiles
listClients() {
    echo "List of client profiles:"
    ls "$outputClientPath"/*.ovpn 2>/dev/null | sed 's/.*\///; s/\.ovpn$//; s/^/  • /' || echo "No profiles found."
}

# Function to list base configurations
listConfigs() {
    echo "List of base configurations:"
    ls "$baseClientPath" 2>/dev/null | sed 's/^/  • /' || echo "No configurations found."
}

# Function to list servers
listServers() {
    echo "List of servers:"
    ls "$serverConfigPath"/*.conf 2>/dev/null | sed 's/.*\///; s/\.conf$//; s/^/  • /' || echo "No servers found."
}

# Function to show connected users
err() {
  echo "[$(date +'%Y-%m-%dT%H:%M:%S%z')]: $*" >&2
}

hr() {
  numfmt --to=iec-i --suffix=B "${1}"
}

# Function to list connected clients
listInfoClients() {
  {
    printf "\e[4mName\e[0m  \t  \e[4mRemote IP\e[0m  \t  \e[4mNet name\e[0m  \t "
    printf "\e[4mVirtual IP\e[0m  \t  \e[4mBytes Received\e[0m  \t  "
    printf "\e[4mBytes Sent\e[0m  \t  \e[4mConnected Since\e[0m\n"

    if grep -q "^CLIENT_LIST" "${STATUS_LOG}"; then
      while read -r line; do
        IFS=',' read -r -a array <<< "${line}"

        [[ "${array[0]}" == 'CLIENT_LIST' ]] || continue

        printf "%s  \t  %s  \t  " "${array[1]}" "${array[2]}"
        IFS=':' read -ra IP <<< "${array[2]}"
        net=$(whois ${IP[0]} | grep -m1 netname | awk '{print $2}')
        printf "%s  \t " "${net:-N/A}"

        printf "%s  \t  " "${array[3]}"

        if [[ "${HR}" == 1 ]]; then
          printf "%s  \t  %s" "$(hr "${array[5]}")" "$(hr "${array[6]}")"
        else
          printf "%'d  \t  %'d" "${array[5]}" "${array[6]}"
        fi
        printf "  \t  %s %s %s " "${array[7]}" "(${array[8]})"
        printf "\n"
      done < "${STATUS_LOG}"
    else
      printf "\nNo Clients Connected!\n"
    fi

    printf "\n"
  } | column -t -s $'\t'
}

# Function to show connected users
showInfo() {
    NAMES=()
    LOGS=()
    for conf in "$serverConfigPath"/*.conf; do
        if [[ -f "$conf" ]]; then
            name=$(basename "$conf" | sed 's/.*\///; s/\.conf$//')
            NAMES+=("$name")
            status_log=$(grep '^status ' "$conf" | awk '{print $2}')
            LOGS+=("$status_log")
        fi
    done
    for i in ${!NAMES[@]}; do
        echo "- - - - -"
        echo "${bold}${NAMES[$i]}${normal}"
        echo "- - - - -"
        STATUS_LOG=${LOGS[$i]}
        if [[ ! -f "${STATUS_LOG}" ]]; then
            echo "Error: The file '${STATUS_LOG}' was not found!"
            exit 1
        fi
        HR=1
        listInfoClients
        echo ""
    done
}

# Function to extract OpenVPN log file path from a server config
getServerLogPath() {
    local serverConf="$1"
    local line key value
    local logPath=""
    local logAppendPath=""

    while IFS= read -r line; do
        # Strip inline comments and skip empty lines
        line="${line%%#*}"
        [[ -z "${line//[[:space:]]/}" ]] && continue

        if [[ "$line" =~ ^[[:space:]]*(log|log-append)[[:space:]]+(.+)$ ]]; then
            key="${BASH_REMATCH[1]}"
            value="${BASH_REMATCH[2]}"

            # Trim leading/trailing whitespace
            value="${value#"${value%%[![:space:]]*}"}"
            value="${value%"${value##*[![:space:]]}"}"

            # Drop surrounding quotes if present
            if [[ "$value" =~ ^\"(.*)\"$ ]]; then
                value="${BASH_REMATCH[1]}"
            fi

            if [[ "$key" == "log-append" ]]; then
                logAppendPath="$value"
            else
                logPath="$value"
            fi
        fi
    done < "$serverConf"

    # Prefer log-append if both directives are configured.
    if [[ -n "$logAppendPath" ]]; then
        echo "$logAppendPath"
        return 0
    fi

    if [[ -n "$logPath" ]]; then
        echo "$logPath"
        return 0
    fi

    return 1
}

showTimestampFixHint() {
    cat <<EOF
Hint: No timestamp detected in matching log events.
To enable timestamps for OpenVPN logs:

  1) Edit systemd unit template:
     systemctl edit --force --full openvpn-server@.service

  2) Remove '--suppress-timestamps' from ExecStart

  3) Reload and restart:
     systemctl daemon-reload
     systemctl restart openvpn-server@<serverName>

  4) Reconnect client and check new log lines.
EOF
}

# Function to show login history
showLog() {
    local username="$1"

    if [[ -z "$username" ]]; then
        echo "No profile name provided!"
        exit 1
    fi

    local foundAny=0
    local foundEvent=0
    local missingTimestamp=0
    local noTimestampDetected=0
    local usedJournalFallback=0
    local sourceLabel
    local conf serverName logPath
    local events fileEvents

    echo "Connection history for user '$username'"

    for conf in "$serverConfigPath"/*.conf; do
        [[ ! -f "$conf" ]] && continue
        foundAny=1
        sourceLabel="file"

        serverName=$(basename "$conf" .conf)
        logPath=$(getServerLogPath "$conf")

        if [[ -z "$logPath" ]]; then
            echo "  • [$serverName] Missing 'log' or 'log-append' directive in $conf"
            continue
        fi

        if [[ ! -f "$logPath" ]]; then
            if [[ -f "$logsPath/$logPath" ]]; then
                logPath="$logsPath/$logPath"
            fi
        fi

        if [[ ! -f "$logPath" ]]; then
            echo "  • [$serverName] Log file not found: $logPath"
            continue
        fi

        fileEvents=$(awk -v user="$username" '
            function extract_ts(line, ts) {
                ts = "N/A"

                if (match(line, /^[0-9]{4}-[0-9]{2}-[0-9]{2}[ T][0-9]{2}:[0-9]{2}:[0-9]{2}([.,][0-9]{1,6})?/)) {
                    ts = substr(line, RSTART, RLENGTH)
                } else if (match(line, /^[A-Z][a-z]{2}[[:space:]]+[A-Z][a-z]{2}[[:space:]]+[ 0-9][0-9][[:space:]]+[0-9]{2}:[0-9]{2}:[0-9]{2}([[:space:]]+[A-Z]+)?[[:space:]]+[0-9]{4}/)) {
                    ts = substr(line, RSTART, RLENGTH)
                } else if (match(line, /^[A-Z][a-z]{2}[[:space:]]+[ 0-9][0-9][[:space:]]+[0-9]{2}:[0-9]{2}:[0-9]{2}/)) {
                    ts = substr(line, RSTART, RLENGTH)
                }

                return ts
            }

            index($0, user) == 0 { next }
            {
                event=""

                if ($0 ~ ("\\[" user "\\] Peer Connection Initiated with")) {
                    event="CONNECT"
                } else if ($0 ~ ("MULTI: new connection by client \047" user "\047 will cause previous active sessions")) {
                    event="RECONNECT_DROP_OLD"
                } else if ($0 ~ (user "/.*Inactivity timeout")) {
                    event="DISCONNECT_TIMEOUT"
                } else if ($0 ~ (user "/.*SIGUSR1\\[[^]]*\\] received, client-instance restarting")) {
                    event="DISCONNECT_RESTART"
                }

                if (event != "") {
                    ts = extract_ts($0)
                    if (ts == "N/A") {
                        missing_ts = 1
                    }
                    printf "%d\t%s\t%s\t%s\n", FNR, ts, event, $0
                }
            }

            END {
                if (missing_ts == 1) {
                    printf "__MISSING_TS__\n"
                }
            }
        ' "$logPath")

        events="$fileEvents"

        # If log file lines are missing timestamps, try journald for timestamped history.
        if [[ "$events" == *"__MISSING_TS__"* ]]; then
            events=$(journalctl -u "openvpn-server@$serverName" --no-pager -o short-iso 2>/dev/null | awk -v user="$username" '
                index($0, user) == 0 { next }
                {
                    event=""

                    if ($0 ~ ("\\[" user "\\] Peer Connection Initiated with")) {
                        event="CONNECT"
                    } else if ($0 ~ ("MULTI: new connection by client \047" user "\047 will cause previous active sessions")) {
                        event="RECONNECT_DROP_OLD"
                    } else if ($0 ~ (user "/.*Inactivity timeout")) {
                        event="DISCONNECT_TIMEOUT"
                    } else if ($0 ~ (user "/.*SIGUSR1\\[[^]]*\\] received, client-instance restarting")) {
                        event="DISCONNECT_RESTART"
                    }

                    if (event != "") {
                        if (match($0, /^[0-9]{4}-[0-9]{2}-[0-9]{2}[ T][0-9]{2}:[0-9]{2}:[0-9]{2}([.,][0-9]{1,6})?/)) {
                            ts = substr($0, RSTART, RLENGTH)
                        } else {
                            ts = "N/A"
                        }
                        printf "%d\t%s\t%s\t%s\n", NR, ts, event, $0
                    }
                }
            ')

            if [[ -n "$events" ]]; then
                usedJournalFallback=1
                sourceLabel="journalctl"
            else
                # Keep file-based output if journald had no matching events.
                events="$fileEvents"
            fi
        fi

        if [[ -n "$events" ]]; then
            if [[ "$events" == *"__MISSING_TS__"* ]]; then
                missingTimestamp=1
                events=$(printf '%s\n' "$events" | sed '/^__MISSING_TS__$/d')
            fi

            if ! printf '%s\n' "$events" | awk -F'\t' 'NF >= 2 && $2 != "N/A" { found = 1 } END { exit(found ? 0 : 1) }'; then
                noTimestampDetected=1
            fi

            foundEvent=1
            echo ""
            if [[ "$sourceLabel" == "journalctl" ]]; then
                echo "  • [$serverName] journalctl (fallback, file log has no timestamps)"
            else
                echo "  • [$serverName] $logPath"
            fi
            printf '%s\n' "$events" | column -t -s $'\t'
        fi
    done

    if [[ "$foundAny" -eq 0 ]]; then
        echo "No server configuration files found in $serverConfigPath"
        exit 1
    fi

    if [[ "$foundEvent" -eq 0 ]]; then
        echo ""
        echo "No connection/disconnection events found for user '$username'."
    elif [[ "$noTimestampDetected" -eq 1 ]]; then
        echo ""
        showTimestampFixHint
    elif [[ "$usedJournalFallback" -eq 1 ]]; then
        echo ""
        echo "Note: Timestamped output was taken from journald because file logs were missing timestamps."
    elif [[ "$missingTimestamp" -eq 1 ]]; then
        echo ""
        echo "Note: Some events do not include timestamps in the log lines (likely OpenVPN with suppressed timestamps)."
    fi
}

# Function to refresh CRL and restart OpenVPN servers
refreshCrl() {
    echo "Refreshing CRL..."
    cd "$easyRsaPath" || exit
    ./easyrsa gen-crl
    chmod 644 "$crlPemFile"
    cp "$crlPemFile" "$openvpnCrlFile"
    chmod 644 "$openvpnCrlFile"
    echo "CRL next update: $(openssl crl -in "$crlPemFile" -noout -nextupdate 2>/dev/null)"
    cd - > /dev/null || exit

    echo "Restarting OpenVPN servers..."
    for file in "$serverConfigPath"/*.conf; do
        if [[ -f "$file" ]]; then
            filename="$(basename "$file" .conf)"
            echo "[Restarting] $filename"
            systemctl restart "openvpn-server@$filename"
        fi
    done
}

# Function to add a new client profile
addProfile() {
    local profileName="$1"
    local profileBaseConfig="$2"

    if [[ -z "$profileName" ]]; then
        echo "No client profile name provided!"
        exit 1
    fi
    if [[ -z "$profileBaseConfig" ]]; then
        echo "No configuration provided!"
        exit 1
    fi

    local baseClientConfig="$profileBaseConfig"
    if [[ -f "$baseClientPath/$baseClientConfig" ]]; then
        echo "Using client profile config: $baseClientConfig"
    else
        echo "Client profile config does not exist! ($baseClientPath/$baseClientConfig)"
        exit 1
    fi

    if [[ -f "$reqPath/$profileName.req" || -f "$issuedPath/$profileName.crt" || -f "$privatePath/$profileName.key" || -f "$outputClientPath/$profileName.ovpn" ]]; then
        echo "${bold}$profileName${normal} - client exists - skipping. Delete files to add this user:"
        [[ -f "$reqPath/$profileName.req" ]] && echo "   - $reqPath/$profileName.req"
        [[ -f "$issuedPath/$profileName.crt" ]] && echo "   - $issuedPath/$profileName.crt"
        [[ -f "$privatePath/$profileName.key" ]] && echo "   - $privatePath/$profileName.key"
        [[ -f "$outputClientPath/$profileName.ovpn" ]] && echo "   - $outputClientPath/$profileName.ovpn"
        echo " Or use command: $scriptFile remove $profileName"
        exit 1
    else
        cd "$easyRsaPath" || exit
        echo "Generating profile for client ${bold}$profileName${normal}"
        ./easyrsa build-client-full "$profileName" nopass
        cp "$baseClientPath/$baseClientConfig" "$outputClientPath/$profileName.ovpn"

        {
            echo "<ca>"
            cat "$caCertFile"
            echo "</ca>"
            echo "<cert>"
            cat "$issuedPath/$profileName.crt"
            echo "</cert>"
            echo "<key>"
            cat "$privatePath/$profileName.key"
            echo "</key>"
            echo "<tls-crypt>"
            cat "$taKeyFile"
            echo "</tls-crypt>"
        } >> "$outputClientPath/$profileName.ovpn"

        echo ""
        echo "${bold}$profileName${normal} - client added, configuration is available at $outputClientPath/$profileName.ovpn"
        cd - > /dev/null || exit
        refreshCrl
    fi
}

# Function to remove a client profile
removeProfile() {
    local profileName="$1"

    if [[ -z "$profileName" ]]; then
        echo "No client profile name provided!"
        exit 1
    fi

    if [[ -f "$reqPath/$profileName.req" || -f "$issuedPath/$profileName.crt" || -f "$privatePath/$profileName.key" || -f "$outputClientPath/$profileName.ovpn" ]]; then
        read -rp "Are you sure you want to remove client profile ${bold}$profileName${normal} (y/n)? " choice
        case "$choice" in
            y|Y )
                local timestamp
                timestamp=$(date +%s)
                local backup="$removedClientPath/$profileName-$timestamp"
                mkdir -p "$backup"

                [[ -f "$reqPath/$profileName.req" ]] && mv -f "$reqPath/$profileName.req" "$backup"
                [[ -f "$issuedPath/$profileName.crt" ]] && mv -f "$issuedPath/$profileName.crt" "$backup"
                [[ -f "$privatePath/$profileName.key" ]] && mv -f "$privatePath/$profileName.key" "$backup"
                [[ -f "$outputClientPath/$profileName.ovpn" ]] && mv -f "$outputClientPath/$profileName.ovpn" "$backup"
                [[ -f "$configClientPath/$profileName" ]] && mv -f "$configClientPath/$profileName" "$backup"


                echo "Backup created: $backup"
                refreshCrl

                echo ""
                echo "${bold}$profileName${normal} - client removed"
            ;;
            * )
                echo "Aborted."
            ;;
        esac
    else
        echo "Nothing to do. Client ${bold}$profileName${normal} does not exist."
    fi
}

# Function to copy client profiles to a user's home directory
copyProfiles() {
    local localUserName="$1"

    if [[ -z "$localUserName" ]]; then
        echo "No local username provided!"
        exit 1
    fi

    if id "$localUserName" &>/dev/null; then
        local userHome
        userHome=$(getent passwd "$localUserName" | cut -d: -f6)

        if [[ ! -d "$userHome" ]]; then
            echo "Home directory for local user '$localUserName' does not exist!"
            exit 1
        fi
        local targetDir="$userHome$clientProfilesDir"
        [[ -d "$targetDir" ]] && rm -rf "$targetDir"
        mkdir -p "$targetDir"
        cp -r "$outputClientPath/"* "$targetDir"
        chown -hR "$localUserName" "$targetDir"
        chmod 600 "$targetDir"/*
        chmod 700 "$targetDir"

        echo "All client profiles copied to local user '$localUserName' home directory ($targetDir)"
    else
        echo "Local user '$localUserName' does not exist!"
        exit 1
    fi
}

# Restart/start/stop OpenVPN service (optionally a single server)
manageServers() {
    local action="$1"
    local serverName="$2"

    if [[ -n "$serverName" ]]; then
        local file="$serverConfigPath/$serverName.conf"
        if [[ ! -f "$file" ]]; then
            echo "Server config not found: $file"
            exit 1
        fi
        echo "[${action^}ing] $serverName"
        systemctl "$action" "openvpn-server@$serverName"
    else
        echo "${action^}ing all OpenVPN servers..."
        for file in "$serverConfigPath"/*.conf; do
            if [[ -f "$file" ]]; then
                filename="$(basename "$file" .conf)"
                echo "[${action^}ing] $filename"
                systemctl "$action" "openvpn-server@$filename"
            fi
        done
    fi
}

# Edit server config file
editServer() {
    local serverName="$1"
    if [[ -z "$serverName" ]]; then
        echo "No server name provided!"
        exit 1
    fi
    local file="$serverConfigPath/$serverName.conf"
    if [[ ! -f "$file" ]]; then
        echo "Server config not found: $file"
        exit 1
    fi
    ${EDITOR:-vi} "$file"
}

# Edit client CCD (per-client config) file
editProfileCcd() {
    local profileName="$1"
    if [[ -z "$profileName" ]]; then
        echo "No profile name provided!"
        exit 1
    fi
    local file="$configClientPath/$profileName"
    [[ ! -f "$file" ]] && touch "$file"
    ${EDITOR:-vi} "$file"
}

# View client CCD (per-client config) file
viewProfileCcd() {
    local profileName="$1"
    if [[ -z "$profileName" ]]; then
        echo "No profile name provided!"
        exit 1
    fi
    local file="$configClientPath/$profileName"
    if [[ ! -f "$file" ]]; then
        echo "No client config file found for '$profileName' ($file)"
    else
        cat "$file"
    fi
}

# Show profile certificate info
showProfileInfo() {
    local profileName="$1"
    if [[ -z "$profileName" ]]; then
        echo "No profile name provided!"
        exit 1
    fi
    local certFile="$issuedPath/$profileName.crt"
    if [[ ! -f "$certFile" ]]; then
        echo "Certificate not found for profile '$profileName' ($certFile)"
        exit 1
    fi
    openssl x509 -in "$certFile" -noout -subject -issuer -dates
}

# Command handling
case "$1" in
    profile)
        case "$2" in
            add)     addProfile "$3" "$4" ;;
            remove)  removeProfile "$3" ;;
            copy)    copyProfiles "$3" ;;
            check)   checkCertificates "$3" ;;
            list)    listClients ;;
            configs) listConfigs ;;
            log)     showLog "$3" ;;
            info)    showProfileInfo "$3" ;;
            edit)    editProfileCcd "$3" ;;
            config)
                case "$3" in
                    view) viewProfileCcd "$4" ;;
                    edit) editProfileCcd "$4" ;;
                    *)    usage ;;
                esac
                ;;
            *) usage ;;
        esac
        ;;
    server)
        case "$2" in
            list)    listServers ;;
            status)  checkServerStatus ;;
            start)   manageServers start "$3" ;;
            stop)    manageServers stop "$3" ;;
            restart) manageServers restart "$3" ;;
            edit)    editServer "$3" ;;
            info)    showInfo ;;
            *)       usage ;;
        esac
        ;;
    update) checkAndUpdateScript ;;
    *) usage ;;
esac
