#!/usr/bin/env bash
# IT-Kajigger installer: sets up a Linux host to run the IT-Kajigger server with Docker Compose.
#
#   curl -fsSLO https://github.com/Slopapalooza/it-kajigger/releases/latest/download/install.sh
#   less install.sh                 # it runs as root: read it first
#   sudo bash install.sh            # asks for what it cannot guess
#   sudo bash install.sh --help     # the options, for an install without questions
#
# It installs Docker Engine and Compose from Docker's repository when they are missing, checks the release's
# signature, writes the deployment folder (/opt/itkj) with a .env holding new secrets, opens the firewall when asked,
# and starts the server. Running it again on an installed server keeps every setting and never touches the data.
#
# Supported: Ubuntu 22.04, 24.04, 26.04; Debian 12, 13; RHEL, Rocky Linux, and AlmaLinux 9 and 10; Fedora. x86-64.
# The reasons behind each step: docs/plans/install-script.md. Part of IT-Kajigger, AGPL-3.0.

set -Eeuo pipefail
umask 022

# ---------------------------------------------------------------------------------------------------------------------
# Settings

REPO=Slopapalooza/it-kajigger
# The release signing key (Ed25519, base64). Release builds carry the same key; it checks release.json.sig.
RELEASE_KEY=MB0blZy0nLXn/PFRPD555hQijTJdXUTFr4SQhY6JSXM=
# Fingerprints of Docker's repository signing keys, checked before the key is trusted.
readonly DOCKER_APT_FPR=9DC858229FC7DD38854AE2D88D81803C0EBFCD88
readonly DOCKER_RPM_FPR=060A61C51B558A7F742B77AAC52FEB6B621E9F35
readonly PROJECT=it-kajigger # the Compose project name, fixed in docker-compose.yml
readonly MIN_COMPOSE=2.20.0
readonly LOG=/var/log/itkj-install.log

DIR=""
HOST_ARG=""
HTTPS_MODE=""
VERSION=""
FIREWALL=""     # yes, no, or empty: ask (yes without questions)
REMOTE_PORTS="" # yes, no, or empty: ask (no without questions)
MASTER_KEY_FILE=""
ASSUME_YES=0

INTERACTIVE=0
TMP=""
CHANGES=()
OPEN_PORTS=()
FW=""
OS_ID="" OS_VER="" OS_MAJOR="" OS_NAME="" OS_CODENAME="" PKG="" DOCKER_DIR="" TESTED=0
HOST="" URL_SCHEME="" URL_PORT="" IS_IP=0 SINGLE_LABEL=0
HTTP_PORT="" HTTPS_PORT="" PUBLIC_URL=""
EXISTING=0 TAG="" IMAGE_LINE="" UPDATER_LINE="" GENERATED_KEY=0

# ---------------------------------------------------------------------------------------------------------------------
# Output

if [[ -t 1 ]]; then
	BOLD=$'\033[1m' YELLOW=$'\033[33m' RED=$'\033[31m' RESET=$'\033[0m'
else
	BOLD="" YELLOW="" RED="" RESET=""
fi

LOG_READY=0
log() {
	if ((LOG_READY)); then { printf '%s %s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$*" >>"$LOG"; } 2>/dev/null || true; fi
}

step() {
	printf '\n%s==> %s%s\n' "$BOLD" "$1" "$RESET"
	log "== $1"
}

info() {
	local l
	for l in "$@"; do printf '    %s\n' "$l"; done
	log "$*"
}

warn() {
	printf '%s    ! %s%s\n' "$YELLOW" "$1" "$RESET"
	log "WARNING: $*"
	shift
	local l
	for l in "$@"; do printf '      %s\n' "$l"; done
}

die() {
	printf '\n%sError: %s%s\n' "$RED" "$1" "$RESET" >&2
	log "ERROR: $*"
	shift
	local l
	for l in "$@"; do printf '  %s\n' "$l" >&2; done
	exit 1
}

# run DESCRIPTION COMMAND...: runs the command with its output in the log, and stops with the log's last lines if it
# fails. Never pass a secret as an argument: the command line is logged.
run() {
	local desc=$1
	shift
	log "\$ $*"
	if ! "$@" </dev/null >>"$LOG" 2>&1; then
		printf '%s    Last lines of %s:%s\n' "$YELLOW" "$LOG" "$RESET" >&2
		tail -n 25 "$LOG" | sed 's/^/      /' >&2 || true
		die "$desc failed." "The whole output is in $LOG."
	fi
}

# contains TEXT PATTERN: grep on a captured string. Piping a command into "grep -q" can fail under pipefail when
# grep stops reading early, so commands are captured first.
contains() { grep -qE -- "$2" <<<"$1"; }

ask() { # ask PROMPT [DEFAULT]: the answer is in REPLY
	local prompt=$1 def=${2-}
	if [[ -n $def ]]; then
		printf '%s [%s]: ' "$prompt" "$def" >/dev/tty
	else
		printf '%s: ' "$prompt" >/dev/tty
	fi
	IFS= read -r REPLY </dev/tty || REPLY=""
	REPLY=${REPLY#"${REPLY%%[![:space:]]*}"}
	REPLY=${REPLY%"${REPLY##*[![:space:]]}"}
	if [[ -z $REPLY ]]; then REPLY=$def; fi
}

ask_yn() { # ask_yn PROMPT y|n: succeeds for yes
	local prompt=$1 def=$2 hint="y/N"
	if [[ $def == y ]]; then hint="Y/n"; fi
	while :; do
		printf '%s [%s]: ' "$prompt" "$hint" >/dev/tty
		IFS= read -r REPLY </dev/tty || REPLY=""
		case ${REPLY,,} in
		"") if [[ $def == y ]]; then return 0; else return 1; fi ;;
		y | yes) return 0 ;;
		n | no) return 1 ;;
		esac
	done
}

usage() {
	cat <<'EOF'
Installs the IT-Kajigger server on this Linux host with Docker Compose.

Usage: sudo bash install.sh [options]

Without options it asks for what it needs. Every answer has an option, so an install can run without questions:

  sudo bash install.sh --yes --host rmm.example.com --https builtin

Options:
  --host NAME|URL         The host name (or URL) technicians and agents use, such as rmm.example.com.
  --https builtin|proxy|http
                          builtin: IT-Kajigger gets its own Let's Encrypt certificate (ports 80 and 443).
                          proxy:   a reverse proxy in front of it handles HTTPS; the server listens on 8080.
                          http:    plain http on port 8080 for now: a test server, or no host name yet.
                          Default: builtin for a host name, http for an IP address.
  --dir DIR               The deployment folder. Default: /opt/itkj
  --version X.Y.Z         The release to install. Default: the latest.
  --firewall yes|no       Allow the server's ports in ufw or firewalld when one is active. Default: yes.
  --remote-ports          Also allow the ITKJ Remote rendezvous and relay ports (21115-21117/tcp, 21116/udp), for
                          when those servers run on this host too (remote/server/README.md).
  --master-key-file FILE  Use this master key instead of a new one (the 64 hex digits, or the whole .env line): for a
                          new server that is to restore a lost server's backups.
  -y, --yes               Ask nothing. Needs --host on a new install.
  --repo OWNER/NAME       Install from a fork's releases (with --release-key).
  --release-key BASE64    The fork's release public key.
  -h, --help              Show this help.

Running it again on an installed server keeps every setting in .env and never touches the data. Updates come from
Administration > Server updates. The output of each step goes to /var/log/itkj-install.log.
EOF
}

# ---------------------------------------------------------------------------------------------------------------------
# Small helpers

need_value() {
	if [[ $# -lt 2 || -z $2 || $2 == --* ]]; then die "$1 needs a value." "Run with --help to see the options."; fi
}

parse_args() {
	while (($#)); do
		case $1 in
		--*=*)
			set -- "${1%%=*}" "${1#*=}" "${@:2}"
			continue
			;;
		--host)
			need_value "$@"
			HOST_ARG=$2
			shift 2
			;;
		--https)
			need_value "$@"
			HTTPS_MODE=${2,,}
			shift 2
			;;
		--dir)
			need_value "$@"
			DIR=$2
			shift 2
			;;
		--version)
			need_value "$@"
			VERSION=${2#v}
			shift 2
			;;
		--firewall)
			need_value "$@"
			FIREWALL=${2,,}
			shift 2
			;;
		--remote-ports)
			REMOTE_PORTS=yes
			shift
			;;
		--master-key-file)
			need_value "$@"
			MASTER_KEY_FILE=$2
			shift 2
			;;
		--repo)
			need_value "$@"
			REPO=$2
			shift 2
			;;
		--release-key)
			need_value "$@"
			RELEASE_KEY=$2
			shift 2
			;;
		-y | --yes)
			ASSUME_YES=1
			shift
			;;
		-h | --help)
			usage
			exit 0
			;;
		*) die "Unknown option: $1" "Run with --help to see the options." ;;
		esac
	done
	case $HTTPS_MODE in "" | builtin | proxy | http) ;; *) die "--https must be builtin, proxy, or http." ;; esac
	case $FIREWALL in "" | yes | no) ;; *) die "--firewall must be yes or no." ;; esac
	if [[ -n $VERSION && ! $VERSION =~ ^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.]+)?$ ]]; then
		die "--version must look like 0.1.22."
	fi
	if [[ ! $REPO =~ ^[A-Za-z0-9-]+/[A-Za-z0-9._-]+$ ]]; then die "--repo must look like owner/name."; fi
	if [[ ! $RELEASE_KEY =~ ^[A-Za-z0-9+/]{43}=$ ]]; then die "--release-key must be a base64 Ed25519 public key."; fi
	if [[ -n $MASTER_KEY_FILE && ! -r $MASTER_KEY_FILE ]]; then die "Cannot read $MASTER_KEY_FILE."; fi
}

version_ge() { [[ $(printf '%s\n%s\n' "$2" "$1" | sort -V | head -n1) == "$2" ]]; }

os_field() { sed -n "s/^$1=//p" /etc/os-release | tr -d "\"'" | head -n1 || true; }

# env_get FILE KEY: the value of KEY in a .env file (the last KEY= line), without surrounding quotes.
env_get() {
	sed -n "s/^$2=//p" "$1" | tail -n1 | sed -e 's/^"\(.*\)"$/\1/' -e "s/^'\(.*\)'$/\1/"
}

# env_set FILE KEY VALUE: replaces the first "KEY=" or "# KEY=" line with KEY=VALUE, or appends it. The value goes to
# awk through its environment, not its command line, so a secret never shows in the process list.
env_set() {
	local f=$1
	K=$2 V=$3 awk '
		BEGIN { k = ENVIRON["K"]; v = ENVIRON["V"]; done = 0 }
		!done && ($0 ~ ("^" k "=") || $0 ~ ("^#[[:space:]]*" k "=")) { print k "=" v; done = 1; next }
		{ print }
		END { if (!done) print k "=" v }
	' "$f" >"$f.tmp"
	mv -f "$f.tmp" "$f"
}

download() { # download URL DEST [WHAT IT MEANS WHEN THE FILE IS NOT THERE]
	local code
	log "GET $1"
	code=$(curl -sSL --proto '=https' --tlsv1.2 --retry 3 --retry-delay 2 --connect-timeout 15 --max-time 300 \
		-o "$2" -w '%{http_code}' "$1" 2>>"$LOG" || true)
	if [[ $code == 200 ]]; then return 0; fi
	rm -f "$2"
	if [[ $code == 404 && -n ${3-} ]]; then die "$3" "Not found: $1"; fi
	if [[ -z $code || $code == 000 ]]; then
		die "Could not download $1" "Check this host's internet access (and proxy settings), then run the script again."
	fi
	die "Could not download $1 (HTTP $code)." "Try again later."
}

dc() { (cd "$DIR" && docker compose "$@"); }

cleanup() { if [[ -n $TMP && -d $TMP ]]; then rm -rf "$TMP"; fi; }

on_error() { die "Stopped at line $1 of the script." "The output of each step is in $LOG."; }

# ---------------------------------------------------------------------------------------------------------------------
# The host

require_root() {
	if [[ $(id -u) -ne 0 ]]; then
		die "Run this script as root: sudo bash install.sh" \
			"It installs packages and Docker, writes the deployment folder (/opt/itkj), and starts the server."
	fi
}

start_log() {
	(
		umask 077
		: >>"$LOG"
	)
	chmod 600 "$LOG"
	LOG_READY=1
	log "install.sh started"
	TMP=$(mktemp -d /tmp/itkj-install.XXXXXX)
}

detect_tty() {
	if ((ASSUME_YES == 0)) && { : </dev/tty; } 2>/dev/null; then INTERACTIVE=1; fi
}

detect_os() {
	if [[ ! -r /etc/os-release ]]; then die "Cannot tell which Linux distribution this is (no /etc/os-release)."; fi
	OS_ID=$(os_field ID)
	OS_VER=$(os_field VERSION_ID)
	OS_NAME=$(os_field PRETTY_NAME)
	OS_MAJOR=${OS_VER%%.*}
	OS_CODENAME=$(os_field UBUNTU_CODENAME)
	if [[ -z $OS_CODENAME ]]; then OS_CODENAME=$(os_field VERSION_CODENAME); fi
	case $OS_ID in
	ubuntu)
		PKG=apt DOCKER_DIR=ubuntu
		case $OS_VER in 22.04 | 24.04 | 26.04) TESTED=1 ;; esac
		;;
	debian)
		PKG=apt DOCKER_DIR=debian
		case $OS_MAJOR in 12 | 13) TESTED=1 ;; esac
		;;
	rhel)
		PKG=dnf DOCKER_DIR=rhel
		case $OS_MAJOR in 9 | 10) TESTED=1 ;; esac
		;;
	rocky | almalinux | centos)
		PKG=dnf DOCKER_DIR=centos
		case $OS_MAJOR in 9 | 10) TESTED=1 ;; esac
		;;
	fedora)
		PKG=dnf DOCKER_DIR=fedora TESTED=1
		;;
	esac
}

check_host() {
	local arch mem_kb free_kb
	arch=$(uname -m)
	if [[ $arch != x86_64 ]]; then
		die "This host is $arch. IT-Kajigger's release images are built for x86-64 only."
	fi
	if [[ ! -d /run/systemd/system ]]; then
		die "This host does not run systemd, which the script uses to start Docker and keep it running."
	fi
	detect_os
	info "${OS_NAME:-$OS_ID $OS_VER}, $arch."
	if [[ -z $PKG ]]; then
		info "The script does not install Docker on this distribution; it goes on if Docker is already there."
	elif ((TESTED == 0)); then
		warn "${OS_NAME:-$OS_ID $OS_VER} is not one of the supported versions; Docker's repository may not have it." \
			"Supported: Ubuntu 22.04, 24.04, 26.04; Debian 12, 13; RHEL, Rocky Linux, AlmaLinux 9, 10; Fedora."
	fi
	mem_kb=$(awk '/^MemTotal:/ { print $2 }' /proc/meminfo)
	if ((mem_kb < 1900000)); then
		warn "This host has $((mem_kb / 1024)) MiB of memory: 2 GiB is the least for a small installation, 4 GiB or more is better."
	fi
	free_kb=$(df -Pk /var | awk 'NR == 2 { print $4 }')
	if ((free_kb < 4 * 1024 * 1024)); then
		die "Only $((free_kb / 1024)) MiB is free under /var; the images, the database, and backups need at least 4 GiB (20 GiB or more is better)."
	elif ((free_kb < 20 * 1024 * 1024)); then
		warn "$((free_kb / 1024 / 1024)) GiB is free under /var. Backups are kept on this host too: 20 GiB or more is better."
	fi
}

# ---------------------------------------------------------------------------------------------------------------------
# Questions

default_host() {
	local f
	f=$(hostname -f 2>/dev/null || true)
	if [[ $f == *.* && $f != localhost* ]]; then
		printf '%s\n' "$f"
		return 0
	fi
	# A route lookup only: nothing is sent to the documentation address 192.0.2.1.
	ip -4 route get 192.0.2.1 2>/dev/null | sed -n 's/.* src \([0-9.]*\).*/\1/p' | head -n1 || true
}

parse_host() { # sets HOST, URL_SCHEME, URL_PORT, IS_IP, SINGLE_LABEL
	local s=${1,,}
	URL_SCHEME="" URL_PORT="" IS_IP=0 SINGLE_LABEL=0
	case $s in
	https://*)
		URL_SCHEME=https
		s=${s#https://}
		;;
	http://*)
		URL_SCHEME=http
		s=${s#http://}
		;;
	*://*) die "Use an http or https URL, or a host name: $1" ;;
	esac
	s=${s%%/*}
	if [[ $s == *:* ]]; then
		URL_PORT=${s##*:}
		s=${s%:*}
		if [[ ! $URL_PORT =~ ^[0-9]{1,5}$ ]] || ((URL_PORT < 1 || URL_PORT > 65535)); then die "Not a port: $URL_PORT"; fi
	fi
	HOST=$s
	if [[ $HOST =~ ^[0-9]{1,3}(\.[0-9]{1,3}){3}$ ]]; then
		IS_IP=1
	elif [[ $HOST =~ ^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*$ ]]; then
		if [[ $HOST != *.* ]]; then SINGLE_LABEL=1; fi
	else
		die "Not a host name or IPv4 address: $1" "IPv6 addresses are not supported here; use a host name."
	fi
}

https_choice_valid() { # a public CA certifies neither IP addresses nor names without a dot
	if [[ $HTTPS_MODE == builtin ]] && ((IS_IP || SINGLE_LABEL)); then return 1; fi
	return 0
}

gather_settings() {
	local host_in=$HOST_ARG def
	if [[ -z $host_in ]]; then
		if ((INTERACTIVE == 0)); then
			die "A new install without questions needs --host." \
				"For example: sudo bash install.sh --yes --host rmm.example.com --https builtin"
		fi
		printf '\n' >/dev/tty
		ask "Host name (or URL) that technicians and agents will use" "$(default_host)"
		host_in=$REPLY
		if [[ -z $host_in ]]; then die "No host name given."; fi
	fi
	parse_host "$host_in"

	if [[ -z $HTTPS_MODE ]]; then
		def=builtin
		if ((IS_IP || SINGLE_LABEL)) || [[ $URL_SCHEME == http ]]; then def=http; fi
		if ((INTERACTIVE)); then
			cat >/dev/tty <<EOF

How will browsers and agents reach IT-Kajigger over HTTPS?
  builtin  IT-Kajigger gets its own Let's Encrypt certificate. Needs ports 80 and 443 on this host, and a DNS name.
  proxy    A reverse proxy in front of it handles HTTPS. The server listens on port 8080.
  http     Plain http on port 8080 for now: a test or lab server, or no DNS name yet. HTTPS can be added later.
EOF
			while :; do
				ask "Choice" "$def"
				HTTPS_MODE=${REPLY,,}
				case $HTTPS_MODE in
				builtin | proxy | http)
					if https_choice_valid; then break; fi
					printf '%s\n' "Let's Encrypt does not issue certificates for an IP address or a name without a dot." \
						"Choose proxy or http, or start again with a DNS name." >/dev/tty
					;;
				esac
			done
		else
			HTTPS_MODE=$def
		fi
	fi
	if ! https_choice_valid; then
		die "--https builtin needs a DNS name such as rmm.example.com: Let's Encrypt does not certify $HOST." \
			"Use --https http for a test server on an IP address, or --https proxy."
	fi

	case $HTTPS_MODE in
	builtin)
		if [[ -n $URL_PORT && $URL_PORT != 80 && $URL_PORT != 443 ]]; then
			warn "Ignoring port $URL_PORT: with its own certificate the server uses ports 80 and 443."
		fi
		HTTP_PORT=80 HTTPS_PORT=443 PUBLIC_URL="http://$HOST"
		OPEN_PORTS=(80/tcp 443/tcp)
		;;
	proxy)
		HTTP_PORT=8080 HTTPS_PORT=127.0.0.1:8443 PUBLIC_URL="https://$HOST${URL_PORT:+:$URL_PORT}"
		if [[ $URL_PORT == 443 ]]; then PUBLIC_URL="https://$HOST"; fi
		OPEN_PORTS=()
		;;
	http)
		HTTP_PORT=${URL_PORT:-8080}
		if [[ $HTTP_PORT == 443 ]]; then die "Port 443 is for HTTPS; give another port for plain http."; fi
		HTTPS_PORT=""
		PUBLIC_URL="http://$HOST:$HTTP_PORT"
		if [[ $HTTP_PORT == 80 ]]; then PUBLIC_URL="http://$HOST"; fi
		OPEN_PORTS=("$HTTP_PORT/tcp" 443/tcp)
		;;
	esac

	if [[ -z $REMOTE_PORTS ]]; then
		REMOTE_PORTS=no
		if ((INTERACTIVE)); then
			printf '\n' >/dev/tty
			if ask_yn "Will the ITKJ Remote rendezvous and relay servers also run on this host (remote control)?" n; then
				REMOTE_PORTS=yes
			fi
		fi
	fi
	if [[ $REMOTE_PORTS == yes ]]; then OPEN_PORTS+=(21115-21117/tcp 21116/udp); fi
}

ask_dir() {
	if [[ -z $DIR ]]; then
		DIR=/opt/itkj
		if ((INTERACTIVE)); then
			printf '\n' >/dev/tty
			ask "Deployment folder" /opt/itkj
			DIR=$REPLY
		fi
	fi
	if [[ $DIR != /* ]]; then die "The deployment folder must be an absolute path: $DIR"; fi
	if [[ $DIR =~ [[:space:]] ]]; then die "The deployment folder must not contain spaces: $DIR"; fi
	DIR=$(realpath -m "$DIR")
	case $DIR in
	/ | /bin | /boot | /dev | /etc | /home | /lib | /lib64 | /opt | /proc | /root | /run | /sbin | /srv | /sys | /tmp | /usr | /var)
		die "Choose a folder of its own for IT-Kajigger, such as /opt/itkj, not $DIR."
		;;
	esac
}

detect_firewall() {
	local out
	FW=""
	if command -v ufw >/dev/null 2>&1; then
		out=$(ufw status 2>/dev/null || true)
		if contains "$out" '^Status: active'; then FW=ufw; fi
	fi
	if [[ -z $FW ]] && command -v firewall-cmd >/dev/null 2>&1 && firewall-cmd --state >/dev/null 2>&1; then
		FW=firewalld
	fi
}

ask_firewall() {
	if [[ -z $FW || ${#OPEN_PORTS[@]} -eq 0 || -n $FIREWALL ]]; then return 0; fi
	FIREWALL=yes
	if ((INTERACTIVE)); then
		printf '\n' >/dev/tty
		if ! ask_yn "$FW is active. Allow ${OPEN_PORTS[*]} in it?" y; then FIREWALL=no; fi
	fi
}

confirm() {
	if ((INTERACTIVE == 0)); then return 0; fi
	local fw="leave as it is"
	if [[ $FIREWALL == yes ]]; then fw="allow ${OPEN_PORTS[*]}"; fi
	cat >/dev/tty <<EOF

Ready to install:
  Release          ${VERSION:-the latest}
  Folder           $DIR
  Server address   $PUBLIC_URL
  HTTPS            $HTTPS_MODE
EOF
	if [[ -n $FW && ${#OPEN_PORTS[@]} -gt 0 ]]; then printf '  %-16s %s\n' "$FW" "$fw" >/dev/tty; fi
	if ! ask_yn "Continue?" y; then die "Stopped; nothing was changed."; fi
}

check_dns() {
	if ((IS_IP)); then return 0; fi
	local addrs mine a found=0 ports
	addrs=$(getent ahostsv4 "$HOST" 2>/dev/null | awk '{ print $1 }' | sort -u | tr '\n' ' ' || true)
	if [[ -z ${addrs// /} ]]; then
		if [[ $HTTPS_MODE == builtin ]]; then
			warn "$HOST does not resolve yet." \
				"Create a DNS A record that points it to this server's public address. The server starts anyway," \
				"but Let's Encrypt and the agents need the name."
		else
			warn "$HOST does not resolve yet. Create a DNS A record for it before installing agents."
		fi
		return 0
	fi
	mine=$(ip -o -4 addr show 2>/dev/null | awk '{ split($4, a, "/"); print a[1] }' | tr '\n' ' ' || true)
	if [[ -z ${mine// /} ]]; then mine=$(hostname -I 2>/dev/null || true); fi
	for a in $addrs; do
		if [[ " $mine " == *" $a "* ]]; then found=1; fi
	done
	if ((found)); then
		info "$HOST resolves to this host (${addrs% })."
	else
		ports="the server's ports"
		if ((${#OPEN_PORTS[@]})); then ports="ports ${OPEN_PORTS[*]}"; fi
		if [[ $HTTPS_MODE == proxy ]]; then ports="the proxy's ports"; fi
		info "$HOST resolves to ${addrs% }, which is not an address of this host." \
			"That is fine behind NAT or a load balancer that forwards $ports here."
	fi
}

# ---------------------------------------------------------------------------------------------------------------------
# Packages and Docker

pkg_installed() {
	local out
	case $PKG in
	apt)
		out=$(dpkg-query -W -f='${Status}' "$1" 2>/dev/null || true)
		contains "$out" 'ok installed'
		;;
	dnf) rpm -q "$1" >/dev/null 2>&1 ;;
	*) return 1 ;;
	esac
}

apt_get() { env DEBIAN_FRONTEND=noninteractive apt-get -o DPkg::Lock::Timeout=300 -y "$@"; }

install_packages() { # install_packages DESCRIPTION PACKAGE...
	local desc=$1
	shift
	case $PKG in
	apt)
		run "Updating the package lists" apt_get update
		run "$desc" apt_get install --no-install-recommends "$@"
		;;
	dnf) run "$desc" dnf -y install "$@" ;;
	*) die "$desc: the script does not know this distribution's package manager." "Install $* by hand and run it again." ;;
	esac
}

docker_present() { command -v docker >/dev/null 2>&1; }

install_prerequisites() {
	local missing=() ov
	if ! command -v curl >/dev/null 2>&1; then missing+=(curl); fi
	if ! command -v openssl >/dev/null 2>&1; then missing+=(openssl); fi
	if [[ ! -s /etc/ssl/certs/ca-certificates.crt && ! -s /etc/pki/tls/certs/ca-bundle.crt ]]; then
		missing+=(ca-certificates)
	fi
	if ! docker_present && ! command -v gpg >/dev/null 2>&1; then
		if [[ $PKG == dnf ]]; then missing+=(gnupg2); else missing+=(gpg); fi
	fi
	if ((${#missing[@]})); then
		install_packages "Installing ${missing[*]}" "${missing[@]}"
		CHANGES+=("installed ${missing[*]}")
		info "Installed ${missing[*]}."
	else
		info "curl, OpenSSL, and CA certificates are present."
	fi
	ov=$(openssl version 2>/dev/null || true)
	ov=$(awk '{ print $2 }' <<<"$ov")
	if ! version_ge "${ov:-0}" 3.0.0; then
		die "OpenSSL ${ov:-(none)} is too old to check the release signature; the script needs OpenSSL 3."
	fi
}

fetch_docker_key() { # fetch_docker_key DEST FINGERPRINT
	local keys fpr
	download "https://download.docker.com/linux/$DOCKER_DIR/gpg" "$1"
	if [[ ! -d $TMP/gnupg ]]; then mkdir -m 700 "$TMP/gnupg"; fi
	keys=$(GNUPGHOME="$TMP/gnupg" gpg --batch --show-keys --with-colons "$1" 2>>"$LOG" || true)
	fpr=$(awk -F: '$1 == "fpr" { print $10; exit }' <<<"$keys")
	if [[ $fpr != "$2" ]]; then
		die "Docker's repository key has the fingerprint ${fpr:-(none)}, not the expected $2." \
			"Docker was not installed. A proxy that changes HTTPS traffic can cause this."
	fi
}

conflicting_packages() {
	local p
	case $PKG in
	apt)
		for p in docker.io docker-compose docker-compose-v2 podman-docker containerd runc; do
			if pkg_installed "$p"; then printf '%s ' "$p"; fi
		done
		;;
	dnf)
		for p in docker docker-client docker-common docker-engine moby-engine podman-docker; do
			if pkg_installed "$p"; then printf '%s ' "$p"; fi
		done
		;;
	esac
}

install_docker_apt() {
	if grep -rqs 'download.docker.com' /etc/apt/sources.list /etc/apt/sources.list.d/; then
		info "Docker's apt repository is already configured."
	else
		if [[ -z $OS_CODENAME ]]; then die "Cannot tell this release's code name (VERSION_CODENAME in /etc/os-release)."; fi
		fetch_docker_key "$TMP/docker.asc" "$DOCKER_APT_FPR"
		install -d -m 0755 /etc/apt/keyrings
		install -m 0644 "$TMP/docker.asc" /etc/apt/keyrings/docker.asc
		cat >/etc/apt/sources.list.d/docker.sources <<EOF
Types: deb
URIs: https://download.docker.com/linux/$DOCKER_DIR
Suites: $OS_CODENAME
Components: stable
Architectures: $(dpkg --print-architecture)
Signed-By: /etc/apt/keyrings/docker.asc
EOF
		info "Added Docker's apt repository (key fingerprint checked)."
	fi
	install_packages "Installing Docker" docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin
}

install_docker_dnf() {
	local rel=$OS_MAJOR
	if grep -qs 'download.docker.com' /etc/yum.repos.d/*.repo; then
		info "Docker's dnf repository is already configured."
	else
		if [[ $OS_ID == fedora ]]; then rel=$OS_VER; fi
		fetch_docker_key "$TMP/docker.gpg" "$DOCKER_RPM_FPR"
		install -D -m 0644 "$TMP/docker.gpg" /etc/pki/rpm-gpg/RPM-GPG-KEY-docker-ce
		cat >/etc/yum.repos.d/docker-ce.repo <<EOF
[docker-ce-stable]
name=Docker CE Stable - \$basearch
baseurl=https://download.docker.com/linux/$DOCKER_DIR/$rel/\$basearch/stable
enabled=1
gpgcheck=1
gpgkey=file:///etc/pki/rpm-gpg/RPM-GPG-KEY-docker-ce
EOF
		info "Added Docker's dnf repository (key fingerprint checked)."
	fi
	install_packages "Installing Docker" docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin
}

ensure_docker() {
	local out cv conflicts
	if docker_present; then
		out=$(docker --version 2>/dev/null || true)
		if contains "$out" '[Pp]odman'; then
			die "The docker command on this host is Podman (podman-docker)." \
				"IT-Kajigger's updater needs Docker Engine and its socket. Remove podman-docker, or use another host."
		fi
		if ! docker info >/dev/null 2>&1; then
			run "Starting Docker" systemctl enable --now docker
			CHANGES+=("started Docker")
		fi
	else
		if [[ -z $PKG ]]; then
			die "Docker is not installed, and the script does not install it on ${OS_NAME:-this distribution}." \
				"Install Docker Engine with the Compose v2 plugin (https://docs.docker.com/engine/install/), then run this again."
		fi
		conflicts=$(conflicting_packages)
		if [[ -n $conflicts ]]; then
			die "These packages conflict with Docker's own packages: ${conflicts% }" \
				"The script does not remove packages. Remove them (check first that nothing on this host needs them)," \
				"then run it again."
		fi
		info "Installing Docker Engine and Compose from Docker's repository (a few minutes)."
		"install_docker_$PKG"
		run "Starting Docker" systemctl enable --now docker
		CHANGES+=("installed Docker Engine and Compose")
	fi
	if ! docker info >/dev/null 2>&1; then
		die "Docker is installed but does not answer (docker info failed)." "Check: systemctl status docker"
	fi

	cv=$(docker compose version --short 2>/dev/null || true)
	cv=${cv#v}
	if [[ -z $cv ]]; then
		if pkg_installed docker-ce; then
			install_packages "Installing the Compose plugin" docker-compose-plugin
			CHANGES+=("installed the Compose plugin")
			cv=$(docker compose version --short 2>/dev/null || true)
			cv=${cv#v}
		else
			die "Docker is installed, but without the Compose v2 plugin (docker compose)." \
				"Install Compose v2 from the same source as Docker, then run this again."
		fi
	fi
	if ! version_ge "$cv" "$MIN_COMPOSE"; then
		die "Docker Compose $cv is too old; IT-Kajigger needs $MIN_COMPOSE or later." "Update Docker's packages, then run this again."
	fi
	info "Docker $(docker version --format '{{.Server.Version}}' 2>/dev/null || echo '?') with Compose $cv."
}

# ---------------------------------------------------------------------------------------------------------------------
# Existing installations

volume_exists() { docker volume inspect "${PROJECT}_$1" >/dev/null 2>&1; }

check_other_installs() {
	local dirs d
	dirs=$(docker ps -a --filter "label=com.docker.compose.project=$PROJECT" \
		--format '{{.Label "com.docker.compose.project.working_dir"}}' 2>/dev/null | sort -u || true)
	for d in $dirs; do
		if [[ $(realpath -m "$d") != "$DIR" ]]; then
			die "IT-Kajigger already runs on this host from $d." \
				"Run the script with --dir $d to check that installation. A second one on the same host would share its data."
		fi
	done
	if ((EXISTING == 0)) && volume_exists pgdata; then
		die "This host already has IT-Kajigger's database (Docker volume ${PROJECT}_pgdata), but $DIR has no .env." \
			"If it belongs to an installation whose folder was lost, put that folder's .env back first: its" \
			"POSTGRES_PASSWORD and KAJIGGER_MASTER_KEY open the data. If it is a leftover nobody needs, remove it" \
			"(this deletes the data): docker volume rm ${PROJECT}_pgdata ${PROJECT}_data ${PROJECT}_update"
	fi
}

installed_version() { # from KAJIGGER_IMAGE in .env: registry/name:1.2.3@sha256:...
	local img ref
	img=$(env_get "$DIR/.env" KAJIGGER_IMAGE)
	ref=${img%@*}
	if [[ $ref == *:* && ${ref##*:} != */* ]]; then printf '%s\n' "${ref##*:}"; fi
}

read_master_key_file() {
	local k
	k=$(grep -oE '[0-9a-fA-F]{64}' "$MASTER_KEY_FILE" | head -n1 || true)
	if [[ -z $k ]]; then die "$MASTER_KEY_FILE holds no master key (64 hex digits)."; fi
	printf '%s\n' "${k,,}"
}

review_existing() {
	local env=$DIR/.env pg mk img v hp sp
	info "Found an installation in $DIR; keeping its settings."
	if [[ -n $HOST_ARG || -n $HTTPS_MODE || -n $MASTER_KEY_FILE ]]; then
		warn "Ignoring --host, --https, and --master-key-file: $env already has these settings." \
			"To change the address or ports, edit $env and run: cd $DIR && docker compose up -d"
	fi
	img=$(env_get "$env" KAJIGGER_IMAGE)
	if [[ -z $img ]]; then
		die "$env has no KAJIGGER_IMAGE line." "The script runs release images. For a build from source, see the README."
	fi
	v=$(installed_version)
	if [[ -n $VERSION && $VERSION != "$v" ]]; then
		die "This server runs ${v:-an unknown version}; the script does not change the version of an installed server." \
			"Update from Administration > Server updates, which backs up first, or see docs/self-update.md," \
			"\"Updating by hand\"."
	fi
	VERSION=$v
	TAG=v$v

	pg=$(env_get "$env" POSTGRES_PASSWORD)
	mk=$(env_get "$env" KAJIGGER_MASTER_KEY)
	if [[ -z $pg || -z $mk ]]; then
		if volume_exists pgdata; then
			die "$env has no POSTGRES_PASSWORD or KAJIGGER_MASTER_KEY, but the database already exists." \
				"New ones would lock the server out of its own data. Put the original lines back in .env and run this again."
		fi
		(
			umask 077
			cp "$env" "$env.new"
		)
		if [[ -z $pg ]]; then env_set "$env.new" POSTGRES_PASSWORD "$(openssl rand -hex 24)"; fi
		if [[ -z $mk ]]; then
			if [[ -n $MASTER_KEY_FILE ]]; then
				env_set "$env.new" KAJIGGER_MASTER_KEY "$(read_master_key_file)"
			else
				env_set "$env.new" KAJIGGER_MASTER_KEY "$(openssl rand -hex 32)"
				GENERATED_KEY=1
			fi
		fi
		chmod 600 "$env.new"
		mv -f "$env.new" "$env"
		CHANGES+=("added the missing secrets to .env")
		info "Added the missing secrets to .env (there was no database yet)."
	elif [[ ! $mk =~ ^[0-9a-fA-F]{64}$ ]]; then
		warn "KAJIGGER_MASTER_KEY in $env is not 64 hex digits; the server does not start with it."
	fi
	if [[ $(stat -c %a "$env") != 600 ]]; then
		chmod 600 "$env"
		CHANGES+=("made .env readable by root only")
	fi

	# The ports to allow come from the settings in .env.
	hp=$(env_get "$env" KAJIGGER_PORT)
	hp=${hp:-8080}
	sp=$(env_get "$env" KAJIGGER_HTTPS_PORT)
	sp=${sp:-443}
	HTTP_PORT=$hp
	PUBLIC_URL=$(env_get "$env" KAJIGGER_PUBLIC_URL)
	OPEN_PORTS=()
	if [[ $sp == 127.0.0.1:* ]]; then
		HTTPS_MODE=proxy
	else
		HTTPS_MODE=existing
		if [[ $hp != 127.0.0.1:* ]]; then OPEN_PORTS+=("${hp##*:}/tcp"); fi
		OPEN_PORTS+=("${sp##*:}/tcp")
	fi
	if [[ $REMOTE_PORTS == yes ]]; then OPEN_PORTS+=(21115-21117/tcp 21116/udp); fi
}

# ---------------------------------------------------------------------------------------------------------------------
# The release

resolve_release() {
	local url
	if [[ -z $VERSION ]]; then
		log "GET https://github.com/$REPO/releases/latest"
		url=$(curl -fsSIL --proto '=https' --tlsv1.2 --retry 3 --connect-timeout 15 --max-time 60 -o /dev/null \
			-w '%{url_effective}' "https://github.com/$REPO/releases/latest" 2>>"$LOG" || true)
		if [[ -z $url ]]; then
			die "Could not reach github.com to find the latest release." "Check this host's internet access, then run the script again."
		fi
		if [[ $url != */releases/tag/v* ]]; then die "Could not find the latest release of $REPO."; fi
		VERSION=${url##*/releases/tag/v}
		if [[ ! $VERSION =~ ^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.]+)?$ ]]; then die "Unexpected release name: v$VERSION"; fi
	fi
	TAG=v$VERSION
}

json_str() { # json_str KEY FILE: a string value from a flat JSON object
	sed -n 's/.*"'"$1"'"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' "$2" | head -n1 || true
}

verify_release() {
	local base="https://github.com/$REPO/releases/download/$TAG" owner image updater
	local m_version m_image m_digest m_updater m_udigest
	download "$base/release.json" "$TMP/release.json" "There is no release $VERSION of $REPO with a signed release.json."
	download "$base/release.json.sig" "$TMP/release.json.sig" "Release $VERSION has no signature (release.json.sig)."
	printf -- '-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEA%s\n-----END PUBLIC KEY-----\n' "$RELEASE_KEY" >"$TMP/release-key.pem"
	# The signature is base64 of the 64 raw bytes. OpenSSL 3 verifies Ed25519 over the file as it is (-rawin).
	if ! tr -d ' \r\n' <"$TMP/release.json.sig" | openssl base64 -d -A -out "$TMP/release.sig" 2>>"$LOG" ||
		[[ $(wc -c <"$TMP/release.sig") -ne 64 ]]; then
		die "The signature file of release $VERSION is damaged." "IT-Kajigger was not installed."
	fi
	if ! openssl pkeyutl -verify -pubin -inkey "$TMP/release-key.pem" -rawin -in "$TMP/release.json" \
		-sigfile "$TMP/release.sig" >>"$LOG" 2>&1; then
		die "The signature of release $VERSION does not verify: its release.json is not what the project signed." \
			"IT-Kajigger was not installed. Try again later, and report it if it persists."
	fi
	owner=${REPO%%/*}
	image="ghcr.io/${owner,,}/${REPO##*/}"
	updater="$image-updater"
	m_version=$(json_str version "$TMP/release.json")
	m_image=$(json_str image "$TMP/release.json")
	m_digest=$(json_str digest "$TMP/release.json")
	m_updater=$(json_str updater_image "$TMP/release.json")
	m_udigest=$(json_str updater_digest "$TMP/release.json")
	if [[ $m_version != "$VERSION" ]]; then
		die "Release $VERSION carries the manifest of version ${m_version:-(none)}." "IT-Kajigger was not installed."
	fi
	if [[ $m_image != "$image" || $m_updater != "$updater" ]]; then
		die "Release $VERSION names unexpected images ($m_image, $m_updater)." "IT-Kajigger was not installed."
	fi
	if [[ ! $m_digest =~ ^sha256:[0-9a-f]{64}$ || ! $m_udigest =~ ^sha256:[0-9a-f]{64}$ ]]; then
		die "Release $VERSION has malformed image digests." "IT-Kajigger was not installed."
	fi
	IMAGE_LINE="$m_image:$VERSION@$m_digest"
	UPDATER_LINE="$m_updater:$VERSION@$m_udigest"
	info "Release $VERSION: signature verified; images pinned by digest."
}

fetch_deploy_files() {
	local raw="https://raw.githubusercontent.com/$REPO/$TAG/deploy"
	download "$raw/docker-compose.yml" "$TMP/docker-compose.yml"
	if ! grep -q '^services:' "$TMP/docker-compose.yml" || ! grep -q 'KAJIGGER_IMAGE' "$TMP/docker-compose.yml"; then
		die "The docker-compose.yml of release $VERSION does not look right." "IT-Kajigger was not installed."
	fi
	if ((EXISTING == 0)); then
		download "$raw/.env.example" "$TMP/env.example"
		if ! grep -q 'KAJIGGER_MASTER_KEY' "$TMP/env.example"; then
			die "The .env.example of release $VERSION does not look right." "IT-Kajigger was not installed."
		fi
	fi
}

# ---------------------------------------------------------------------------------------------------------------------
# The deployment folder

check_ports_free() {
	local spec p line proc running
	if ! command -v ss >/dev/null 2>&1; then return 0; fi
	running=$(docker ps -q --filter "label=com.docker.compose.project=$PROJECT" 2>/dev/null || true)
	if [[ -n $running ]]; then return 0; fi
	for spec in "$HTTP_PORT" "${HTTPS_PORT:-443}"; do
		p=${spec##*:}
		line=$(ss -Hltnp "sport = :$p" 2>/dev/null || true)
		line=${line%%$'\n'*}
		if [[ -n $line ]]; then
			proc=$(sed -n 's/.*users:(("\([^"]*\)".*/\1/p' <<<"$line")
			if [[ $HTTPS_MODE == builtin ]]; then
				die "Port $p is already in use${proc:+ by $proc}." \
					"With its own certificate the server needs ports 80 and 443. If a web server or reverse proxy" \
					"already uses them, run the script with --https proxy and point the proxy at port 8080."
			fi
			die "Port $p is already in use${proc:+ by $proc}." "Free it, or give another port in the URL (--host http://NAME:PORT)."
		fi
	done
}

write_files() {
	local env="$TMP/env" key
	if [[ ! -d $DIR ]]; then
		install -d -m 0750 "$DIR"
		CHANGES+=("created $DIR")
	fi
	if [[ ! -e $DIR/docker-compose.yml ]]; then
		install -m 0644 "$TMP/docker-compose.yml" "$DIR/docker-compose.yml"
		CHANGES+=("wrote docker-compose.yml")
	fi
	if ((EXISTING)); then
		info "Kept $DIR/.env and docker-compose.yml as they are."
		return 0
	fi

	{
		printf '# Written by install.sh on %s for IT-Kajigger %s. Settings and secrets: keep it readable by root only.\n' \
			"$(date -u +%Y-%m-%d)" "$VERSION"
		cat "$TMP/env.example"
	} >"$env"
	chmod 600 "$env"
	env_set "$env" KAJIGGER_IMAGE "$IMAGE_LINE"
	env_set "$env" KAJIGGER_UPDATER_IMAGE "$UPDATER_LINE"
	env_set "$env" COMPOSE_PROFILES updater
	env_set "$env" POSTGRES_PASSWORD "$(openssl rand -hex 24)"
	if [[ -n $MASTER_KEY_FILE ]]; then
		key=$(read_master_key_file)
	else
		key=$(openssl rand -hex 32)
		GENERATED_KEY=1
	fi
	env_set "$env" KAJIGGER_MASTER_KEY "$key"
	key=""
	env_set "$env" KAJIGGER_PUBLIC_URL "$PUBLIC_URL"
	env_set "$env" KAJIGGER_PORT "$HTTP_PORT"
	if [[ -n $HTTPS_PORT ]]; then env_set "$env" KAJIGGER_HTTPS_PORT "$HTTPS_PORT"; fi
	(
		umask 077
		cp "$env" "$DIR/.env.new"
	)
	chmod 600 "$DIR/.env.new"
	mv -f "$DIR/.env.new" "$DIR/.env"
	CHANGES+=("wrote .env with new secrets")
	info "Wrote $DIR/.env (readable by root only) with a new database password and master key."
}

apply_firewall() {
	local p out added=()
	if [[ -z $FW || $FIREWALL != yes || ${#OPEN_PORTS[@]} -eq 0 ]]; then return 0; fi
	case $FW in
	ufw)
		for p in "${OPEN_PORTS[@]}"; do
			out=$(ufw status 2>/dev/null | awk '{ print $1 }' || true)
			if ! grep -qxF -- "${p/-/:}" <<<"$out"; then
				run "Allowing $p in ufw" ufw allow "${p/-/:}" comment IT-Kajigger
				added+=("$p")
			fi
		done
		;;
	firewalld)
		for p in "${OPEN_PORTS[@]}"; do
			if ! firewall-cmd --permanent --query-port="$p" >/dev/null 2>&1; then
				run "Allowing $p in firewalld" firewall-cmd --permanent --add-port="$p"
				added+=("$p")
			fi
		done
		if ((${#added[@]})); then run "Reloading firewalld" firewall-cmd --reload; fi
		;;
	esac
	if ((${#added[@]})); then
		CHANGES+=("allowed ${added[*]} in $FW")
		info "Allowed ${added[*]} in $FW."
	else
		info "$FW already allows ${OPEN_PORTS[*]}."
	fi
}

handle_selinux() {
	local mode="" opts override=$DIR/docker-compose.override.yml
	if command -v getenforce >/dev/null 2>&1; then mode=$(getenforce 2>/dev/null || true); fi
	if [[ -n $mode ]]; then info "SELinux: $mode (the script does not change it)."; fi
	opts=$(docker info --format '{{json .SecurityOptions}}' 2>/dev/null || true)
	if ! contains "$opts" selinux; then return 0; fi
	if [[ ! -e $override ]]; then
		cat >"$override" <<'EOF'
# Written by install.sh: Docker runs with SELinux labels on here, and the updater needs the Docker socket and the
# deployment folder (docs/self-update.md). It is the only container that uses files of the host.
services:
  updater:
    security_opt:
      - label=disable
EOF
		chmod 644 "$override"
		CHANGES+=("wrote docker-compose.override.yml for SELinux")
		info "Docker uses SELinux labels: wrote docker-compose.override.yml so the updater can reach the Docker socket."
	elif ! grep -q 'label=disable' "$override"; then
		warn "Docker uses SELinux labels, and $override does not turn them off for the updater." \
			"The updater needs the Docker socket and this folder: add security_opt: [label=disable] to its service."
	fi
}

# ---------------------------------------------------------------------------------------------------------------------
# Starting

container_ids() { dc ps -a -q 2>/dev/null | sort | tr '\n' ' ' || true; }

health_url() {
	local hp ip=127.0.0.1
	hp=$(env_get "$DIR/.env" KAJIGGER_PORT)
	hp=${hp:-8080}
	if [[ $hp == *:* ]]; then
		ip=${hp%:*}
		hp=${hp##*:}
	fi
	if [[ $ip == 0.0.0.0 || -z $ip ]]; then ip=127.0.0.1; fi
	printf 'http://%s:%s/healthz\n' "$ip" "$hp"
}

start_stack() {
	local before after url i
	before=$(container_ids)
	if ((EXISTING == 0)); then
		info "Downloading the images (several hundred MB; a few minutes)."
		run "Downloading the images" dc pull --quiet
	fi
	run "Starting IT-Kajigger" dc up -d
	after=$(container_ids)
	if [[ $before != "$after" ]]; then CHANGES+=("started or recreated containers"); fi

	url=$(health_url)
	if ((EXISTING)); then
		info "Checking that the server answers."
	else
		info "Waiting for the server to answer (the first start sets up the database)."
	fi
	for ((i = 0; i < 120; i++)); do
		if curl -fsS --max-time 3 -o /dev/null "$url" 2>/dev/null; then
			info "The server answers on $url."
			return 0
		fi
		sleep 2
	done
	{
		dc ps -a
		dc logs --no-color --tail 60 kajigger
	} >>"$LOG" 2>&1 || true
	die "The server did not answer on $url within 4 minutes." \
		"Its state and last log lines are in $LOG. To see them again:" \
		"  cd $DIR && docker compose ps && docker compose logs --tail 60 kajigger"
}

check_public_url() {
	if [[ $HTTPS_MODE == proxy || -z $PUBLIC_URL ]]; then return 0; fi
	if curl -fsS --max-time 5 -o /dev/null "$PUBLIC_URL/healthz" 2>/dev/null; then
		info "$PUBLIC_URL answers from this host."
	else
		warn "$PUBLIC_URL does not answer from this host." \
			"Hosts behind NAT often cannot reach their own public address, so try it from another computer." \
			"If it fails there too, check the DNS record and any firewall in front of this host."
	fi
}

# ---------------------------------------------------------------------------------------------------------------------
# The end

show_master_key() {
	local key
	printf '\n%s==> The master key%s\n\n' "$BOLD" "$RESET"
	if [[ -t 1 ]]; then
		key=$(env_get "$DIR/.env" KAJIGGER_MASTER_KEY)
		printf '    %s\n\n' "$key"
		key=""
	else
		printf '    Not printed: this output is not a terminal and may be kept in a log. Show it with:\n'
		printf '    sudo grep ^KAJIGGER_MASTER_KEY= %s/.env\n\n' "$DIR"
	fi
	cat <<EOF
    No backup can be read without this key, and stored passwords, two-factor secrets, and integration tokens
    are lost without it. Store it now somewhere other than this server, such as a password manager.
    It is the KAJIGGER_MASTER_KEY line in $DIR/.env.
EOF
	if ((INTERACTIVE)) && [[ -t 1 ]]; then
		printf '\n' >/dev/tty
		ask "Press Enter when it is stored"
	fi
}

summary() {
	local n=1 c
	if ((EXISTING)); then
		step "IT-Kajigger $VERSION is running"
		if ((${#CHANGES[@]} == 0)); then
			info "Nothing needed changing."
		else
			for c in "${CHANGES[@]}"; do info "Changed: $c."; done
		fi
		info "" "Address:   $PUBLIC_URL" "Settings:  $DIR/.env (readable by root only)" "Log:       $LOG" "" \
			"Updates:   Administration > Server updates installs new releases, after a backup."
		if ((GENERATED_KEY)); then show_master_key; fi
		return 0
	fi

	step "IT-Kajigger $VERSION is installed and running"
	info "Address:   $PUBLIC_URL" \
		"Settings:  $DIR/.env (readable by root only), next to docker-compose.yml" \
		"Log:       $LOG"
	printf '\n    Next:\n'
	printf '    %d. Open %s now and create the first administrator. Until someone does, anyone who\n' "$n" "$PUBLIC_URL"
	printf '       reaches that page can.\n'
	n=$((n + 1))
	case $HTTPS_MODE in
	builtin)
		printf "    %d. Administration > HTTPS: enter %s and an email address for Let's Encrypt, run Check setup\n" "$n" "$HOST"
		printf '       (it tests ports 80 and 443 from the outside), then Test run and Get certificate, and switch to\n'
		printf '       https from the link it shows. Until then the server answers https with a temporary certificate.\n'
		n=$((n + 1))
		;;
	proxy)
		printf '    %d. Point the reverse proxy at http://<this host>:8080. It must allow WebSocket upgrades on\n' "$n"
		printf '       /agent/v1/ws, and pass /remote/v1/ to the server for remote access (README, "Install").\n'
		n=$((n + 1))
		;;
	http)
		printf '    %d. This is plain http. For production, give the server a DNS name and get a certificate in\n' "$n"
		printf '       Administration > HTTPS (docs/https.md).\n'
		n=$((n + 1))
		;;
	esac
	printf '    %d. Updates: Administration > Server updates installs new releases with one click, after a backup.\n' "$n"
	printf '       Backups run every night into %s/backups: copy them off this host (Server backups).\n' "$DIR"
	if ((${#OPEN_PORTS[@]})); then
		printf "\n    Ports to open in any firewall in front of this host (a cloud provider's, a router): %s\n" "${OPEN_PORTS[*]}"
		if [[ -n $FW ]]; then
			printf '    Docker publishes its ports past %s, so the rules there do not decide this on their own.\n' "$FW"
		fi
	fi
	if [[ -n $MASTER_KEY_FILE ]]; then
		printf "\n    The master key from %s is in .env: the first-run page can restore that server's backups.\n" "$MASTER_KEY_FILE"
	fi
	if ((GENERATED_KEY)); then show_master_key; fi
}

main() {
	parse_args "$@"
	require_root
	start_log
	trap cleanup EXIT
	trap 'on_error $LINENO' ERR
	detect_tty

	step "Checking this host"
	check_host
	ask_dir
	if [[ -f $DIR/.env ]]; then EXISTING=1; fi
	detect_firewall

	if ((EXISTING == 0)); then
		gather_settings
		check_dns
		ask_firewall
		confirm
	fi

	step "Prerequisites"
	install_prerequisites

	# A new install checks the release before it installs Docker, so a bad release changes as little as possible.
	if ((EXISTING == 0)); then
		step "Release"
		resolve_release
		verify_release
		fetch_deploy_files
	fi

	step "Docker"
	ensure_docker
	check_other_installs

	if ((EXISTING)); then
		step "Existing installation"
		review_existing
		ask_firewall
		if [[ ! -e $DIR/docker-compose.yml ]]; then fetch_deploy_files; fi
	else
		check_ports_free
	fi

	step "Deployment folder"
	write_files
	apply_firewall
	handle_selinux

	step "Starting IT-Kajigger"
	start_stack
	check_public_url
	summary
}

# Everything runs from here, so a download cut short runs nothing.
main "$@"
