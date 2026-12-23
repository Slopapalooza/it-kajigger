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
# The release signing key (Ed25519, base64), the same as deploy/release-public-key.txt: the release workflow stops
# when they differ. It checks release.json.sig.
RELEASE_KEY=MB0blZy0nLXn/PFRPD555hQijTJdXUTFr4SQhY6JSXM=
# Fingerprints of Docker's repository signing keys, checked before the key is trusted.
readonly DOCKER_APT_FPR=9DC858229FC7DD38854AE2D88D81803C0EBFCD88
readonly DOCKER_RPM_FPR=060A61C51B558A7F742B77AAC52FEB6B621E9F35
readonly PROJECT=it-kajigger # the Compose project name, fixed in docker-compose.yml
readonly MIN_COMPOSE=2.20.0
readonly LOG=/var/log/itkj-install.log
# NetBox, when the script installs it: the NetBox Docker project's release, the SHA-256 of its source archive, and
# the image it names, pinned by digest.
readonly NETBOX_DOCKER_VERSION=5.1.2
readonly NETBOX_DOCKER_SHA256=290bc397ef9b8cacaef47932583c5e350fbfd79ccec02654f114baf80ceccd93
readonly NETBOX_IMAGE_TAG=v4.7-5.1.2@sha256:7d19f1abc91d3819b110b387a6610614274d90bfa106ef33c9f30ec46e52bb43
readonly LE_TERMS=https://letsencrypt.org/repository/

DIR=""
HOST_ARG=""
HTTPS_MODE=""
PROXY_FROM="" # with --https proxy: local (on this host) or the proxy's address; empty: ask (local without questions)
VERSION=""
FIREWALL="" # yes, no, or empty: ask (yes without questions)
MASTER_KEY_FILE=""
ASSUME_YES=0
# The optional steps (docs/plans/install-script.md, section 11). Empty: ask; without questions, the default noted.
REMOTE=""       # yes, no (no)
NETBOX=""       # existing, install, no (no)
NETBOX_URL="" NETBOX_TOKEN_FILE=""
ADMIN=""        # yes, no (yes when --admin-email and --admin-password-file are given)
ADMIN_NAME="" ADMIN_EMAIL="" ADMIN_PASSWORD_FILE="" COMPANY="" MODE=""
LETSENCRYPT=""  # now, later (later)
LE_EMAIL="" LE_AGREED=0
HOST_UPDATES="" # yes, no (yes)
SWAP=""         # yes, no (yes when memory is short)

INTERACTIVE=0
TMP=""
CHANGES=()
OPEN_PORTS=()
DONE_LATER=() # optional steps that did not finish: shown in the summary
FW=""
OS_ID="" OS_VER="" OS_MAJOR="" OS_NAME="" OS_CODENAME="" PKG="" DOCKER_DIR="" TESTED=0
HOST="" URL_SCHEME="" URL_PORT="" IS_IP=0 SINGLE_LABEL=0 DNS_OK=0
HTTP_PORT="" HTTPS_PORT="" PUBLIC_URL=""
EXISTING=0 TAG="" IMAGE_LINE="" UPDATER_LINE="" GENERATED_KEY=0
MEM_KB=0 NEXT_N=1
# Secrets typed in or generated during the run. Kept in variables only, never in arguments of other programs.
ADMIN_PW="" NETBOX_TOKEN=""
FIRST_RUN="" SETUP_CODE="" # the server's first-run page (read_first_run)
API_BASE="" API_CODE="" SESSION=0 ADMIN_DONE=0 LE_DONE=0 LE_SAVED=0 REMOTE_DONE=0 NETBOX_DONE="" NETBOX_CONNECTED=0
NB_PASSWORD="" NB_KEY="" NB_TOKEN="" REMOTE_SUM=""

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

# opt_run DESCRIPTION COMMAND...: run for the optional steps, which must not stop the script once the server is
# installed: it warns and fails instead of stopping.
opt_run() {
	local desc=$1
	shift
	log "\$ $*"
	if ! "$@" </dev/null >>"$LOG" 2>&1; then
		warn "$desc failed. Last lines of $LOG:"
		tail -n 15 "$LOG" | sed 's/^/        /' || true
		return 1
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

ask_secret() { # ask_secret PROMPT: the answer is in REPLY, typed without echo
	printf '%s: ' "$1" >/dev/tty
	IFS= read -rs REPLY </dev/tty || REPLY=""
	printf '\n' >/dev/tty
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
  --proxy-address local|ADDRESS
                          With --https proxy: local when the proxy runs on this host (port 8080 then listens on
                          127.0.0.1 only), or the IP address the proxy connects from (only it is believed about the
                          client's address and https). Default: local.
  --dir DIR               The deployment folder. Default: /opt/itkj
  --version X.Y.Z         The release to install. Default: the latest.
  --firewall yes|no       Allow the server's ports in ufw or firewalld when one is active. Default: yes.
  --master-key-file FILE  Use this master key instead of a new one (the 64 hex digits, or the whole .env line): for a
                          new server that is to restore a lost server's backups. No administrator is created then.
  -y, --yes               Ask nothing. Needs --host on a new install.
  --repo OWNER/NAME       Install from a fork's releases (with --release-key).
  --release-key BASE64    The fork's release public key.
  -h, --help              Show this help.

Optional steps (on a new install; without questions only what the options ask for):
  --admin yes|no          Create the first administrator here, which closes the first-run page at once. The steps
                          below that change the server's settings need it.
  --admin-name NAME       Their name.
  --admin-email EMAIL     Their email address, which is also their sign-in.
  --admin-password-file FILE
                          A file whose first line is their password (12 characters or more).
  --company NAME          Your company's name.
  --mode msp|single       msp: you look after client companies (default). single: internal IT for one company.
  --letsencrypt now|later Get a Let's Encrypt certificate now and switch the server to https (with --https builtin
                          and the administrator). Default without questions: later.
  --agree-letsencrypt-terms
                          You agree to Let's Encrypt's terms (https://letsencrypt.org/repository/). Needed for now.
  --letsencrypt-email EMAIL
                          A contact address for Let's Encrypt (optional).
  --remote yes|no         Build and run the ITKJ Remote rendezvous and relay servers on this host (remote control;
                          about 12 minutes). On an installed server, yes sets them up next to it.
  --netbox existing|install|no
                          existing: connect a NetBox you run (--netbox-url and --netbox-token-file).
                          install:  install NetBox on this host, connected to IT-Kajigger.
  --netbox-url URL        The existing NetBox's address.
  --netbox-token-file FILE
                          A file holding an API token of the existing NetBox.
  --host-updates yes|no   Install this host's security updates automatically. Default: yes.
  --swap yes|no           Add a 2 GiB swap file (/swapfile) when the host has none. Asked when memory is under 4 GiB.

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
		--proxy-address)
			need_value "$@"
			PROXY_FROM=${2,,}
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
		--remote)
			need_value "$@"
			REMOTE=${2,,}
			shift 2
			;;
		--netbox)
			need_value "$@"
			NETBOX=${2,,}
			shift 2
			;;
		--netbox-url)
			need_value "$@"
			NETBOX_URL=$2
			shift 2
			;;
		--netbox-token-file)
			need_value "$@"
			NETBOX_TOKEN_FILE=$2
			shift 2
			;;
		--admin)
			need_value "$@"
			ADMIN=${2,,}
			shift 2
			;;
		--admin-name)
			need_value "$@"
			ADMIN_NAME=$2
			shift 2
			;;
		--admin-email)
			need_value "$@"
			ADMIN_EMAIL=$2
			shift 2
			;;
		--admin-password-file)
			need_value "$@"
			ADMIN_PASSWORD_FILE=$2
			shift 2
			;;
		--company)
			need_value "$@"
			COMPANY=$2
			shift 2
			;;
		--mode)
			need_value "$@"
			MODE=${2,,}
			shift 2
			;;
		--letsencrypt)
			need_value "$@"
			LETSENCRYPT=${2,,}
			shift 2
			;;
		--letsencrypt-email)
			need_value "$@"
			LE_EMAIL=$2
			shift 2
			;;
		--agree-letsencrypt-terms)
			LE_AGREED=1
			shift
			;;
		--host-updates)
			need_value "$@"
			HOST_UPDATES=${2,,}
			shift 2
			;;
		--swap)
			need_value "$@"
			SWAP=${2,,}
			shift 2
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
	if [[ -n $PROXY_FROM ]] && ! valid_proxy "$PROXY_FROM"; then
		die "--proxy-address must be local or an IP address (or range) such as 192.0.2.10."
	fi
	if [[ -n $VERSION && ! $VERSION =~ ^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.]+)?$ ]]; then
		die "--version must look like 0.1.22."
	fi
	if [[ ! $REPO =~ ^[A-Za-z0-9-]+/[A-Za-z0-9._-]+$ ]]; then die "--repo must look like owner/name."; fi
	if [[ ! $RELEASE_KEY =~ ^[A-Za-z0-9+/]{43}=$ ]]; then die "--release-key must be a base64 Ed25519 public key."; fi
	if [[ -n $MASTER_KEY_FILE && ! -r $MASTER_KEY_FILE ]]; then die "Cannot read $MASTER_KEY_FILE."; fi

	case $REMOTE in "" | yes | no) ;; *) die "--remote must be yes or no." ;; esac
	case $NETBOX in "" | existing | install | no) ;; *) die "--netbox must be existing, install, or no." ;; esac
	case $ADMIN in "" | yes | no) ;; *) die "--admin must be yes or no." ;; esac
	case $MODE in "" | msp | single) ;; *) die "--mode must be msp or single." ;; esac
	case $LETSENCRYPT in "" | now | later) ;; *) die "--letsencrypt must be now or later." ;; esac
	case $HOST_UPDATES in "" | yes | no) ;; *) die "--host-updates must be yes or no." ;; esac
	case $SWAP in "" | yes | no) ;; *) die "--swap must be yes or no." ;; esac
	if [[ -n $ADMIN_PASSWORD_FILE && ! -r $ADMIN_PASSWORD_FILE ]]; then die "Cannot read $ADMIN_PASSWORD_FILE."; fi
	if [[ -n $NETBOX_TOKEN_FILE && ! -r $NETBOX_TOKEN_FILE ]]; then die "Cannot read $NETBOX_TOKEN_FILE."; fi
	if [[ -n $ADMIN_EMAIL ]] && ! valid_email "$ADMIN_EMAIL"; then die "--admin-email is not an email address."; fi
	if [[ -n $LE_EMAIL ]] && ! valid_email "$LE_EMAIL"; then die "--letsencrypt-email is not an email address."; fi
	if [[ -n $NETBOX_URL ]] && ! valid_http_url "$NETBOX_URL"; then die "--netbox-url must be an http:// or https:// address."; fi
	if [[ -z $ADMIN && -n $ADMIN_EMAIL && -n $ADMIN_PASSWORD_FILE ]]; then ADMIN=yes; fi
	if [[ -n $MASTER_KEY_FILE && $ADMIN == yes ]]; then
		die "--master-key-file and --admin yes exclude each other." \
			"A restore brings the old server's administrators, and creating one first closes the page that restores."
	fi
}

# Without questions every optional step needs all of its options.
check_unattended() {
	if ((INTERACTIVE)); then return 0; fi
	if [[ $ADMIN == yes && (-z $ADMIN_EMAIL || -z $ADMIN_PASSWORD_FILE) ]]; then
		die "--admin yes without questions needs --admin-email and --admin-password-file."
	fi
	if [[ $LETSENCRYPT == now && $LE_AGREED == 0 ]]; then
		die "--letsencrypt now needs --agree-letsencrypt-terms: read $LE_TERMS first."
	fi
	if [[ $NETBOX == existing && (-z $NETBOX_URL || -z $NETBOX_TOKEN_FILE) ]]; then
		die "--netbox existing without questions needs --netbox-url and --netbox-token-file."
	fi
}

valid_email() { [[ $1 =~ ^[^[:space:]@]+@[^[:space:]@]+\.[^[:space:]@]+$ ]]; }

valid_proxy() { [[ $1 == local || $1 =~ ^[0-9A-Fa-f:.]+(/[0-9]{1,3})?$ ]]; }

valid_http_url() { [[ $1 =~ ^https?://[A-Za-z0-9.-]+(:[0-9]{1,5})?(/[^[:space:]]*)?$ ]]; }

# first_line FILE: the file's first line without a trailing carriage return. For secrets: nothing else sees it.
first_line() {
	local l=""
	IFS= read -r l <"$1" || true
	printf '%s' "${l%$'\r'}"
}

# random_alnum N: N random letters and digits.
random_alnum() {
	local s=""
	while ((${#s} < $1)); do s+=$(openssl rand -base64 96 | tr -dc 'A-Za-z0-9'); done
	printf '%s' "${s:0:$1}"
}

version_ge() { [[ $(printf '%s\n%s\n' "$2" "$1" | sort -V | head -n1) == "$2" ]]; }

os_field() { sed -n "s/^$1=//p" /etc/os-release | tr -d "\"'" | head -n1 || true; }

# env_get FILE KEY: the value of KEY in a .env file (the last KEY= line), without surrounding quotes.
env_get() {
	sed -n "s/^$2=//p" "$1" | tail -n1 | sed -e 's/^"\(.*\)"$/\1/' -e "s/^'\(.*\)'$/\1/"
}

# env_set FILE KEY VALUE: replaces the first "KEY=" or "# KEY=" line with KEY=VALUE, or appends it. The value goes to
# awk through its environment, not its command line, so a secret never shows in the process list. It fails, leaving
# FILE as it was, when the new file cannot be written whole: callers in the optional steps run with errexit off (bash
# turns it off inside a function called as a condition), and a .env cut short would lose the master key.
env_set() {
	local f=$1 lines
	lines=$(wc -l <"$f") || return 1
	if ! (
		umask 077 # the file being replaced may hold secrets: the new one is readable by root only
		K=$2 V=$3 awk '
			BEGIN { k = ENVIRON["K"]; v = ENVIRON["V"]; done = 0 }
			!done && ($0 ~ ("^" k "=") || $0 ~ ("^#[[:space:]]*" k "=")) { print k "=" v; done = 1; next }
			{ print }
			END { if (!done) print k "=" v }
		' "$f" >"$f.tmp"
	) || (($(wc -l <"$f.tmp") < lines)); then
		rm -f "$f.tmp"
		warn "Could not write $f (is the disk full?); it was left as it was."
		return 1
	fi
	env_replace "$f"
}

# env_del FILE KEY: removes every KEY= line, or fails and leaves FILE as it was.
env_del() {
	local f=$1 lines
	lines=$(K=$2 awk '$0 !~ ("^" ENVIRON["K"] "=")' "$f" | wc -l) || return 1
	if ! (
		umask 077
		K=$2 awk '$0 !~ ("^" ENVIRON["K"] "=")' "$f" >"$f.tmp"
	) || (($(wc -l <"$f.tmp") != lines)); then
		rm -f "$f.tmp"
		warn "Could not write $f (is the disk full?); it was left as it was."
		return 1
	fi
	env_replace "$f"
}

# env_replace FILE: puts FILE.tmp in FILE's place, on disk first, so a power loss leaves the old file or the new one.
env_replace() {
	local f=$1
	sync "$f.tmp" 2>/dev/null || sync
	if ! mv -f "$f.tmp" "$f"; then
		rm -f "$f.tmp"
		return 1
	fi
	sync "$(dirname "$f")" 2>/dev/null || sync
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

# try_download URL DEST: download for the optional steps; it warns and fails instead of stopping.
try_download() {
	local code
	log "GET $1"
	code=$(curl -sSL --proto '=https' --tlsv1.2 --retry 3 --retry-delay 2 --connect-timeout 15 --max-time 600 \
		-o "$2" -w '%{http_code}' "$1" 2>>"$LOG" || true)
	if [[ $code == 200 ]]; then return 0; fi
	rm -f "$2"
	warn "Could not download $1 (${code:-no answer})."
	return 1
}

dc() { (cd "$DIR" && docker compose "$@"); }
rdc() { (cd "$DIR/remote" && docker compose "$@"); }
ndc() { (cd "$DIR/netbox" && docker compose "$@"); }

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
	MEM_KB=$mem_kb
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
		if [[ -z $PROXY_FROM ]]; then
			PROXY_FROM=local
			if ((INTERACTIVE)); then
				cat >/dev/tty <<'EOF'

Where does the reverse proxy run?
  local    On this host. The server's plain http port 8080 then listens on 127.0.0.1 only, so nothing reaches
           the server around the proxy.
  ADDRESS  On another host: the IP address it connects from. Only that address is believed about the client's
           address and https; port 8080 is open on this host for it.
EOF
				while :; do
					ask "Proxy" local
					PROXY_FROM=${REPLY,,}
					if valid_proxy "$PROXY_FROM"; then break; fi
				done
			fi
		fi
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
  HTTPS            $HTTPS_MODE${PROXY_FROM:+ (proxy: $PROXY_FROM)}
EOF
	if [[ -n $FW && ${#OPEN_PORTS[@]} -gt 0 ]]; then printf '  %-16s %s\n' "$FW" "$fw" >/dev/tty; fi
	{
		printf '  %-16s %s\n' "Administrator" "$(if [[ $ADMIN == yes ]]; then echo "$ADMIN_EMAIL"; else echo "on the first-run page"; fi)"
		if [[ -n $LETSENCRYPT ]]; then
			printf '  %-16s %s\n' "Let's Encrypt" "$(if [[ $LETSENCRYPT == now ]]; then echo "now"; else echo "later, in Administration > HTTPS"; fi)"
		fi
		printf '  %-16s %s\n' "ITKJ Remote" "$(if [[ $REMOTE == yes ]]; then echo "build and run on this host"; else echo "no"; fi)"
		case $NETBOX in
		existing) printf '  %-16s %s\n' NetBox "connect $NETBOX_URL" ;;
		install) printf '  %-16s %s\n' NetBox "install on this host" ;;
		*) printf '  %-16s %s\n' NetBox "later, in Administration > NetBox" ;;
		esac
		case $HOST_UPDATES in
		yes) printf '  %-16s %s\n' "Host updates" "install security updates automatically" ;;
		on) printf '  %-16s %s\n' "Host updates" "already automatic" ;;
		esac
		if [[ $SWAP == yes ]]; then printf '  %-16s %s\n' "Swap" "add a 2 GiB swap file"; fi
	} >/dev/tty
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
	DNS_OK=1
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
# Questions: the optional steps (docs/plans/install-script.md, section 11)

swap_active() {
	local s
	s=$(swapon --show --noheadings 2>/dev/null || true)
	[[ -n $s ]]
}

host_updates_on() { # whether this host already installs updates by itself
	local out
	case $PKG in
	apt)
		if ! pkg_installed unattended-upgrades; then return 1; fi
		out=$(apt-config dump APT::Periodic::Unattended-Upgrade 2>/dev/null || true)
		contains "$out" 'Unattended-Upgrade "1"'
		;;
	dnf)
		systemctl is-enabled --quiet dnf-automatic.timer 2>/dev/null ||
			systemctl is-enabled --quiet dnf-automatic-install.timer 2>/dev/null ||
			systemctl is-enabled --quiet dnf5-automatic.timer 2>/dev/null
		;;
	*) return 1 ;;
	esac
}

ask_admin() {
	local again
	if [[ -n $ADMIN_PASSWORD_FILE ]]; then
		ADMIN_PW=$(first_line "$ADMIN_PASSWORD_FILE")
		if ((${#ADMIN_PW} < 12)); then die "The password in $ADMIN_PASSWORD_FILE is shorter than 12 characters."; fi
	fi
	if ((INTERACTIVE == 0)); then
		ADMIN_NAME=${ADMIN_NAME:-Administrator}
		MODE=${MODE:-msp}
		return 0
	fi
	while [[ -z $ADMIN_NAME ]]; do
		ask "  Their name"
		ADMIN_NAME=$REPLY
	done
	while ! valid_email "$ADMIN_EMAIL"; do
		ask "  Their email address (also the sign-in)"
		ADMIN_EMAIL=$REPLY
	done
	while [[ -z $ADMIN_PW ]]; do
		ask_secret "  Password (12 characters or more, not shown)"
		if ((${#REPLY} < 12)); then
			printf '  That is shorter than 12 characters.\n' >/dev/tty
			continue
		fi
		again=$REPLY
		ask_secret "  The same password again"
		if [[ $REPLY != "$again" ]]; then
			printf '  The two differ. Again:\n' >/dev/tty
			continue
		fi
		ADMIN_PW=$again
	done
	again="" REPLY=""
	if [[ -z $COMPANY ]]; then
		ask "  Your company's name"
		COMPANY=$REPLY
	fi
	if [[ -z $MODE ]]; then
		cat >/dev/tty <<'EOF'
  How will you use IT-Kajigger?
    msp     You look after client companies (a managed service provider).
    single  Internal IT for one company.
EOF
		while :; do
			ask "  Choice" msp
			case ${REPLY,,} in msp | single)
				MODE=${REPLY,,}
				break
				;;
			esac
		done
	fi
}

gather_options() {
	local def
	check_unattended
	# ITKJ Remote
	if [[ -z $REMOTE ]]; then
		REMOTE=no
		if ((INTERACTIVE)); then
			cat >/dev/tty <<'EOF'

ITKJ Remote is IT-Kajigger's remote control. Its rendezvous and relay servers can run on this host: the script
builds them from source (about 12 minutes on 4 cores), and they use ports 21115-21117/tcp and 21116/udp.
EOF
			if ask_yn "Set up the ITKJ Remote servers on this host?" y; then REMOTE=yes; fi
		fi
	fi
	if [[ $REMOTE == yes ]]; then OPEN_PORTS+=(21115-21117/tcp 21116/udp); fi

	# The first administrator
	if [[ -n $MASTER_KEY_FILE ]]; then
		ADMIN=no
	elif [[ -z $ADMIN ]]; then
		ADMIN=no
		if ((INTERACTIVE)); then
			cat >/dev/tty <<'EOF'

The script can create the first administrator, so nobody has to enter the setup code on the first-run page.
Connecting NetBox and getting a certificate here need it.
EOF
			if ask_yn "Create the first administrator now?" y; then ADMIN=yes; fi
		fi
	fi
	if [[ $ADMIN == yes ]]; then ask_admin; fi

	# NetBox
	if [[ -z $NETBOX ]]; then
		NETBOX=no
		if ((INTERACTIVE)); then
			cat >/dev/tty <<'EOF'

NetBox holds the infrastructure records (sites, devices, IP addresses) that IT-Kajigger shows under each client.
  existing  Connect a NetBox you already run: its address and an API token.
  install   Install NetBox on this host too (about 1.5 GB more memory). Its web page stays local to this host.
  later     Set it up later in Administration > NetBox.
EOF
			while :; do
				ask "NetBox" later
				case ${REPLY,,} in
				existing | e)
					NETBOX=existing
					break
					;;
				install | i)
					NETBOX=install
					break
					;;
				later | l | no | n) break ;;
				esac
			done
		fi
	fi
	if [[ $NETBOX == existing && $ADMIN != yes ]]; then
		warn "Connecting an existing NetBox needs the administrator: connect it later in Administration > NetBox."
		NETBOX=no
	fi
	if [[ $NETBOX == existing ]]; then
		while ! valid_http_url "$NETBOX_URL"; do
			ask "  NetBox address (such as https://netbox.example.com)"
			NETBOX_URL=$REPLY
		done
		if [[ -n $NETBOX_TOKEN_FILE ]]; then NETBOX_TOKEN=$(first_line "$NETBOX_TOKEN_FILE"); fi
		while [[ -z $NETBOX_TOKEN ]]; do
			ask_secret "  An API token of that NetBox (not shown)"
			NETBOX_TOKEN=$REPLY
		done
		REPLY=""
	fi
	if [[ $NETBOX == install ]] && ((MEM_KB < 3800000)); then
		warn "NetBox needs about 1.5 GB of memory besides IT-Kajigger; this host has $((MEM_KB / 1024)) MiB. 4 GiB or more is better."
	fi

	# Let's Encrypt
	if [[ $HTTPS_MODE != builtin ]]; then
		if [[ $LETSENCRYPT == now ]]; then warn "Ignoring --letsencrypt now: it is for --https builtin."; fi
		LETSENCRYPT=""
	elif [[ $ADMIN != yes ]]; then
		if [[ $LETSENCRYPT == now ]]; then
			die "--letsencrypt now needs the first administrator (--admin-email and --admin-password-file)."
		fi
		LETSENCRYPT=later
	elif [[ -z $LETSENCRYPT ]]; then
		LETSENCRYPT=later
		if ((INTERACTIVE)); then
			def=y
			if ((DNS_OK == 0)); then def=n; fi
			cat >/dev/tty <<EOF

The server can get its Let's Encrypt certificate now and switch to https. That needs $HOST to point at this host and
ports 80 and 443 to reach it from the internet. If it does not work out, the server stays on http, and Administration >
HTTPS finishes it later.
EOF
			if ask_yn "Get the certificate now?" "$def"; then LETSENCRYPT=now; fi
		fi
	fi
	if [[ $LETSENCRYPT == now && $LE_AGREED == 0 ]]; then # asked only here: check_unattended covers the rest
		printf "  Let's Encrypt's terms of service: %s\n" "$LE_TERMS" >/dev/tty
		if ask_yn "  Do you agree to them?" n; then LE_AGREED=1; else LETSENCRYPT=later; fi
	fi
	if [[ $LETSENCRYPT == now && -z $LE_EMAIL ]] && ((INTERACTIVE)); then
		while :; do
			ask "  A contact email for Let's Encrypt (optional, Enter for none)"
			if [[ -z $REPLY ]] || valid_email "$REPLY"; then break; fi
		done
		LE_EMAIL=$REPLY
	fi

	# This host's security updates
	if [[ -z $PKG ]]; then
		HOST_UPDATES=no
	elif host_updates_on; then
		HOST_UPDATES=on
	elif [[ -z $HOST_UPDATES ]]; then
		HOST_UPDATES=yes
		if ((INTERACTIVE)); then
			printf '\n' >/dev/tty
			if ! ask_yn "Install this host's security updates automatically?" y; then HOST_UPDATES=no; fi
		fi
	fi

	# Swap
	if swap_active; then
		SWAP=no
	elif [[ -z $SWAP ]]; then
		SWAP=no
		if ((MEM_KB < 3900000)); then
			SWAP=yes
			if ((INTERACTIVE)); then
				printf '\n' >/dev/tty
				if ! ask_yn "This host has $((MEM_KB / 1024)) MiB of memory and no swap. Add a 2 GiB swap file (/swapfile)?" y; then
					SWAP=no
				fi
			fi
		fi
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
	# jq reads the server's answers when the script talks to its API (the administrator and what needs one).
	if [[ $ADMIN == yes ]] && ! command -v jq >/dev/null 2>&1; then missing+=(jq); fi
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

check_clock() {
	local s
	s=$(timedatectl show -p NTPSynchronized --value 2>/dev/null || true)
	if [[ $s == no ]]; then
		warn "This host's clock is not synchronized (timedatectl)." \
			"Two-factor codes and certificates depend on the time: turn on time synchronization (NTP)."
	fi
}

setup_host_updates() {
	local dnf5=0 out
	if [[ $HOST_UPDATES != yes ]]; then return 0; fi
	if host_updates_on; then
		info "This host installs its security updates automatically already."
		return 0
	fi
	case $PKG in
	apt)
		if ! pkg_installed unattended-upgrades; then
			install_packages "Installing unattended-upgrades" unattended-upgrades
		fi
		# Debian's and Ubuntu's own settings (50unattended-upgrades) pick security updates only.
		cat >/etc/apt/apt.conf.d/21itkj-auto-upgrades <<'EOF'
// Written by install.sh (IT-Kajigger): install security updates every day.
APT::Periodic::Update-Package-Lists "1";
APT::Periodic::Unattended-Upgrade "1";
EOF
		run "Turning on unattended-upgrades" systemctl enable --now unattended-upgrades
		;;
	dnf)
		out=$(dnf --version 2>/dev/null || true)
		if contains "$out" 'dnf5'; then dnf5=1; fi
		if ((dnf5)); then
			if ! pkg_installed dnf5-plugin-automatic; then install_packages "Installing dnf automatic updates" dnf5-plugin-automatic; fi
		elif ! pkg_installed dnf-automatic; then
			install_packages "Installing dnf-automatic" dnf-automatic
		fi
		if [[ ! -s /etc/dnf/automatic.conf ]]; then
			printf '[commands]\n' >/etc/dnf/automatic.conf
		fi
		if grep -q '^upgrade_type' /etc/dnf/automatic.conf; then
			sed -i 's/^upgrade_type.*/upgrade_type = security/' /etc/dnf/automatic.conf
		else
			sed -i 's/^\[commands\]/[commands]\nupgrade_type = security/' /etc/dnf/automatic.conf
		fi
		if grep -q '^apply_updates' /etc/dnf/automatic.conf; then
			sed -i 's/^apply_updates.*/apply_updates = yes/' /etc/dnf/automatic.conf
		else
			sed -i 's/^\[commands\]/[commands]\napply_updates = yes/' /etc/dnf/automatic.conf
		fi
		if ((dnf5)); then
			run "Turning on automatic updates" systemctl enable --now dnf5-automatic.timer
		else
			run "Turning on dnf-automatic" systemctl enable --now dnf-automatic.timer
		fi
		;;
	esac
	CHANGES+=("turned on automatic security updates")
	info "This host installs its security updates automatically now (it does not restart by itself)."
}

setup_swap() {
	local fs
	if [[ $SWAP != yes ]]; then return 0; fi
	if swap_active; then
		info "This host has swap already."
		return 0
	fi
	if [[ -e /swapfile ]]; then
		warn "/swapfile exists but is not in use; the script leaves it alone. No swap file was added."
		return 0
	fi
	fs=$(stat -f -c %T / 2>/dev/null || true)
	if [[ $fs == btrfs ]]; then
		warn "The root file system is Btrfs, where a swap file needs its own steps; no swap file was added." \
			"See: btrfs filesystem mkswapfile --help"
		return 0
	fi
	if ! (umask 077 && dd if=/dev/zero of=/swapfile bs=1M count=2048 status=none 2>>"$LOG") ||
		! mkswap /swapfile >>"$LOG" 2>&1 || ! swapon /swapfile >>"$LOG" 2>&1; then
		swapoff /swapfile >/dev/null 2>&1 || true
		rm -f /swapfile
		warn "Could not add a swap file (details in $LOG); the script goes on without one."
		return 0
	fi
	chmod 600 /swapfile
	if ! grep -qs '^/swapfile[[:space:]]' /etc/fstab; then printf '/swapfile none swap defaults 0 0\n' >>/etc/fstab; fi
	CHANGES+=("added a 2 GiB swap file")
	info "Added a 2 GiB swap file (/swapfile, in /etc/fstab)."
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
	HOST=${PUBLIC_URL#*://}
	HOST=${HOST%%/*}
	HOST=${HOST%:*}
	OPEN_PORTS=()
	if [[ $sp == 127.0.0.1:* ]]; then
		HTTPS_MODE=proxy
	else
		HTTPS_MODE=existing
		if [[ $hp != 127.0.0.1:* ]]; then OPEN_PORTS+=("${hp##*:}/tcp"); fi
		OPEN_PORTS+=("${sp##*:}/tcp")
	fi
	if [[ $REMOTE == yes || -d $DIR/remote ]]; then OPEN_PORTS+=(21115-21117/tcp 21116/udp); fi
	if [[ -n $ADMIN || -n $NETBOX || -n $LETSENCRYPT ]]; then
		warn "Ignoring --admin, --netbox, and --letsencrypt: they are for a new install." \
			"On a running server these are in Administration (Users, NetBox, HTTPS)."
	fi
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
	local specs=("$HTTP_PORT" "${HTTPS_PORT:-443}")
	if [[ $REMOTE == yes ]]; then specs+=(21115 21116 21117); fi
	if [[ $NETBOX == install ]]; then specs+=(8000); fi
	for spec in "${specs[@]}"; do
		p=${spec##*:}
		line=$(ss -Hltnp "sport = :$p" 2>/dev/null || true)
		line=${line%%$'\n'*}
		if [[ -n $line ]]; then
			proc=$(sed -n 's/.*users:(("\([^"]*\)".*/\1/p' <<<"$line")
			if ((p >= 21115 && p <= 21117)); then
				die "Port $p is already in use${proc:+ by $proc}; the ITKJ Remote servers need 21115-21117." \
					"Free it, or run the script without --remote (answer no)."
			fi
			if [[ $p == 8000 ]]; then
				die "Port 8000 is already in use${proc:+ by $proc}; NetBox's web page needs it on this host." \
					"Free it, or connect an existing NetBox instead."
			fi
			if [[ $HTTPS_MODE == builtin ]]; then
				die "Port $p is already in use${proc:+ by $proc}." \
					"With its own certificate the server needs ports 80 and 443. If a web server or reverse proxy" \
					"already uses them, run the script with --https proxy and point the proxy at port 8080."
			fi
			die "Port $p is already in use${proc:+ by $proc}." "Free it, or give another port in the URL (--host http://NAME:PORT)."
		fi
	done
}

# published_http_port: KAJIGGER_PORT for a new install. Behind a proxy on this host, plain http listens on 127.0.0.1
# only: Docker publishes ports past ufw and firewalld, so otherwise it would be reachable around the proxy. Not when
# ITKJ Remote's servers run here too, since they reach the server through the host's bridge address.
published_http_port() {
	if [[ $HTTPS_MODE == proxy && $PROXY_FROM == local && $REMOTE != yes ]]; then
		printf '127.0.0.1:%s\n' "$HTTP_PORT"
	else
		printf '%s\n' "$HTTP_PORT"
	fi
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
	env_set "$env" KAJIGGER_PORT "$(published_http_port)"
	if [[ -n $HTTPS_PORT ]]; then env_set "$env" KAJIGGER_HTTPS_PORT "$HTTPS_PORT"; fi
	# Whose forwarding headers (the client's address, https) the server believes: nobody's without a proxy, so a
	# client Docker hands over from its bridge gateway cannot choose them; the proxy's when it runs on another host.
	case $HTTPS_MODE in
	builtin | http) env_set "$env" KAJIGGER_TRUSTED_PROXIES none ;;
	proxy) if [[ $PROXY_FROM != local ]]; then env_set "$env" KAJIGGER_TRUSTED_PROXIES "$PROXY_FROM"; fi ;;
	esac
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

selinux_labels() { # whether Docker labels containers for SELinux here
	local opts
	opts=$(docker info --format '{{json .SecurityOptions}}' 2>/dev/null || true)
	contains "$opts" selinux
}

report_selinux() {
	local mode=""
	if command -v getenforce >/dev/null 2>&1; then mode=$(getenforce 2>/dev/null || true); fi
	if [[ -n $mode ]]; then info "SELinux: $mode (the script does not change it)."; fi
}

# write_override: docker-compose.override.yml holds what this host adds to the release's Compose file. The script
# writes it from what it finds, every time it runs, and leaves alone one that it did not write.
#   - SELinux labels on: the updater needs the Docker socket and the deployment folder (docs/self-update.md).
#   - ITKJ Remote on this host: the server reads the rendezvous server's public key (KAJIGGER_REMOTE_KEY_FILE).
#   - NetBox on this host: the server reaches it over the network itkj-netbox.
write_override() {
	local f=$DIR/docker-compose.override.yml new=$TMP/override.yml sel=0 key=0 nb=0 z=""
	if selinux_labels; then
		sel=1
		z=",z"
	fi
	if [[ -s $DIR/remote/data/id_ed25519.pub && -n $(env_get "$DIR/.env" KAJIGGER_REMOTE_KEY_FILE) ]]; then key=1; fi
	if [[ -f $DIR/netbox/docker-compose.override.yml ]]; then nb=1; fi
	{
		printf '# Written by install.sh, which writes it again each time it runs: changes made here do not last.\n'
		printf '# What it adds to docker-compose.yml for this host: docs/plans/install-script.md, sections 7 and 11.\n'
		printf 'services:\n'
		if ((key || nb)); then
			printf '  kajigger:\n'
			if ((key)); then
				printf '    volumes:\n'
				printf '      - %s/remote/data/id_ed25519.pub:/run/itkj-remote/id_ed25519.pub:ro%s\n' "$DIR" "$z"
			fi
			if ((nb)); then printf '    networks: [default, netbox]\n'; fi
		fi
		if ((sel)); then printf '  updater:\n    security_opt:\n      - label=disable\n'; fi
		if ((nb)); then printf 'networks:\n  netbox:\n    name: itkj-netbox\n    external: true\n'; fi
	} >"$new"
	if ((sel + key + nb == 0)); then
		if [[ -f $f ]] && grep -q '^# Written by install.sh' "$f"; then
			rm -f "$f"
			CHANGES+=("removed docker-compose.override.yml, which nothing needs now")
		fi
		return 0
	fi
	if [[ -f $f ]] && ! grep -q '^# Written by install.sh' "$f"; then
		if ! cmp -s "$new" "$f"; then
			warn "$f was not written by the script, so it was left as it is. This host needs these lines in it:"
			sed -n '3,$p' "$new" | sed 's/^/        /'
		fi
		return 0
	fi
	if cmp -s "$new" "$f"; then return 0; fi
	install -m 0644 "$new" "$f"
	CHANGES+=("wrote docker-compose.override.yml")
	local why=()
	if ((sel)); then why+=("the updater reaches the Docker socket with SELinux labels on"); fi
	if ((key)); then why+=("the server reads ITKJ Remote's key"); fi
	if ((nb)); then why+=("the server reaches NetBox"); fi
	info "Wrote docker-compose.override.yml: $(IFS=';' && printf '%s' "${why[*]}" | sed 's/;/; /g')."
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

# refresh_updater: the updater runs Compose with the files its own container was started with (the label Compose
# puts on it). A container started before docker-compose.override.yml was written, or removed, would run updates
# without it, and the server would lose what the override adds. Recreating the updater updates the label.
refresh_updater() {
	local id have want=$DIR/docker-compose.yml
	if [[ -n $(env_get "$DIR/.env" COMPOSE_FILE) ]]; then return 0; fi # files of the administrator's own choice
	id=$(dc ps -q updater 2>/dev/null || true)
	if [[ -z $id ]]; then return 0; fi
	have=$(docker inspect -f '{{index .Config.Labels "com.docker.compose.project.config_files"}}' "$id" 2>/dev/null || true)
	if [[ -f $DIR/docker-compose.override.yml ]]; then want+=",$DIR/docker-compose.override.yml"; fi
	if [[ $have == "$want" ]]; then return 0; fi
	if opt_run "Restarting the updater with the current Compose files" dc up -d --force-recreate --no-deps updater; then
		CHANGES+=("restarted the updater so that updates use docker-compose.override.yml too")
	fi
}

server_answers() { # server_answers SECONDS: waits that long at most for /healthz
	local url i
	url=$(health_url)
	for ((i = 0; i < $1 / 2; i++)); do
		if curl -fsS --max-time 3 -o /dev/null "$url" 2>/dev/null; then return 0; fi
		sleep 2
	done
	return 1
}

start_stack() {
	local before after url
	before=$(container_ids)
	if ((EXISTING == 0)); then
		info "Downloading the images (several hundred MB; a few minutes)."
		run "Downloading the images" dc pull --quiet
	fi
	run "Starting IT-Kajigger" dc up -d
	refresh_updater
	after=$(container_ids)
	if [[ $before != "$after" ]]; then CHANGES+=("started or recreated containers"); fi

	url=$(health_url)
	if ((EXISTING)); then
		info "Checking that the server answers."
	else
		info "Waiting for the server to answer (the first start sets up the database)."
	fi
	if server_answers 240; then
		info "The server answers on $url."
		return 0
	fi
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
# The optional steps (docs/plans/install-script.md, section 11). The server is installed by the time they run, so each
# one warns and lets the script go on when it fails, and the summary says what is left to do.

api_base() {
	local u
	u=$(health_url)
	printf '%s\n' "${u%/healthz}"
}

# api METHOD PATH [JSON FILE]: calls the server's API as the administrator the script created. The answer is in
# $TMP/api.out, its HTTP status in API_CODE. The session cookie reaches curl from a file, never as an argument.
api() {
	local args=(-sS --max-time 60 -o "$TMP/api.out" -w '%{http_code}' -X "$1" -H 'X-Requested-With: kajigger'
		-H 'Accept: application/json')
	if [[ -s $TMP/cookie ]]; then args+=(-H "@$TMP/cookie"); fi
	if [[ -n ${3-} ]]; then args+=(-H 'Content-Type: application/json' --data-binary "@$3"); fi
	API_CODE=$(curl "${args[@]}" "$API_BASE$2" 2>>"$LOG" || true)
	log "API $1 $2: ${API_CODE:-no answer}"
	[[ $API_CODE == 2?? ]]
}

api_error() {
	local e
	e=$(jq -r '.error // empty' "$TMP/api.out" 2>/dev/null || true)
	printf '%s' "${e:-HTTP ${API_CODE:-error, no answer}}"
}

# setup_code [--reopen]: prints the setup code the server's first-run page asks for. The command writes only the code to
# standard output; what it says besides goes to the log.
setup_code() {
	local out
	out=$(dc exec -T kajigger /app/kajigger setup-code "$@" </dev/null 2>>"$LOG" || true)
	grep -oE '^[2-9A-HJ-NP-Z]{4}(-[2-9A-HJ-NP-Z]{4}){2}' <<<"$out" | head -n1 || true
}

# read_first_run: asks the server about its first-run page. FIRST_RUN is
#   code    the page waits for someone with the setup code (in SETUP_CODE; empty when it could not be read)
#   open    the page waits for anyone: a version from before the setup code
#   closed  the server has no accounts, but it was set up before
#   done    the server has accounts
#   ""      the server did not say
read_first_run() {
	local st
	FIRST_RUN="" SETUP_CODE=""
	st=$(curl -sS --max-time 10 "$(api_base)/api/v1/auth/status" 2>>"$LOG" || true)
	if contains "$st" '"setup_closed":[[:space:]]*true'; then
		FIRST_RUN=closed
		# On a new install the database is new (check_other_installs), so the record is an earlier installation's, whose
		# update volume was left on this host.
		if ((EXISTING == 0)); then
			SETUP_CODE=$(setup_code --reopen)
			if [[ -n $SETUP_CODE ]]; then
				FIRST_RUN=code
				CHANGES+=("opened the first-run page again (this host had an earlier installation's update volume)")
				info "Opened the first-run page again: it was closed because this host had an earlier installation's update volume."
			fi
		fi
	elif contains "$st" '"setup_code_required":[[:space:]]*true'; then
		FIRST_RUN=code
		SETUP_CODE=$(setup_code)
	elif contains "$st" '"needs_setup":[[:space:]]*true'; then
		FIRST_RUN=open
	elif contains "$st" '"needs_setup":[[:space:]]*false'; then
		FIRST_RUN="done"
	fi
}

create_admin() {
	local cookie out args=()
	API_BASE=$(api_base)
	read_first_run
	if [[ -n $SETUP_CODE ]]; then
		printf 'X-Setup-Code: %s\n' "$SETUP_CODE" >"$TMP/setup.code"
		args=(-H "@$TMP/setup.code")
	fi
	N=$ADMIN_NAME E=$ADMIN_EMAIL P=$ADMIN_PW C=$COMPANY M=${MODE:-msp} \
		jq -n '{name: env.N, email: env.E, password: env.P, company: env.C, mode: env.M}' >"$TMP/setup.json"
	ADMIN_PW=""
	API_CODE=$(curl -sS --max-time 60 -D "$TMP/setup.hdr" -o "$TMP/api.out" -w '%{http_code}' -X POST \
		-H 'X-Requested-With: kajigger' -H 'Content-Type: application/json' "${args[@]}" \
		--data-binary "@$TMP/setup.json" "$API_BASE/api/v1/auth/setup" 2>>"$LOG" || true)
	rm -f "$TMP/setup.json" "$TMP/setup.code"
	SETUP_CODE=""
	log "API POST /api/v1/auth/setup: ${API_CODE:-no answer}"
	if [[ $API_CODE == 409 ]]; then
		rm -f "$TMP/setup.hdr"
		out=$(cat "$TMP/api.out" 2>/dev/null || true)
		if contains "$out" '"code":[[:space:]]*"setup_closed"'; then
			warn "The script could not create the administrator: this server was set up before, so its first-run page is closed." \
				"To open it again, run: cd $DIR && docker compose exec kajigger /app/kajigger setup-code --reopen"
		elif contains "$out" '"code":[[:space:]]*"set_up"|setup has already been completed'; then # the latter: up to 0.1.25
			warn "The server has an administrator already: someone created one before the script could." \
				"If it was not you or a colleague, take this server off the network and install it afresh."
		else
			out=$(api_error)
			warn "Creating the administrator failed: ${out%.}."
		fi
		return 1
	fi
	if [[ $API_CODE != 200 ]]; then
		rm -f "$TMP/setup.hdr"
		warn "Creating the administrator failed: $(api_error)."
		return 1
	fi
	cookie=$(sed -n 's/^[Ss]et-[Cc]ookie: kj_session=\([^;]*\).*/\1/p' "$TMP/setup.hdr")
	rm -f "$TMP/setup.hdr"
	cookie=${cookie%%$'\n'*}
	cookie=${cookie//$'\r'/}
	printf 'Cookie: kj_session=%s\n' "$cookie" >"$TMP/cookie"
	cookie=""
	SESSION=1 ADMIN_DONE=1
	CHANGES+=("created the first administrator")
	info "Created the administrator $ADMIN_EMAIL. The first-run page is closed."
}

end_session() {
	if ((SESSION)); then api POST /api/v1/auth/logout || true; fi
	rm -f "$TMP/cookie"
	SESSION=0
}

# --- ITKJ Remote ---

readonly REMOTE_KEY_IN=/run/itkj-remote/id_ed25519.pub

# remote_source: downloads the release's source from its tag and unpacks remote/server into $TMP/remote-src.
# Like docker-compose.yml, these files come from the tag over HTTPS; release.json does not sign them.
remote_source() {
	rm -rf "$TMP/remote-src"
	if ! try_download "https://codeload.github.com/$REPO/tar.gz/refs/tags/$TAG" "$TMP/source.tar.gz"; then return 1; fi
	mkdir -p "$TMP/remote-src"
	if ! tar -xzf "$TMP/source.tar.gz" -C "$TMP/remote-src" --strip-components=3 --wildcards '*/remote/server/*' 2>>"$LOG" ||
		[[ ! -f $TMP/remote-src/Dockerfile || ! -f $TMP/remote-src/docker-compose.yml ]]; then
		rm -f "$TMP/source.tar.gz"
		warn "The source of release $VERSION has no usable remote/server folder."
		return 1
	fi
	rm -f "$TMP/source.tar.gz"
	REMOTE_SUM=$(cd "$TMP/remote-src" && find . -type f -print0 | LC_ALL=C sort -z | xargs -0 sha256sum | sha256sum)
	REMOTE_SUM=${REMOTE_SUM%% *}
}

remote_build_start() {
	local rd=$DIR/remote i
	rm -rf "$rd/patches"
	cp -R "$TMP/remote-src/." "$rd/"
	if selinux_labels; then
		cat >"$rd/docker-compose.override.yml" <<'EOF'
# Written by install.sh: Docker uses SELinux labels on this host, so the data folder is labeled for the containers.
services:
  hbbs:
    volumes:
      - ./data:/data:z
  hbbr:
    volumes:
      - ./data/id_ed25519.pub:/keys/id_ed25519.pub:ro,z
EOF
	fi
	info "Building the ITKJ Remote image from source: about 12 minutes on 4 cores (started at $(date +%H:%M))."
	if ! opt_run "Building the ITKJ Remote image" rdc build; then return 1; fi
	if ! opt_run "Starting the ITKJ Remote servers" rdc up -d; then return 1; fi
	for ((i = 0; i < 60; i++)); do
		if [[ -s $rd/data/id_ed25519.pub ]]; then break; fi
		sleep 2
	done
	if [[ ! -s $rd/data/id_ed25519.pub ]]; then
		warn "The rendezvous server did not create its key pair in $rd/data." "See: cd $rd && docker compose logs hbbs"
		return 1
	fi
	printf '%s %s\n' "$VERSION" "$REMOTE_SUM" >"$rd/.itkj-built"
}

install_remote() {
	local rd=$DIR/remote port i logs
	port=$(env_get "$DIR/.env" KAJIGGER_PORT)
	if [[ $port == 127.0.0.1:* ]]; then
		warn "ITKJ Remote's servers reach the server on port ${port##*:} of this host, which listens on 127.0.0.1 only" \
			"(KAJIGGER_PORT in $DIR/.env). To run them here, set KAJIGGER_PORT=${port##*:} there, allow that port only from" \
			"the proxy in a firewall in front of this host (Docker publishes past ufw and firewalld), and run the script again."
		return 1
	fi
	if ! remote_source; then return 1; fi
	install -d -m 0755 "$rd"
	if [[ ! -f $rd/.env ]]; then
		port=$(env_get "$DIR/.env" KAJIGGER_PORT)
		port=${port:-8080}
		{
			printf '# Written by install.sh: the ITKJ Remote servers next to the IT-Kajigger server in %s.\n' "$DIR"
			printf '# The settings: README.md here, "Settings".\n'
			printf 'ITKJ_PUBLIC_HOST=%s\n' "$HOST"
			printf 'ITKJ_SERVER_URL=http://host.docker.internal:%s\n' "${port##*:}"
		} >"$rd/.env"
	fi
	if [[ ! -d $rd/data ]]; then install -d -m 0750 -o 1000 -g 1000 "$rd/data"; fi
	if ! remote_build_start; then return 1; fi
	CHANGES+=("built and started the ITKJ Remote servers")

	# The server reads the rendezvous server's public key and hands it to devices and viewers.
	if [[ $(env_get "$DIR/.env" KAJIGGER_REMOTE_KEY_FILE) != "$REMOTE_KEY_IN" ]]; then
		if ! env_set "$DIR/.env" KAJIGGER_REMOTE_KEY_FILE "$REMOTE_KEY_IN"; then return 1; fi
	fi
	write_override
	if ! opt_run "Restarting the server with ITKJ Remote's key" dc up -d || ! refresh_updater || ! server_answers 120; then
		warn "The server did not come back after it was given ITKJ Remote's key." "See: cd $DIR && docker compose logs kajigger"
		return 1
	fi
	REMOTE_DONE=1
	info "The ITKJ Remote servers run from $rd; the server reads their key."
	for ((i = 0; i < 30; i++)); do
		logs=$(rdc logs --no-color hbbs 2>/dev/null || true)
		if contains "$logs" 'token key loaded'; then break; fi
		sleep 2
	done
	if contains "$logs" 'token key loaded'; then
		info "The rendezvous server has the server's session token key."
	else
		warn "The rendezvous server has not loaded the server's session token key yet." \
			"It keeps trying. See: cd $rd && docker compose logs hbbs"
	fi
	if ((SESSION)); then
		printf '{"enabled": true}' >"$TMP/body.json"
		if api PUT /api/v1/rmm/remote/settings "$TMP/body.json"; then
			info "Turned remote access on (Administration > Remote access). It uses $HOST for both servers."
		else
			warn "Turning remote access on failed: $(api_error)."
			DONE_LATER+=("Administration > Remote access: turn remote access on.")
		fi
	else
		DONE_LATER+=("Administration > Remote access: turn remote access on (the servers run on this host).")
	fi
}

remote_running() { # starts the ITKJ Remote servers if they are not running
	local before after
	before=$(rdc ps -q 2>/dev/null | sort | tr '\n' ' ' || true)
	if ! opt_run "Starting the ITKJ Remote servers" rdc up -d; then return 1; fi
	after=$(rdc ps -q 2>/dev/null | sort | tr '\n' ' ' || true)
	if [[ $before != "$after" ]]; then CHANGES+=("started the ITKJ Remote servers"); fi
}

# update_remote: on an installed server, rebuilds the ITKJ Remote servers when the release it runs changed them.
update_remote() {
	local rd=$DIR/remote built
	if [[ ! -f $rd/.itkj-built ]]; then return 0; fi
	built=$(<"$rd/.itkj-built")
	if [[ ${built%% *} == "$VERSION" ]]; then
		remote_running
		info "The ITKJ Remote servers are built for $VERSION."
		return 0
	fi
	if ! remote_source; then
		DONE_LATER+=("Run the script again to check the ITKJ Remote servers against release $VERSION.")
		return 1
	fi
	if [[ ${built#* } == "$REMOTE_SUM" ]]; then
		printf '%s %s\n' "$VERSION" "$REMOTE_SUM" >"$rd/.itkj-built"
		remote_running
		info "Release $VERSION does not change the ITKJ Remote servers."
		return 0
	fi
	if ((INTERACTIVE)) && ! ask_yn "Release $VERSION changes the ITKJ Remote servers. Rebuild them now (about 12 minutes)?" y; then
		DONE_LATER+=("Run the script again to rebuild the ITKJ Remote servers for release $VERSION.")
		return 0
	fi
	if ! remote_build_start; then
		DONE_LATER+=("The ITKJ Remote servers were not rebuilt for $VERSION: see $LOG, then run the script again.")
		return 1
	fi
	CHANGES+=("rebuilt the ITKJ Remote servers for $VERSION")
	info "Rebuilt and restarted the ITKJ Remote servers for $VERSION."
}

# --- NetBox ---

# connect_netbox URL PUBLIC_URL: tests NetBox through the server, then saves it in Administration > NetBox. The
# server seals the token like any stored secret.
connect_netbox() {
	local v w
	if ((SESSION == 0)); then return 1; fi
	U=$1 T=$NETBOX_TOKEN jq -n '{url: env.U, token: env.T}' >"$TMP/body.json"
	if ! api POST /api/v1/netbox/test "$TMP/body.json"; then
		rm -f "$TMP/body.json"
		warn "Testing NetBox failed: $(api_error)."
		return 1
	fi
	if [[ $(jq -r '.ok' "$TMP/api.out" 2>/dev/null) != true ]]; then
		rm -f "$TMP/body.json"
		warn "IT-Kajigger cannot use NetBox at $1: $(jq -r '.error // "no reason given"' "$TMP/api.out" 2>/dev/null)."
		return 1
	fi
	v=$(jq -r '.netbox_version // empty' "$TMP/api.out" 2>/dev/null || true)
	w=$(jq -r '.warning // empty' "$TMP/api.out" 2>/dev/null || true)
	U=$1 T=$NETBOX_TOKEN P=$2 jq -n '{url: env.U, token: env.T, public_url: env.P}' >"$TMP/body.json"
	if ! api PUT /api/v1/netbox/config "$TMP/body.json"; then
		rm -f "$TMP/body.json"
		warn "Saving the NetBox settings failed: $(api_error)."
		return 1
	fi
	rm -f "$TMP/body.json"
	NETBOX_CONNECTED=1
	CHANGES+=("connected NetBox")
	info "IT-Kajigger is connected to NetBox${v:+ $v} at $1."
	if [[ -n $w ]]; then warn "$w"; fi
}

netbox_healthy() { # netbox_healthy SECONDS
	local id st i
	for ((i = 0; i < $1 / 5; i++)); do
		id=$(ndc ps -q netbox 2>/dev/null || true)
		if [[ -n $id ]]; then
			st=$(docker inspect -f '{{.State.Health.Status}}' "$id" 2>/dev/null || true)
			if [[ $st == healthy ]]; then return 0; fi
		fi
		sleep 5
	done
	return 1
}

netbox_files() { # the secrets, this host's Compose settings, and the project name
	local nd=$DIR/netbox db rp rcp
	db=$(random_alnum 32)
	rp=$(random_alnum 32)
	rcp=$(random_alnum 32)
	(
		umask 077
		{
			printf '%s\n' "# Written by install.sh: the secrets of this NetBox (readable by root only), read after env/netbox.env."
			printf 'SECRET_KEY=%s\n' "$(random_alnum 64)"
			printf 'DB_PASSWORD=%s\nREDIS_PASSWORD=%s\nREDIS_CACHE_PASSWORD=%s\n' "$db" "$rp" "$rcp"
			printf 'API_TOKEN_PEPPER_1=%s\n' "$(random_alnum 64)"
			printf 'SKIP_SUPERUSER=false\nSUPERUSER_NAME=admin\nSUPERUSER_EMAIL=%s\n' "${ADMIN_EMAIL:-admin@localhost}"
			printf 'SUPERUSER_PASSWORD=%s\n' "$NB_PASSWORD"
			printf 'SUPERUSER_API_KEY=%s\nSUPERUSER_API_TOKEN=%s\n' "$NB_KEY" "$NB_TOKEN"
		} >"$nd/itkj/netbox.env"
		printf 'POSTGRES_PASSWORD=%s\n' "$db" >"$nd/itkj/postgres.env"
		printf 'REDIS_PASSWORD=%s\n' "$rp" >"$nd/itkj/redis.env"
		printf 'REDIS_PASSWORD=%s\n' "$rcp" >"$nd/itkj/redis-cache.env"
		printf '%s\n' "$NB_PASSWORD" >"$nd/itkj/admin-password"
	)
	db="" rp="" rcp=""
	cat >"$nd/.env" <<EOF
# Written by install.sh: the Compose project name, and the NetBox image pinned by digest.
COMPOSE_PROJECT_NAME=itkj-netbox
VERSION=$NETBOX_IMAGE_TAG
EOF
	netbox_override || true
}

# netbox_override: writes NetBox's docker-compose.override.yml. It succeeds when that changed the file. NetBox's own
# Compose file sets no restart policy, so the containers would stay stopped after a reboot without this one.
netbox_override() {
	local f=$DIR/netbox/docker-compose.override.yml new=$TMP/netbox-override.yml
	cat >"$new" <<'EOF'
# Written by install.sh, which writes it again when it runs: this host's settings for NetBox
# (docs/plans/install-script.md, section 11.4). The secrets are in itkj/, readable by root only. The web page listens
# on this host only; IT-Kajigger reaches NetBox over the network itkj-netbox.
services:
  netbox:
    env_file: [env/netbox.env, itkj/netbox.env]
    restart: unless-stopped
    ports:
      - "127.0.0.1:8000:8080"
    networks: [default, itkj]
    # The first start, and a start after an update, run the database migrations first: several minutes.
    healthcheck:
      start_period: 1200s
  netbox-worker:
    env_file: [env/netbox.env, itkj/netbox.env]
    restart: unless-stopped
  postgres:
    env_file: [env/postgres.env, itkj/postgres.env]
    restart: unless-stopped
  redis:
    env_file: [env/redis.env, itkj/redis.env]
    restart: unless-stopped
  redis-cache:
    env_file: [env/redis-cache.env, itkj/redis-cache.env]
    restart: unless-stopped
networks:
  itkj:
    name: itkj-netbox
    external: true
EOF
	if [[ -f $f ]] && cmp -s "$new" "$f"; then return 1; fi
	install -m 0644 "$new" "$f"
}

# update_netbox: on an installed server, keeps NetBox's override current and NetBox running.
update_netbox() {
	local nd=$DIR/netbox before after
	if [[ ! -f $nd/docker-compose.override.yml ]] || ! grep -q '^# Written by install.sh' "$nd/docker-compose.override.yml"; then
		return 0
	fi
	if netbox_override; then CHANGES+=("updated NetBox's docker-compose.override.yml"); fi
	before=$(ndc ps -q 2>/dev/null | sort | tr '\n' ' ' || true)
	if ! opt_run "Starting NetBox" ndc up -d; then
		DONE_LATER+=("NetBox does not start: see $LOG and cd $nd && docker compose logs netbox.")
		return 1
	fi
	after=$(ndc ps -q 2>/dev/null | sort | tr '\n' ' ' || true)
	if [[ $before != "$after" ]]; then CHANGES+=("started or recreated NetBox's containers"); fi
	info "NetBox runs from $nd."
}

netbox_backup_timer() {
	local nd=$DIR/netbox
	cat >"$nd/itkj/backup.sh" <<EOF
#!/bin/bash
# Written by install.sh: a dump of NetBox's database into $nd/backups, every night, the newest 14 kept.
# IT-Kajigger's own backups do not include NetBox: copy these off this host too.
set -euo pipefail
cd $nd
umask 077
mkdir -p backups
f=backups/netbox-\$(date -u +%Y%m%d-%H%M%S).sql.gz
docker compose exec -T postgres sh -c 'pg_dump -U "\$POSTGRES_USER" "\$POSTGRES_DB"' | gzip >"\$f.part"
mv "\$f.part" "\$f"
ls -1t backups/netbox-*.sql.gz | tail -n +15 | xargs -r rm -f --
EOF
	chmod 700 "$nd/itkj/backup.sh"
	cat >/etc/systemd/system/itkj-netbox-backup.service <<EOF
[Unit]
Description=IT-Kajigger: dump NetBox's database
Requires=docker.service
After=docker.service

[Service]
Type=oneshot
ExecStart=$nd/itkj/backup.sh
EOF
	cat >/etc/systemd/system/itkj-netbox-backup.timer <<'EOF'
[Unit]
Description=IT-Kajigger: dump NetBox's database every night

[Timer]
OnCalendar=*-*-* 03:15:00
RandomizedDelaySec=30m
Persistent=true

[Install]
WantedBy=timers.target
EOF
	if ! opt_run "Turning on NetBox's nightly database dump" systemctl daemon-reload ||
		! opt_run "Turning on NetBox's nightly database dump" systemctl enable --now itkj-netbox-backup.timer ||
		! opt_run "Taking NetBox's first database dump" systemctl start itkj-netbox-backup.service; then
		DONE_LATER+=("NetBox's nightly database dump: see $LOG (systemctl status itkj-netbox-backup.timer).")
		return 0
	fi
	info "NetBox's database is dumped every night into $nd/backups (the newest 14 are kept)."
}

install_netbox() {
	local nd=$DIR/netbox sum code
	if [[ -e $nd ]]; then
		warn "$nd exists already; the script installs NetBox only into a new folder."
		return 1
	fi
	if ! try_download "https://codeload.github.com/netbox-community/netbox-docker/tar.gz/refs/tags/$NETBOX_DOCKER_VERSION" \
		"$TMP/netbox-docker.tar.gz"; then
		return 1
	fi
	sum=$(sha256sum "$TMP/netbox-docker.tar.gz")
	sum=${sum%% *}
	if [[ $sum != "$NETBOX_DOCKER_SHA256" ]]; then
		warn "The NetBox Docker source $NETBOX_DOCKER_VERSION is not the file the script expects (SHA-256 $sum)."
		return 1
	fi
	install -d -m 0750 "$nd"
	if ! tar -xzf "$TMP/netbox-docker.tar.gz" -C "$nd" --strip-components=1 2>>"$LOG" || [[ ! -f $nd/docker-compose.yml ]]; then
		warn "Could not unpack the NetBox Docker source."
		return 1
	fi
	rm -f "$TMP/netbox-docker.tar.gz"
	install -d -m 0700 "$nd/itkj"
	NB_PASSWORD=$(random_alnum 24) NB_KEY=$(random_alnum 12) NB_TOKEN=$(random_alnum 40)
	netbox_files
	CHANGES+=("installed NetBox in $nd")

	if ! docker network inspect itkj-netbox >/dev/null 2>&1; then
		if ! opt_run "Creating the network itkj-netbox" docker network create itkj-netbox; then return 1; fi
	fi
	write_override
	if ! opt_run "Connecting the server to NetBox's network" dc up -d || ! refresh_updater || ! server_answers 120; then
		warn "The server did not come back after joining NetBox's network." "See: cd $DIR && docker compose logs kajigger"
		return 1
	fi
	info "Downloading NetBox's images (about 1 GB) and starting it. Its first start sets up its database (several minutes)."
	if ! opt_run "Downloading NetBox's images" ndc pull --quiet || ! opt_run "Starting NetBox" ndc up -d; then return 1; fi
	if ! netbox_healthy 1200; then
		warn "NetBox did not report healthy within 20 minutes." "See: cd $nd && docker compose logs netbox"
		return 1
	fi
	info "NetBox runs; its web page is http://127.0.0.1:8000 on this host."

	# The token the first start created for the superuser.
	printf 'Authorization: Bearer nbt_%s.%s\n' "$NB_KEY" "$NB_TOKEN" >"$TMP/nb-auth"
	code=$(curl -sS --max-time 20 -o "$TMP/nb.out" -w '%{http_code}' -H "@$TMP/nb-auth" -H 'Accept: application/json' \
		http://127.0.0.1:8000/api/status/ 2>>"$LOG" || true)
	rm -f "$TMP/nb-auth"
	if [[ $code != 200 ]]; then
		warn "NetBox does not accept the API token made for it at its first start (HTTP ${code:-no answer})."
		return 1
	fi
	NETBOX_TOKEN="nbt_$NB_KEY.$NB_TOKEN"
	NB_KEY="" NB_TOKEN="" NB_PASSWORD=""

	# The first-start secrets are not needed again: NetBox keeps only a hash of the token, IT-Kajigger seals it.
	if ! env_del "$nd/itkj/netbox.env" SUPERUSER_PASSWORD || ! env_del "$nd/itkj/netbox.env" SUPERUSER_API_KEY ||
		! env_del "$nd/itkj/netbox.env" SUPERUSER_API_TOKEN || ! env_set "$nd/itkj/netbox.env" SKIP_SUPERUSER true; then
		return 1
	fi
	if ! opt_run "Restarting NetBox without its first-start settings" ndc up -d || ! netbox_healthy 600; then
		warn "NetBox did not come back after its restart." "See: cd $nd && docker compose logs netbox"
		return 1
	fi
	NETBOX_DONE=installed
	netbox_backup_timer
	if ((SESSION == 0)) || ! connect_netbox http://netbox:8080 http://localhost:8000; then
		DONE_LATER+=("Administration > NetBox: connect http://netbox:8080 with an API token made in NetBox.")
	fi
	NETBOX_TOKEN=""
}

# --- Let's Encrypt ---

cert_order() { # cert_order true|false: a test run against the staging service, or the real certificate
	local id st="" i
	printf '{"test": %s}' "$1" >"$TMP/body.json"
	if ! api POST /api/v1/system/https/orders "$TMP/body.json"; then
		warn "Starting the order failed: $(api_error)."
		return 1
	fi
	id=$(jq -r '.id // empty' "$TMP/api.out" 2>/dev/null || true)
	for ((i = 0; i < 150; i++)); do
		sleep 2
		if ! api GET "/api/v1/system/https/orders/$id"; then continue; fi
		st=$(jq -r '.status // empty' "$TMP/api.out" 2>/dev/null || true)
		if [[ $st != running && $st != pending ]]; then break; fi
	done
	cat "$TMP/api.out" >>"$LOG" 2>/dev/null || true
	printf '\n' >>"$LOG"
	if [[ $st == succeeded ]]; then return 0; fi
	if [[ $1 == true ]]; then
		warn "The test run did not succeed: $(jq -r '.error // "still running after 5 minutes"' "$TMP/api.out" 2>/dev/null)"
	else
		warn "The certificate order did not succeed: $(jq -r '.error // "still running after 5 minutes"' "$TMP/api.out" 2>/dev/null)"
	fi
	return 1
}

get_certificate() {
	local checks l
	if ((SESSION == 0)); then
		warn "Skipped: the administrator was not created, and the script needs that to get the certificate."
		return 1
	fi
	H=$HOST E=$LE_EMAIL jq -n '{names: [env.H], email: env.E, tos_agreed: true}' >"$TMP/body.json"
	if ! api PUT /api/v1/system/https/config "$TMP/body.json"; then
		warn "Saving the HTTPS settings failed: $(api_error)."
		return 1
	fi
	LE_SAVED=1
	info "Saved the HTTPS settings for $HOST${LE_EMAIL:+ (contact $LE_EMAIL)}; Let's Encrypt's terms are agreed."
	if ! api POST /api/v1/system/https/preflight; then
		warn "The setup check failed: $(api_error)."
		return 1
	fi
	checks=$(jq -r '.checks[]? | select(.status == "fail" or .status == "warning") | "\(.status): \(.text)"' \
		"$TMP/api.out" 2>/dev/null || true)
	if [[ -n $checks ]]; then
		info "The setup check says:"
		while IFS= read -r l; do info "  $l"; done <<<"$checks"
	fi
	if contains "$checks" '^fail:'; then
		warn "The setup check found a problem, so no certificate was requested."
		return 1
	fi
	info "Test run against Let's Encrypt's staging service."
	if ! cert_order true; then return 1; fi
	info "The test worked. Getting the certificate."
	if ! cert_order false; then return 1; fi
	info "Got the certificate. Switching the server to https."
	# The server switches only for a request that reached it over https at the new address: this one goes to
	# https://<name> on this host, so it shows the server answers that name with the new certificate.
	API_CODE=$(curl -sS --max-time 60 --resolve "$HOST:443:127.0.0.1" -o "$TMP/api.out" -w '%{http_code}' -X POST \
		-H 'X-Requested-With: kajigger' -H 'Content-Type: application/json' -H "@$TMP/cookie" \
		--data-binary '{"to": "https"}' "https://$HOST/api/v1/system/https/switch" 2>>"$LOG" || true)
	log "API POST https://$HOST/api/v1/system/https/switch: ${API_CODE:-no answer}"
	if [[ $API_CODE != 200 ]]; then
		warn "Switching to https failed: $(api_error)."
		return 1
	fi
	SESSION=0 # the switch signs out the sessions that began over http, this one too
	rm -f "$TMP/cookie"
	PUBLIC_URL="https://$HOST"
	LE_DONE=1
	CHANGES+=("got a Let's Encrypt certificate and switched to https")
	info "The server's address is https://$HOST now. Browsers and agents move there by themselves."
}

run_optional_steps() {
	if [[ $ADMIN == yes ]]; then
		step "The first administrator"
		create_admin || true
	fi
	if [[ $REMOTE == yes ]]; then
		step "ITKJ Remote servers"
		if ! install_remote; then
			DONE_LATER+=("ITKJ Remote: see $LOG, then run the script again with --remote yes, or follow remote/server/README.md.")
		fi
	fi
	case $NETBOX in
	install)
		step "NetBox"
		if ! install_netbox; then
			if [[ -z $NETBOX_DONE ]]; then DONE_LATER+=("NetBox: see $LOG. Remove $DIR/netbox before trying again."); fi
		fi
		;;
	existing)
		step "NetBox"
		if ((SESSION == 0)); then warn "Skipped: the administrator was not created, and connecting NetBox needs that."; fi
		if ((SESSION == 0)) || ! connect_netbox "$NETBOX_URL" ""; then
			DONE_LATER+=("Administration > NetBox: connect $NETBOX_URL.")
		fi
		;;
	esac
	NETBOX_TOKEN=""
	if [[ $LETSENCRYPT == now ]]; then
		step "Let's Encrypt"
		get_certificate || true
	fi
	end_session
}

# ---------------------------------------------------------------------------------------------------------------------
# The end

show_secrets() {
	local key nb=$DIR/netbox/itkj/admin-password
	if ((GENERATED_KEY == 0)) && [[ $NETBOX_DONE != installed ]]; then return 0; fi
	if ((GENERATED_KEY)); then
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
	fi
	if [[ $NETBOX_DONE == installed && -s $nb ]]; then
		printf "\n%s==> NetBox's administrator%s\n\n" "$BOLD" "$RESET"
		if [[ -t 1 ]]; then
			printf '    User admin, password %s\n\n' "$(first_line "$nb")"
			printf '    It is also in %s (readable by root only). Store it with the master key.\n' "$nb"
		else
			printf '    User admin. The password is not printed here; show it with: sudo cat %s\n' "$nb"
			printf '    Store it with the master key.\n'
		fi
	fi
	if ((INTERACTIVE)) && [[ -t 1 ]]; then
		printf '\n' >/dev/tty
		if ((GENERATED_KEY)) && [[ $NETBOX_DONE == installed ]]; then
			ask "Press Enter when both are stored"
		else
			ask "Press Enter when it is stored"
		fi
	fi
}

next_item() { # next_item LINE...: a numbered item of the summary's "Next" list
	printf '    %d. %s\n' "$NEXT_N" "$1"
	shift
	local l
	for l in "$@"; do printf '       %s\n' "$l"; done
	NEXT_N=$((NEXT_N + 1))
}

# first_run_item: the summary's item about the first-run page while nobody has set the server up. The code is printed
# like the master key: not into the log, and only to a terminal.
first_run_item() {
	local what="create the first administrator" cmd="cd $DIR && docker compose exec kajigger /app/kajigger setup-code"
	if [[ -n $MASTER_KEY_FILE ]]; then what="restore the old server's backup (Restore a backup)"; fi
	case $FIRST_RUN in
	"done") return 0 ;;
	open)
		next_item "Open $PUBLIC_URL now and $what. Until someone" \
			"does, anyone who reaches that page can."
		;;
	closed)
		next_item "This server was set up before, but it has no accounts now, so nobody can sign in. This says how to" \
			"open its first-run page again: $cmd"
		;;
	*)
		if [[ -n $SETUP_CODE && -t 1 ]]; then
			next_item "Open $PUBLIC_URL and $what. The page asks for" \
				"this server's setup code: ${BOLD}$SETUP_CODE${RESET}" \
				"To see the code again: $cmd"
		else
			next_item "Open $PUBLIC_URL and $what. The page asks for" \
				"this server's setup code. To see it: $cmd"
		fi
		;;
	esac
}

summary() {
	local c item
	NEXT_N=1
	read_first_run
	if ((EXISTING)); then
		step "IT-Kajigger $VERSION is running"
		if ((${#CHANGES[@]} == 0)); then
			info "Nothing needed changing."
		else
			for c in "${CHANGES[@]}"; do info "Changed: $c."; done
		fi
		info "" "Address:   $PUBLIC_URL" "Settings:  $DIR/.env (readable by root only)" "Log:       $LOG" "" \
			"Updates:   Administration > Server updates installs new releases, after a backup."
		for item in "${DONE_LATER[@]}"; do info "Left to do: $item"; done
		if [[ -n $FIRST_RUN && $FIRST_RUN != "done" ]]; then
			printf '\n    Next:\n'
			first_run_item
		fi
		show_secrets
		return 0
	fi

	step "IT-Kajigger $VERSION is installed and running"
	info "Address:   $PUBLIC_URL" \
		"Settings:  $DIR/.env (readable by root only), next to docker-compose.yml" \
		"Log:       $LOG"
	if ((ADMIN_DONE)); then info "Sign in:   $ADMIN_EMAIL"; fi
	if ((REMOTE_DONE)); then
		info "Remote:    the ITKJ Remote servers run from $DIR/remote:" \
			"           rendezvous $HOST:21116, relay $HOST:21117."
	fi
	if [[ $NETBOX_DONE == installed ]]; then
		info "NetBox:    runs from $DIR/netbox. Its web page is local to this host; open it through an SSH tunnel:" \
			"           ssh -L 8000:127.0.0.1:8000 <you>@$HOST, then http://localhost:8000 (user admin)."
	elif ((NETBOX_CONNECTED)); then
		info "NetBox:    connected to $NETBOX_URL."
	fi
	printf '\n    Next:\n'
	if ((ADMIN_DONE == 0)); then first_run_item; fi
	case $HTTPS_MODE in
	builtin)
		if ((LE_SAVED && LE_DONE == 0)); then
			next_item "Administration > HTTPS has the name${LE_EMAIL:+, the email,} and your agreement to Let's Encrypt's terms." \
				"Fix what the Let's Encrypt step above found, then run Check setup, Test run, and Get certificate" \
				"there, and switch to https. Until then the server answers https with a temporary certificate."
		elif ((LE_DONE == 0)); then
			next_item "Administration > HTTPS: enter $HOST and an email address for Let's Encrypt, run Check setup" \
				"(it tests ports 80 and 443 from the outside), then Test run and Get certificate, and switch to" \
				"https from the link it shows. Until then the server answers https with a temporary certificate."
		fi
		;;
	proxy)
		if [[ $(published_http_port) == 127.0.0.1:* ]]; then
			next_item "Point the reverse proxy at http://127.0.0.1:8080. It must set or append X-Forwarded-For, set" \
				"X-Forwarded-Proto, allow WebSocket upgrades on /agent/v1/ws, and pass /remote/v1/ to the server for" \
				"remote access (README, \"Install\")."
		else
			next_item "Point the reverse proxy at http://<this host>:8080. It must set or append X-Forwarded-For, set" \
				"X-Forwarded-Proto, allow WebSocket upgrades on /agent/v1/ws, and pass /remote/v1/ to the server for" \
				"remote access (README, \"Install\")."
			next_item "Port 8080 is plain http on every address of this host, and Docker publishes it past ufw and" \
				"firewalld: allow it only from the proxy in a firewall in front of this host."
		fi
		;;
	http)
		next_item "This is plain http. For production, give the server a DNS name and get a certificate in" \
			"Administration > HTTPS (docs/https.md)."
		;;
	esac
	for item in "${DONE_LATER[@]}"; do next_item "$item"; done
	next_item "Backups run every night into $DIR/backups. Copy them off this host: Administration > Server" \
		"backups sends them to S3-compatible storage or over SFTP."
	if [[ $NETBOX_DONE == installed ]]; then
		next_item "NetBox is not in those backups: its database is dumped every night into $DIR/netbox/backups," \
			"so copy that folder off too. NetBox is updated with its own steps (README.md in $DIR/netbox)."
	fi
	if ((REMOTE_DONE)); then
		next_item "Keep a copy of $DIR/remote/data/id_ed25519 and id_ed25519.pub off this host: with a new key" \
			"pair, every device and viewer needs the new key."
	fi
	next_item "Updates: Administration > Server updates installs new releases with one click, after a backup."
	if ((${#OPEN_PORTS[@]})); then
		printf "\n    Ports to open in any firewall in front of this host (a cloud provider's, a router): %s\n" "${OPEN_PORTS[*]}"
		if [[ -n $FW ]]; then
			printf '    Docker publishes its ports past %s, so the rules there do not decide this on their own.\n' "$FW"
		fi
	fi
	if [[ -n $MASTER_KEY_FILE ]]; then
		printf "\n    The master key from %s is in .env: the first-run page can restore that server's backups.\n" "$MASTER_KEY_FILE"
	fi
	show_secrets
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
		gather_options
		ask_firewall
		confirm
	fi

	step "Prerequisites"
	install_prerequisites
	check_clock
	setup_swap
	setup_host_updates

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
	report_selinux
	write_override

	step "Starting IT-Kajigger"
	start_stack
	check_public_url

	if ((EXISTING == 0)); then
		run_optional_steps
	else
		if [[ -d $DIR/remote ]]; then
			step "ITKJ Remote servers"
			update_remote || true
		elif [[ $REMOTE == yes ]]; then
			step "ITKJ Remote servers"
			if ! install_remote; then DONE_LATER+=("ITKJ Remote: see $LOG, then run the script again with --remote yes."); fi
		fi
		if [[ -d $DIR/netbox ]]; then
			step "NetBox"
			update_netbox || true
		fi
	fi
	summary
}

# Everything runs from here, so a download cut short runs nothing.
main "$@"
