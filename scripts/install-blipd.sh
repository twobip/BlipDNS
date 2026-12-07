#!/usr/bin/env bash
#
# install-blipd.sh — install the BlipDNS resolver daemon (blipd)
# and set up a systemd service for blipd.
#
# Usage:  download this script from a pinned release tag, inspect it, then run
#         sudo bash install-blipd.sh
# Optional: append --install-deps to install prerequisites (curl, CA certs) first.
#           append --build-from-source to clone + build instead of downloading a release binary.
#
# Do not pipe a moving master URL to root: the script embeds the release
# signature trust anchor, so the pipe trusts the mirror before verification.
#   curl -fsSL --proto '=https' --tlsv1.2 \
#     https://raw.githubusercontent.com/twobip/BlipDNS/master/scripts/install-blipd.sh -o /tmp/install-blipd.sh
#   # verify: compare sha256 against the value published for the release/tag,
#   # or `git show master:scripts/install-blipd.sh | sha256sum` from a clone,
#   # then inspect before running:
#   sudo bash /tmp/install-blipd.sh --install-deps
#
set -euo pipefail
umask 077

REPO="github.com/twobip/BlipDNS"
BIN_DIR="${BIN_DIR:-/usr/local/bin}"
CONFIG_DIR="${CONFIG_DIR:-/etc/blipd}"
STATE_DIR="${STATE_DIR:-/var/lib/blipd}"
# Go build caches for a source install. Created unconditionally below
# because the systemd unit names it in ReadWritePaths.
CACHE_DIR="${CACHE_DIR:-/var/cache/blipd-update}"
SYSTEMD_DIR="${SYSTEMD_DIR:-/etc/systemd/system}"
SERVICE_NAME="blipd"
BASE_URL="https://github.com/twobip/BlipDNS/releases/download"
RAW_BASE="https://raw.githubusercontent.com/twobip/BlipDNS"

# --- helpers -----------------------------------------------------------------
log()  { echo "[install-blipd] $*"; }
err()  { echo "[install-blipd] ERROR: $*" >&2; exit 1; }

# Release signing (finding 4): SHA256SUMS is signed with an ed25519 key
# (ssh-keygen -Y sign, namespace below). The public half is embedded here,
# copied from scripts/blipd-install.sh, so every asset — including the
# root-executed helpers — verifies against the SIGNED sums before install.
SIGN_IDENTITY="release@blipdns"
SIGN_NAMESPACE="blipdns-release"
SIGNING_ALLOWED='release@blipdns ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAllzM9gHKiNT3JLmP4nj0VgS68IBkFVsP6OIirPEm2V BlipDNS release signing (GitHub Actions)'

# verify_sums_sig <dir> — verify dir/SHA256SUMS against dir/SHA256SUMS.sig.
# Fail closed: a missing or bad signature refuses the install.
#
# ssh-keygen (openssh-client) is checked HERE, not at script load: a slim
# image without it must still reach --install-deps installing it instead of
# dying before any dependency work runs.
verify_sums_sig() {
  command -v ssh-keygen >/dev/null 2>&1 \
    || err "ssh-keygen is required to verify release signatures; install openssh-client (openssh-clients on RHEL/Fedora) and run this script again"
  [ -f "$1/SHA256SUMS" ] || err "SHA256SUMS missing — refusing to install"
  [ -f "$1/SHA256SUMS.sig" ] || err "SHA256SUMS.sig missing — release is not signed — refusing to install"
  _signers="$(mktemp)" || err "cannot create signers scratch file"
  printf '%s\n' "$SIGNING_ALLOWED" > "$_signers"
  ssh-keygen -Y verify -f "$_signers" -I "$SIGN_IDENTITY" -n "$SIGN_NAMESPACE" -s "$1/SHA256SUMS.sig" < "$1/SHA256SUMS" \
    || { rm -f "$_signers"; err "SHA256SUMS signature verification FAILED — refusing to install"; }
  rm -f "$_signers"
}

usage() {
  cat <<'EOF'
Usage: install-blipd.sh [stable|dev|vX.Y.Z] [--install-deps] [--build-from-source]

Installs blipd from a pre-built GitHub release binary (default) or from source.
  stable|dev|vX.Y.Z  Release channel or explicit version (default: stable)
  --install-deps      Install prerequisites (curl, CA certs; plus Git/Go when building)
  --build-from-source Clone and build from source instead of downloading a release binary
EOF
}

# --- arguments ---------------------------------------------------------------
INSTALL_DEPS=0
BUILD_FROM_SOURCE=0
INSTALL=""
for ARG in "$@"; do
  case "$ARG" in
    --install-deps)
      INSTALL_DEPS=1
      ;;
    --build-from-source)
      BUILD_FROM_SOURCE=1
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    -* )
      err "unknown option: $ARG (use --help for usage)"
      ;;
    *)
      [ -z "$INSTALL" ] || err "only one version or branch may be specified"
      INSTALL="$ARG"
      ;;
  esac
done

GO_REQUIRED_VERSION="1.27.4"
GO_INSTALL_DIR="/usr/local/go-blipdns-${GO_REQUIRED_VERSION}"
GO_TMPDIR=""

cleanup_go_tmp() {
  if [ -n "${GO_TMPDIR:-}" ]; then
    rm -rf "$GO_TMPDIR"
    GO_TMPDIR=""
  fi
}

install_dependencies() {
  # ssh-keygen verifies the release signature (verify_sums_sig). RHEL/Fedora
  # ship it as openssh-clients, Arch as openssh.
  local ssh_pkg="openssh-client"
  if command -v dnf >/dev/null 2>&1 || command -v yum >/dev/null 2>&1; then
    ssh_pkg="openssh-clients"
  elif command -v pacman >/dev/null 2>&1; then
    ssh_pkg="openssh"
  elif command -v zypper >/dev/null 2>&1; then
    # openSUSE's client split is not uniform across releases; skip the guess
    # rather than break --install-deps with a name that does not resolve (the
    # use-site check still reports what is missing).
    ssh_pkg=""
  fi
  local packages="ca-certificates curl $ssh_pkg"
  local go_needed=0
  if [ "$BUILD_FROM_SOURCE" -eq 1 ]; then
    packages="git ca-certificates curl jq $ssh_pkg"
    go_needed=1
    if dedicated_go_is_supported || { command -v go >/dev/null 2>&1 && go_is_supported; }; then
      go_needed=0
      log "reusing an existing supported Go installation"
    fi
  fi
  log "installing dependencies: $packages$( [ "$go_needed" -eq 1 ] && echo ' and Go' )"
  if command -v apt-get >/dev/null 2>&1; then
    apt-get update
    if [ "$go_needed" -eq 1 ]; then
      DEBIAN_FRONTEND=noninteractive apt-get install -y $packages golang-go
    else
      DEBIAN_FRONTEND=noninteractive apt-get install -y $packages
    fi
  elif command -v dnf >/dev/null 2>&1; then
    if [ "$go_needed" -eq 1 ]; then
      dnf install -y $packages golang
    else
      dnf install -y $packages
    fi
  elif command -v yum >/dev/null 2>&1; then
    if [ "$go_needed" -eq 1 ]; then
      yum install -y $packages golang
    else
      yum install -y $packages
    fi
  elif command -v apk >/dev/null 2>&1; then
    if [ "$go_needed" -eq 1 ]; then
      apk add --no-cache $packages go
    else
      apk add --no-cache $packages
    fi
  elif command -v pacman >/dev/null 2>&1; then
    if [ "$go_needed" -eq 1 ]; then
      pacman -S --noconfirm $packages go
    else
      pacman -S --noconfirm $packages
    fi
  elif command -v zypper >/dev/null 2>&1; then
    if [ "$go_needed" -eq 1 ]; then
      zypper --non-interactive install $packages go
    else
      zypper --non-interactive install $packages
    fi
  else
    err "--install-deps was requested, but no supported package manager was found"
  fi
}

generate_admin_token() {
  local token
  command -v od >/dev/null 2>&1 || err "od is required to generate a secure admin token"
  token="$(od -An -N32 -tx1 /dev/urandom | tr -d '[:space:]')"
  [ "${#token}" -eq 64 ] || err "failed to generate a secure admin token"
  printf '%s' "$token"
}

install_git() {
  if command -v git >/dev/null 2>&1; then
    return
  fi
  log "git is not installed — attempting to install it"
  if command -v apt-get >/dev/null 2>&1; then
    apt-get update
    DEBIAN_FRONTEND=noninteractive apt-get install -y git
  elif command -v dnf >/dev/null 2>&1; then
    dnf install -y git
  elif command -v yum >/dev/null 2>&1; then
    yum install -y git
  elif command -v apk >/dev/null 2>&1; then
    apk add --no-cache git
  elif command -v pacman >/dev/null 2>&1; then
    pacman -S --noconfirm git
  elif command -v zypper >/dev/null 2>&1; then
    zypper --non-interactive install git
  else
    err "git is not installed and no supported package manager was found; install Git and run this script again"
  fi
  command -v git >/dev/null 2>&1 || err "Git installation failed; install Git and run this script again"
}

# Return success only when the installed Go version is at least
# GO_REQUIRED_VERSION, patch included: GO-2026-6859 fixed a net/http crash in
# go1.27.4 (MaxBytesReader header race, reachable from blipd's DoH/management
# handlers), so 1.27.3 must not pass this guard.
go_version_is_supported() {
  local version major minor patch req_major req_minor req_patch
  version="$1"
  [[ "$version" =~ go([0-9]+)\.([0-9]+)(\.([0-9]+))? ]] || return 1
  major="${BASH_REMATCH[1]}"
  minor="${BASH_REMATCH[2]}"
  patch="${BASH_REMATCH[4]:-0}"
  IFS=. read -r req_major req_minor req_patch <<< "$GO_REQUIRED_VERSION"
  if [ "$major" -gt "$req_major" ]; then return 0; fi
  if [ "$major" -lt "$req_major" ]; then return 1; fi
  if [ "$minor" -gt "$req_minor" ]; then return 0; fi
  if [ "$minor" -lt "$req_minor" ]; then return 1; fi
  [ "$patch" -ge "$req_patch" ]
}

go_is_supported() {
  go_version_is_supported "$(go version 2>/dev/null)"
}

dedicated_go_is_supported() {
  [ -x "$GO_INSTALL_DIR/bin/go" ] || return 1
  go_version_is_supported "$($GO_INSTALL_DIR/bin/go version 2>/dev/null)"
}

use_dedicated_go() {
  export PATH="$GO_INSTALL_DIR/bin:$PATH"
  hash -r
}

install_go_from_archive() {
  local arch archive archive_name metadata expected actual

  # Reuse the dedicated Go installation from a previous run before doing any
  # network work. This is especially important when the distro Go is too old.
  if dedicated_go_is_supported; then
    use_dedicated_go
    if go_is_supported; then
      log "reusing Go installation at $GO_INSTALL_DIR"
      return
    fi
  fi

  case "$(uname -m)" in
    x86_64) arch="amd64" ;;
    aarch64|arm64) arch="arm64" ;;
    armv6l|armv7l) arch="armv6l" ;;
    i386|i686) arch="386" ;;
    ppc64le) arch="ppc64le" ;;
    s390x) arch="s390x" ;;
    riscv64) arch="riscv64" ;;
    loongarch64) arch="loong64" ;;
    *) err "cannot install Go ${GO_REQUIRED_VERSION}: unsupported Linux architecture $(uname -m)" ;;
  esac
  command -v curl >/dev/null 2>&1 || err "curl is required to install Go ${GO_REQUIRED_VERSION}; install curl and run this script again"
  command -v sha256sum >/dev/null 2>&1 || err "sha256sum is required to verify Go; install coreutils and run this script again"

  GO_TMPDIR="$(mktemp -d)"
  trap cleanup_go_tmp EXIT
  command -v jq >/dev/null 2>&1 || err "jq is required to verify Go metadata; rerun with --install-deps"
  archive_name="go${GO_REQUIRED_VERSION}.linux-${arch}.tar.gz"
  archive="$GO_TMPDIR/$archive_name"
  metadata="$GO_TMPDIR/go.json"
  log "installing Go ${GO_REQUIRED_VERSION} from the official Go archive"
  if ! curl -fL --proto '=https' --tlsv1.2 "https://go.dev/dl/$archive_name" -o "$archive"; then
    err "failed to download Go ${GO_REQUIRED_VERSION} for Linux/$arch"
  fi
  if ! curl -fsSL --proto '=https' --tlsv1.2 "https://go.dev/dl/?mode=json&include=all" -o "$metadata"; then
    err "failed to download Go checksum metadata"
  fi
  if ! expected="$(jq -er --arg file "$archive_name" 'first(.[] | .files[]? | select(.filename == $file) | .sha256)' "$metadata")"; then
    err "Go archive checksum metadata was not found"
  fi
  actual="$(sha256sum "$archive" | awk '{print $1}')"
  if [ "$expected" != "$actual" ]; then
    err "Go archive checksum verification failed"
  fi

  rm -rf "$GO_INSTALL_DIR"
  mkdir -p "$GO_INSTALL_DIR"
  if ! tar -xzf "$archive" -C "$GO_INSTALL_DIR" --strip-components=1; then
    rm -rf "$GO_INSTALL_DIR"
    err "failed to extract Go ${GO_REQUIRED_VERSION}"
  fi
  export PATH="$GO_INSTALL_DIR/bin:$PATH"
  hash -r
  cleanup_go_tmp
}

require_go() {
  if dedicated_go_is_supported; then
    use_dedicated_go
  elif ! command -v go >/dev/null 2>&1; then
    if [ "$INSTALL_DEPS" -eq 1 ]; then
      install_go_from_archive
    else
      err "Go is not installed. Install Go ${GO_REQUIRED_VERSION}+ first: https://go.dev/dl/ (or rerun with --install-deps)"
    fi
  elif ! go_is_supported; then
    if [ "$INSTALL_DEPS" -eq 1 ]; then
      install_go_from_archive
    else
      err "Go ${GO_REQUIRED_VERSION}+ is required; found $(go version 2>/dev/null). Install a newer Go version: https://go.dev/dl/ (or rerun with --install-deps)"
    fi
  fi
  go_is_supported || err "Go ${GO_REQUIRED_VERSION}+ installation failed"
  log "using $(go version)"
}

# --- sanity ------------------------------------------------------------------
[ "$(id -u)" -eq 0 ] || err "this script must be run as root (use sudo)"

if [ "$BUILD_FROM_SOURCE" -eq 1 ]; then
  [ "$INSTALL_DEPS" -eq 1 ] && install_dependencies
  install_git
  require_go
else
  # Download path needs curl, sha256sum (coreutils) and ssh-keygen (release
  # signature) — no Go, no git. Install deps when any of them is missing, so a
  # slim image can bootstrap with --install-deps instead of failing at the
  # signature check after the download.
  command -v sha256sum >/dev/null 2>&1 || err "sha256sum (coreutils) is required; install coreutils and rerun"
  if [ "$INSTALL_DEPS" -eq 1 ] && { ! command -v curl >/dev/null 2>&1 || ! command -v ssh-keygen >/dev/null 2>&1; }; then
    install_dependencies
  fi
  command -v curl >/dev/null 2>&1 || err "curl is required to download the release binary; install curl or rerun with --install-deps"
fi

# --- resolve release channel / tag ------------------------------------------
if [ -z "$INSTALL" ]; then
  CHANNEL="stable"
else
  CHANNEL="$INSTALL"
fi

case "$CHANNEL" in
  stable|master)
    # Finding 10: validate the VERSION payload before turning it into a
    # download URL or clone ref (same regex as blipd-update.sh).
    STABLE_VER="$(curl -fsSL --proto '=https' --tlsv1.2 "$RAW_BASE/master/VERSION" || err "could not read the current stable version from GitHub")"
    [[ "$STABLE_VER" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || err "invalid VERSION from GitHub: $STABLE_VER"
    TAG="v$STABLE_VER"
    # Clone the immutable tag, not the moving master branch: an unreviewed
    # push to master must not change what "install stable" puts on root boxes.
    REF="$TAG" ;;
  dev)
    REF="master"
    TAG="dev-latest" ;;
  v*)
    REF="$CHANNEL"
    TAG="$CHANNEL" ;;
  *)
    err "unknown release: $CHANNEL (use stable, dev, or vX.Y.Z)" ;;
esac

# --- obtain the binary (download, or clone + build) -------------------------
TMPDIR="$(mktemp -d)"
trap 'rm -rf "$TMPDIR"' EXIT

# fetch_verified <tag> <asset> <destfile> — download one asset, verify the
# release signature over SHA256SUMS (embedded key, fail closed), then bind
# the asset to its hash from the sums before installing. A missing .sig
# refuses the install: checksum-only fallback would let a mirror serve a
# matching tampered binary+checksums pair. Set RELEASE_SIGNING_KEY in CI.
fetch_verified() {
  local tag="$1" asset="$2" dest="$3" expected actual staged
  # Stage under a mktemp name, never $TMPDIR/$asset: a dest inside TMPDIR
  # with the asset's basename (e.g. the systemd unit) would otherwise make
  # the final install a same-file no-op-turned-error.
  staged="$(mktemp "$TMPDIR/stage-XXXXXX")" || err "mktemp failed"
  curl -fL --proto '=https' --tlsv1.2 "$BASE_URL/$tag/$asset" -o "$staged" || err "download failed: $BASE_URL/$tag/$asset"
  curl -fsSL --proto '=https' --tlsv1.2 "$BASE_URL/$tag/SHA256SUMS" -o "$TMPDIR/SHA256SUMS" || err "download failed: SHA256SUMS"
  if curl -fsSL --proto '=https' --tlsv1.2 "$BASE_URL/$tag/SHA256SUMS.sig" -o "$TMPDIR/SHA256SUMS.sig"; then
    verify_sums_sig "$TMPDIR"
  else
    err "no SHA256SUMS.sig for $tag — unsigned release, refusing to install (set RELEASE_SIGNING_KEY in CI)"
  fi
  expected="$(awk -v a="$asset" '$2==a {print $1; exit}' "$TMPDIR/SHA256SUMS")"
  [ -n "$expected" ] || err "no checksum entry for $asset in SHA256SUMS"
  actual="$(sha256sum "$staged" | awk '{print $1}')"
  [ "$expected" = "$actual" ] || err "checksum verification FAILED for $asset — refusing to install"
  install -m 0755 "$staged" "$dest"
  rm -f "$TMPDIR/SHA256SUMS" "$TMPDIR/SHA256SUMS.sig"
}

if [ "$BUILD_FROM_SOURCE" -eq 1 ]; then
  # /root may be read-only (containers/LXC); keep Go caches somewhere writable.
  mkdir -p "$CACHE_DIR/gomod" "$CACHE_DIR/gocache" "$CACHE_DIR/gopath"
  export GOMODCACHE="$CACHE_DIR/gomod"
  export GOCACHE="$CACHE_DIR/gocache"
  export GOPATH="$CACHE_DIR/gopath"

  # M13: pin the clone. REF is allow-listed by the channel case above
  # (immutable vX.Y.Z tag for stable/pins; master only for dev); refuse an
  # default branch implicitly. Fail hard when the pinned ref cannot be
  # fetched — never fall back to an unpinned default branch (H2: the fallback
  # would silently install unaudited code when the pin is unavailable).
  [ -n "${REF:-}" ] || err "internal error: empty REF — refusing to clone"
  log "cloning $REPO @ $REF"
  git clone --depth 1 --branch "$REF" \
    "https://${REPO}.git" "$TMPDIR/src" || \
    err "failed to clone $REPO @ $REF (refusing unpinned fallback)"
  # Log the pinned commit so installs are auditable.
  log "pinned to commit $(git -C "$TMPDIR/src" rev-parse HEAD)"
  # Best-effort signed-tag check for version pins (warn-only: release tags
  # are not currently signed; the SHA256SUMS checksum is the enforcement).
  if [[ "$REF" == v* ]]; then
    git -C "$TMPDIR/src" verify-tag "$REF" 2>/dev/null \
      && log "verified tag signature for $REF" \
      || log "warning: tag $REF has no verifiable signature (checksum verification still applies)"
  fi

  cd "$TMPDIR/src"
  log "building blipd (first build can take a few minutes — package list below shows progress)"
  go build -trimpath -pgo=auto -v -ldflags "-X main.version=$(cat VERSION)" -o "$TMPDIR/blipd" ./cmd/blipd
else
  log "downloading blipd-linux-amd64 from release $TAG"
  curl -fL --proto '=https' --tlsv1.2 "$BASE_URL/$TAG/blipd-linux-amd64" -o "$TMPDIR/blipd" \
    || err "download failed: $BASE_URL/$TAG/blipd-linux-amd64"
  curl -fsSL --proto '=https' --tlsv1.2 "$BASE_URL/$TAG/SHA256SUMS" -o "$TMPDIR/SHA256SUMS" \
    || err "download failed: SHA256SUMS"
  curl -fsSL --proto '=https' --tlsv1.2 "$BASE_URL/$TAG/SHA256SUMS.sig" -o "$TMPDIR/SHA256SUMS.sig" \
    || err "download failed: SHA256SUMS.sig — unsigned release, refusing to install"
  log "verifying signature and checksum"
  verify_sums_sig "$TMPDIR"
  expected="$(awk '$2=="blipd-linux-amd64" {print $1; exit}' "$TMPDIR/SHA256SUMS")"
  [ -n "$expected" ] || err "no checksum entry for blipd-linux-amd64 in SHA256SUMS"
  actual="$(sha256sum "$TMPDIR/blipd" | awk '{print $1}')"
  [ "$expected" = "$actual" ] || err "checksum verification FAILED for blipd-linux-amd64 — refusing to install"
  log "checksum verified"
fi

# --- install binary ----------------------------------------------------------
log "installing binary to $BIN_DIR"
install -m 0755 "$TMPDIR/blipd" "$BIN_DIR/blipd"

# Install the self-updater helpers. From a source build they come out of the
# clone; from a release they are fetched from the pinned ref over HTTPS.
if [ "$BUILD_FROM_SOURCE" -eq 1 ]; then
  install -m 0755 "$TMPDIR/src/scripts/blipd-update.sh" /usr/local/sbin/blipd-update
  install -m 0755 "$TMPDIR/src/scripts/blipd-install.sh" /usr/local/sbin/blipd-install
  install -m 0755 "$TMPDIR/src/scripts/blipd-keepalived.sh" /usr/local/sbin/blipd-keepalived
else
  # Same as blipc: the install helper runs as root, so fetch it through
  # SHA256SUMS verification like the binary (see release.yml assets).
  fetch_verified "$TAG" blipd-update.sh /usr/local/sbin/blipd-update
  fetch_verified "$TAG" blipd-install.sh /usr/local/sbin/blipd-install
  fetch_verified "$TAG" blipd-keepalived.sh /usr/local/sbin/blipd-keepalived
  chmod 0755 /usr/local/sbin/blipd-update /usr/local/sbin/blipd-install /usr/local/sbin/blipd-keepalived
fi
# Only the install helper is allowed to run as root; the download (blipd-update)
# runs unprivileged as the blip service user.

log "ensuring system user 'blip'"
if ! id blip >/dev/null 2>&1; then
  useradd --system --no-create-home --shell /usr/sbin/nologin blip
fi

cat > /etc/sudoers.d/blipd-install <<'EOF'
Defaults:blip env_keep += "EXPECTED_SHA256"
# Fixed root-owned search path for every command the root helpers run.
# Without this (when /etc/sudoers has no system-wide secure_path) sudo keeps
# the caller's PATH, so a compromised blip account could shadow ssh-keygen,
# sha256sum or systemctl. The helpers also pin PATH themselves; this covers
# any future command added to them. Applies to all of blip's sudo invocations.
Defaults:blip secure_path="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
blip ALL=(root) NOPASSWD: /usr/local/sbin/blipd-install /var/lib/blipd/update/blipd.new
EOF
chmod 0440 /etc/sudoers.d/blipd-install
visudo -cf /etc/sudoers.d/blipd-install
cat > /etc/sudoers.d/blipd-restart <<'EOF'
blip ALL=(root) NOPASSWD: /usr/bin/systemctl restart blipd.service
EOF
chmod 0440 /etc/sudoers.d/blipd-restart
visudo -cf /etc/sudoers.d/blipd-restart

# HA config is applied by a root-owned helper that accepts structured fields
# only and renders the fixed keepalived template itself. Do NOT grant the
# service account a raw keepalived reload: keepalived executes vrrp_script /
# notify_* as root, and a service-writable config would be a service→root
# escalation path.
cat > /etc/sudoers.d/blipd-keepalived <<'EOF'
blip ALL=(root) NOPASSWD: /usr/local/sbin/blipd-keepalived
EOF
chmod 0440 /etc/sudoers.d/blipd-keepalived
visudo -cf /etc/sudoers.d/blipd-keepalived

# --- config / state dirs -----------------------------------------------------
log "creating config and state directories"
mkdir -p "$CONFIG_DIR" "$STATE_DIR" "$CACHE_DIR" /etc/keepalived
chmod 700 "$CONFIG_DIR" "$STATE_DIR"

# The root helper writes /etc/keepalived/keepalived.conf itself. Remove the
# legacy symlink to the old service-writable path: keeping it would point
# keepalived back at a file the blip user can rewrite (service→root path).
if [ -L /etc/keepalived/keepalived.conf ]; then
  rm -f /etc/keepalived/keepalived.conf
fi
chmod 0755 /etc/keepalived

# Create a default config if none exists.
if [ ! -f "$CONFIG_DIR/blipd.yaml" ]; then
  ADMIN_TOKEN="$(generate_admin_token)"
  log "writing default config to $CONFIG_DIR/blipd.yaml with a generated admin token"
  cat > "$CONFIG_DIR/blipd.yaml" <<'EOF'
# BlipDNS resolver configuration
# See: https://github.com/twobip/BlipDNS
#
# dns_addr: address for classic DNS (UDP + TCP)
# doh_addr: address for DNS-over-HTTPS (HTTPS)
# admin_addr / admin_token: management API (used by the controller)
# NOTE: give this host and your controller static IPs (or DHCP reservations).
# Claim-code adoption pins the management API to the adopting controller's IP;
# if the controller's IP later changes, reset adoption box-locally
# (POST /api/v1/adopt/reset via 127.0.0.1) and re-adopt.
dns_addr: "0.0.0.0:53"
# H4: loopback-first defaults. dns_addr stays wildcard (DNS must serve the
# LAN), but the management API and DoH bind to loopback. To expose them,
# change to 0.0.0.0 only on a trusted mgmt LAN: blipd logs a loud startup
# warning for non-loopback listeners (there is no ack flag — the warning
# is the control), so confirm you see it and restrict the LAN accordingly.
doh_addr: "127.0.0.1:443"
doh_tls: true
admin_addr: "127.0.0.1:8444"
admin_token: "__BLIP_ADMIN_TOKEN__"
# Local admin socket (passwordless box-local admin via file permissions;
# `sudo blipctl --socket /var/lib/blipd/blipd.sock health`). "" disables it.
admin_socket: "/var/lib/blipd/blipd.sock"
upstream: "udp://1.1.1.1:53 https://1.1.1.1/dns-query"
cache_size: 10000
# Recursion ACL: only these clients may recurse. dns_addr stays wildcard (DNS
# must serve the LAN), so this list is the open-resolver guard — loopback +
# RFC1918 + ULA covers every legitimate local client. To serve recursion to
# the whole internet instead, empty this list AND set open_recursion: true
# (blipd refuses to start with an empty list on a non-loopback bind without
# that explicit ack).
allowed_networks:
  - "127.0.0.0/8"
  - "::1/128"
  - "10.0.0.0/8"
  - "172.16.0.0/12"
  - "192.168.0.0/16"
  - "fc00::/7"
open_recursion: false
# Per-client DNS query rate limit (queries/sec; burst autos to the same).
# 0 = unlimited (not recommended on a LAN-reachable resolver).
rate_limit_qps: 20
# Per-server upstream timeout (seconds before failing over to next priority server):
# upstream_servers:
#   - name: "cloudflare"
#     address: "udp://1.1.1.1:53"
#     priority: 1
#     timeout_sec: 3
#   - name: "google"
#     address: "https://8.8.8.8/dns-query"
#     priority: 2
#     timeout_sec: 5
EOF
  cfg_tmp="$(mktemp "$CONFIG_DIR/.blipd.yaml.XXXXXX")"
  TOKEN="$ADMIN_TOKEN" awk '{ gsub(/__BLIP_ADMIN_TOKEN__/, ENVIRON["TOKEN"]) } 1' "$CONFIG_DIR/blipd.yaml" > "$cfg_tmp"
  chmod 640 "$cfg_tmp"
  chown root:blip "$cfg_tmp"
  mv -f "$cfg_tmp" "$CONFIG_DIR/blipd.yaml"
  log "admin token saved in $CONFIG_DIR/blipd.yaml (do not share it)"
elif grep -Eq '^[[:space:]]*admin_token:[[:space:]]*("replace-me-with-a-secret-token"|replace-me-with-a-secret-token|"__BLIP_ADMIN_TOKEN__"|__BLIP_ADMIN_TOKEN__|""|null|)[[:space:]]*$' "$CONFIG_DIR/blipd.yaml"; then
  ADMIN_TOKEN="$(generate_admin_token)"
  cfg_tmp="$(mktemp "$CONFIG_DIR/.blipd.yaml.XXXXXX")"
  TOKEN="$ADMIN_TOKEN" awk '/^[[:space:]]*admin_token:/ { sub(/admin_token:.*/, "admin_token: \"" ENVIRON["TOKEN"] "\"") } { print }' "$CONFIG_DIR/blipd.yaml" > "$cfg_tmp"
  chmod 640 "$cfg_tmp"
  chown root:blip "$cfg_tmp"
  mv -f "$cfg_tmp" "$CONFIG_DIR/blipd.yaml"
  log "replaced the placeholder admin token in $CONFIG_DIR/blipd.yaml (do not share it)"
fi
chmod 640 "$CONFIG_DIR/blipd.yaml"
chown root:blip "$CONFIG_DIR/blipd.yaml"

# The service runs as the unprivileged 'blip' user; give it write access to its
# state directory and read access to the config (which holds the admin token).
log "setting ownership for the blip service user"
chown -R blip:blip "$STATE_DIR"
chown -R root:blip "$CONFIG_DIR"
# Finding 11: the config must not be daemon-writable — a compromised blip
# process could otherwise persist (admin_token, upstream, allowed_networks).
# root-owned, group-readable: blipd can read, only root can rewrite.
chown root:blip "$CONFIG_DIR/blipd.yaml"
chmod 640 "$CONFIG_DIR/blipd.yaml"
chmod 750 "$CONFIG_DIR"

# Finding 9: record the installed version at INSTALL time (not only on
# self-update) so the updater's downgrade guard has a trustworthy stamp.
# The dev-latest rolling tag is exempt (no ordering).
if [ "$TAG" != "dev-latest" ]; then
  mkdir -p "$STATE_DIR/update"
  printf '%s\n' "${TAG#v}" > "$STATE_DIR/update/.installed-version"
  chown -R blip:blip "$STATE_DIR/update"
  chmod 644 "$STATE_DIR/update/.installed-version"
fi

# --- systemd service (if systemd is available) --------------------------------
if [ -d "$SYSTEMD_DIR" ] && command -v systemctl >/dev/null 2>&1; then
  log "installing systemd unit: $SYSTEMD_DIR/$SERVICE_NAME.service"
  # Finding 21: install the hardened unit shipped in deploy/ instead of
  # re-emitting an inline copy (which had drifted weaker — 0 of the 7
  # sandbox directives). Source builds copy it from the clone; release
  # installs fetch it as a signed release asset (fail closed when absent).
  if [ "$BUILD_FROM_SOURCE" -eq 1 ]; then
    UNIT_SRC="$TMPDIR/src/deploy/blipd.service"
    [ -f "$UNIT_SRC" ] || err "deploy/blipd.service missing from source checkout"
  else
    UNIT_SRC="$TMPDIR/blipd.service"
    fetch_verified "$TAG" blipd.service "$UNIT_SRC"
  fi
  # Honor BIN_DIR/CONFIG_DIR/STATE_DIR overrides; deploy/ carries defaults.
  sed -e "s#/usr/local/bin/blipd#$BIN_DIR/blipd#" \
      -e "s#/etc/blipd/blipd.yaml#$CONFIG_DIR/blipd.yaml#" \
      -e "s#/var/lib/blipd#$STATE_DIR#g" \
      "$UNIT_SRC" > "$TMPDIR/blipd.service.inst" \
    || err "failed to stage systemd unit"
  # Hosts that cannot build mount namespaces (unprivileged containers, old
  # kernels) fail the hardened unit with 226/NAMESPACE. Probe with the same
  # directives and strip the mount-namespace family when unsupported, loudly:
  # an unhardened resolver serves DNS; a non-starting one serves nothing.
  if ! systemd-run --pipe --wait -p PrivateTmp=true -p ProtectSystem=strict -p PrivateDevices=true -p ProtectHome=true /bin/true >/dev/null 2>&1; then
    log "WARNING: this host cannot set up mount namespaces — installing the unit WITHOUT sandbox directives (ProtectSystem/PrivateTmp/PrivateDevices/ProtectHome/Tunables/Modules/ControlGroups/ReadWritePaths)"
    sed -i -e '/^ProtectSystem=/d' -e '/^ProtectHome=/d' -e '/^PrivateTmp=/d' -e '/^PrivateDevices=/d' \
      -e '/^ProtectKernelTunables=/d' -e '/^ProtectKernelModules=/d' -e '/^ProtectControlGroups=/d' -e '/^ReadWritePaths=/d' \
      "$TMPDIR/blipd.service.inst" || err "failed to weaken systemd unit"
  fi
  install -m 0644 "$TMPDIR/blipd.service.inst" "$SYSTEMD_DIR/$SERVICE_NAME.service"
  log "reloading systemd daemon"
  systemctl daemon-reload || true
  if systemctl is-active --quiet "$SERVICE_NAME"; then
    log "restarting active $SERVICE_NAME service to use the newly installed binary"
    systemctl restart "$SERVICE_NAME" || err "failed to restart $SERVICE_NAME; run: sudo systemctl restart $SERVICE_NAME"
  else
    log "to start:  sudo systemctl enable --now $SERVICE_NAME"
  fi
else
  log "systemd not found — skipping service installation (run 'blipd -config $CONFIG_DIR/blipd.yaml' manually)"
fi

log ""
log "blipd installed successfully."
log ""
log "binary:    $BIN_DIR/blipd"
log "config:    $CONFIG_DIR/blipd.yaml"
log "state:     $STATE_DIR"
log ""
log "Next steps:"
log "  1. Edit $CONFIG_DIR/blipd.yaml to set your upstream servers if needed."
log "  2. Start blipd: sudo systemctl enable --now blipd"
log "  3. Copy the admin token from $CONFIG_DIR/blipd.yaml into your controller's instance settings."
log "     To view it: sudo grep '^admin_token:' $CONFIG_DIR/blipd.yaml"
log "  4. Keep the admin token private; it controls this blipd management API."
