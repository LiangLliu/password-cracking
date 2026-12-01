#!/bin/sh
# Install a checksummed release binary on Linux or macOS.
# VERSION selects a release; PREFIX selects its install directory.
set -eu

install_version=${VERSION:-latest}
install_prefix=${PREFIX:-}
install_dry_run=0
install_tmp=
install_staged=

usage() {
    cat <<'EOF'
Install password-cracking from GitHub Releases.
Usage: install.sh [--version vX.Y.Z] [--prefix DIR] [--dry-run]
EOF
}
fail() { printf '%s\n' "error: $*" >&2; exit 1; }
while [ "$#" -gt 0 ]; do
    case "$1" in
        --version|--prefix)
            [ "$#" -ge 2 ] || fail "$1 requires a value"
            case "$1" in --version) install_version=$2 ;; --prefix) install_prefix=$2 ;; esac
            shift 2 ;;
        --dry-run) install_dry_run=1; shift ;;
        -h|--help) usage; exit 0 ;;
        *) fail "Unknown option: $1" ;;
    esac
done
case "$install_version" in
    latest) ;;
    v[0-9]*)
        case "$install_version" in *[!A-Za-z0-9._+-]*) fail "Invalid release tag" ;; esac ;;
    *) fail "Use latest or a release tag such as v0.2.1" ;;
esac
case "$(uname -s)" in Linux) install_os=linux ;; Darwin) install_os=macos ;; *) fail "Unsupported OS" ;; esac
case "$(uname -m)" in
    x86_64|amd64) install_arch=amd64 ;;
    arm64|aarch64) install_arch=arm64 ;;
    armv7l|armv7) install_arch=armv7 ;;
    *) fail "Unsupported architecture" ;;
esac
if [ "$install_os" = linux ]; then
    install_asset="password-cracking-linux-${install_arch}-musl.tar.gz"
else
    [ "$install_arch" != armv7 ] || fail "macOS armv7 is not supported"
    install_asset="password-cracking-macos-${install_arch}.tar.gz"
fi
if [ "$install_version" = latest ]; then
    install_base=https://github.com/LiangLliu/password-cracking/releases/latest/download
else
    install_base="https://github.com/LiangLliu/password-cracking/releases/download/${install_version}"
fi
install_url="${install_base}/${install_asset}"
if [ "$install_dry_run" = 1 ]; then printf '%s\n' "Would install ${install_url}"; exit 0; fi

cleanup() {
    if [ -n "$install_staged" ]; then rm -f -- "$install_staged"; fi
    if [ -n "$install_tmp" ]; then rm -rf -- "$install_tmp"; fi
}
trap cleanup EXIT HUP INT TERM
install_tmp=$(mktemp -d)
download() {
    if command -v curl >/dev/null 2>&1; then
        curl -fsSL --retry 3 --output "$2" "$1"
    elif command -v wget >/dev/null 2>&1; then
        wget -q -O "$2" "$1"
    else
        fail "curl or wget is required"
    fi
}
printf '%s\n' "Downloading ${install_url}"
download "$install_url" "${install_tmp}/${install_asset}" || fail "Archive download failed"
download "${install_url}.sha256" "${install_tmp}/checksum" || fail "Required SHA-256 checksum download failed"
install_expected=$(awk 'NR == 1 { print $1 }' "${install_tmp}/checksum")
[ "${#install_expected}" -eq 64 ] || fail "Invalid SHA-256 checksum"
case "$install_expected" in *[!0-9a-fA-F]*) fail "Invalid SHA-256 checksum" ;; esac
install_expected=$(printf '%s' "$install_expected" | tr 'A-F' 'a-f')
if command -v sha256sum >/dev/null 2>&1; then
    install_actual=$(sha256sum "${install_tmp}/${install_asset}" | awk '{print $1}')
elif command -v shasum >/dev/null 2>&1; then
    install_actual=$(shasum -a 256 "${install_tmp}/${install_asset}" | awk '{print $1}')
else
    fail "sha256sum or shasum is required"
fi
[ "$install_actual" = "$install_expected" ] || fail "Archive checksum mismatch"
# Extract only the stable binary member; no archive paths are used as destinations.
tar -xzf "${install_tmp}/${install_asset}" -C "$install_tmp" password-cracking || fail "Archive has no flat password-cracking binary"
[ -f "${install_tmp}/password-cracking" ] && [ ! -L "${install_tmp}/password-cracking" ] || fail "Archive binary is not a regular file"
if [ -z "$install_prefix" ]; then
    if [ -w /usr/local ] || [ -w /usr/local/bin ]; then install_prefix=/usr/local
    else
        [ -n "${HOME:-}" ] || fail "Set --prefix when HOME is not available"
        install_prefix="${HOME}/.local"
    fi
fi
install_dir="${install_prefix}/bin"
mkdir -p -- "$install_dir"
install_staged=$(mktemp "${install_dir}/.password-cracking.XXXXXX")
install -m 0755 "${install_tmp}/password-cracking" "$install_staged"
install_reported=$("$install_staged" --version)
if [ "$install_version" != latest ]; then
    [ "$install_reported" = "password-cracking ${install_version#v}" ] || fail "Binary version does not match the requested release"
fi
mv -f -- "$install_staged" "${install_dir}/password-cracking"
install_staged=
printf '%s\n' "Installed ${install_reported} to ${install_dir}/password-cracking"
case ":${PATH}:" in *":${install_dir}:"*) ;; *) printf '%s\n' "Add ${install_dir} to PATH to run password-cracking." ;; esac
