#!/usr/bin/env sh
# Install tint (https://github.com/haydenkz/tint) on Linux.
#
# Usage:
#   curl -fsSL https://raw.githubusercontent.com/haydenkz/tint/main/install.sh | sh
#   ./install.sh [--dir /usr/local/bin] [--version v0.1.0] [--from-source]

set -eu

REPO="haydenkz/tint"
MODULE="github.com/haydenkz/tint"
INSTALL_DIR="${INSTALL_DIR:-/usr/local/bin}"
VERSION="${VERSION:-}"
FROM_SOURCE=0

usage() {
    cat <<EOF
Usage: install.sh [options]

Options:
  --dir <path>      Install directory (default: /usr/local/bin, or \$INSTALL_DIR)
  --version <tag>   Specific git tag/ref to install (default: latest release or main)
  --from-source     Build from source with Go instead of downloading a release binary
  -h, --help        Show this help
EOF
}

while [ $# -gt 0 ]; do
    case "$1" in
        --dir)
            [ $# -ge 2 ] || { echo "error: --dir requires a path" >&2; exit 1; }
            INSTALL_DIR="$2"
            shift 2
            ;;
        --version)
            [ $# -ge 2 ] || { echo "error: --version requires a value" >&2; exit 1; }
            VERSION="$2"
            shift 2
            ;;
        --from-source)
            FROM_SOURCE=1
            shift
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            echo "error: unknown option: $1" >&2
            usage >&2
            exit 1
            ;;
    esac
done

say() {
    printf '[tint] %s\n' "$*"
}

die() {
    printf 'error: %s\n' "$*" >&2
    exit 1
}

need_cmd() {
    command -v "$1" >/dev/null 2>&1 || die "required command not found: $1"
}

download() {
    url="$1"
    dest="$2"
    if command -v curl >/dev/null 2>&1; then
        curl -fsSL "$url" -o "$dest"
    elif command -v wget >/dev/null 2>&1; then
        wget -qO "$dest" "$url"
    else
        die "curl or wget is required to download tint"
    fi
}

# Verify Linux + supported architecture.
OS="$(uname -s)"
[ "$OS" = "Linux" ] || die "tint only runs on Linux (detected: $OS)"

case "$(uname -m)" in
    x86_64|amd64)   ARCH="amd64" ;;
    aarch64|arm64)  ARCH="arm64" ;;
    armv7l)         ARCH="arm" ;;
    riscv64)        ARCH="riscv64" ;;
    *)              die "unsupported CPU architecture: $(uname -m)" ;;
esac

TMPDIR_WORK="$(mktemp -d)"
cleanup() {
    [ -n "$TMPDIR_WORK" ] && rm -rf "$TMPDIR_WORK"
}
trap cleanup EXIT INT TERM

BIN_PATH="$TMPDIR_WORK/tint"

install_binary() {
    src="$1"
    dest_dir="$INSTALL_DIR"
    dest="$dest_dir/tint"

    # Decide whether sudo is needed for creating/writing dest_dir.
    use_sudo=0
    if [ "$(id -u)" -ne 0 ]; then
        check_dir="$dest_dir"
        while [ ! -d "$check_dir" ] && [ "$check_dir" != "/" ]; do
            check_dir="$(dirname "$check_dir")"
        done
        if [ ! -w "$check_dir" ]; then
            use_sudo=1
        fi
    fi

    if [ "$use_sudo" -eq 1 ]; then
        need_cmd sudo
        say "Installing to $dest (using sudo)..."
        sudo mkdir -p "$dest_dir"
        sudo install -m 0755 "$src" "$dest"
    else
        say "Installing to $dest..."
        mkdir -p "$dest_dir"
        install -m 0755 "$src" "$dest"
    fi
}

try_release_binary() {
    asset="tint-linux-${ARCH}"
    if [ -n "$VERSION" ]; then
        base="https://github.com/${REPO}/releases/download/${VERSION}"
    else
        base="https://github.com/${REPO}/releases/latest/download"
    fi

    if ! download "${base}/${asset}" "$BIN_PATH" 2>/dev/null; then
        return 1
    fi

    # Verify checksum if SHA256SUMS is published alongside the release.
    if download "${base}/SHA256SUMS" "$TMPDIR_WORK/SHA256SUMS" 2>/dev/null; then
        expected="$(awk -v f="$asset" '$2 == f || $2 == ("*" f) { print $1; exit }' "$TMPDIR_WORK/SHA256SUMS")"
        if [ -n "$expected" ] && command -v sha256sum >/dev/null 2>&1; then
            actual="$(sha256sum "$BIN_PATH" | awk '{ print $1 }')"
            [ "$actual" = "$expected" ] || die "checksum mismatch for ${asset} (expected ${expected}, got ${actual})"
            say "Verified SHA-256 checksum for ${asset}"
        fi
    fi

    chmod 0755 "$BIN_PATH"
    return 0
}

build_from_source() {
    need_cmd go

    src_dir=""
    build_ver="$VERSION"

    # Build directly from the current directory if run inside a local tint checkout.
    if [ -z "$VERSION" ] && [ -f "./go.mod" ] && [ -f "./cmd/tint/main.go" ] && grep -q "^module ${MODULE}$" "./go.mod"; then
        src_dir="."
        if [ -z "$build_ver" ] && command -v git >/dev/null 2>&1 && git rev-parse --is-inside-work-tree >/dev/null 2>&1; then
            build_ver="$(git describe --tags --always --dirty 2>/dev/null || true)"
        fi
        say "Building tint from local checkout..."
    else
        need_cmd tar
        ref="${VERSION:-main}"
        if [ -n "$VERSION" ]; then
            tar_url="https://github.com/${REPO}/archive/refs/tags/${ref}.tar.gz"
        else
            tar_url="https://github.com/${REPO}/archive/refs/heads/main.tar.gz"
        fi
        say "Downloading source (${ref}) from GitHub..."
        download "$tar_url" "$TMPDIR_WORK/src.tar.gz"
        tar -xzf "$TMPDIR_WORK/src.tar.gz" -C "$TMPDIR_WORK"
        src_dir="$(find "$TMPDIR_WORK" -mindepth 1 -maxdepth 1 -type d | head -n 1)"
        [ -n "$src_dir" ] || die "failed to unpack source archive"
        say "Building tint from source..."
    fi

    ldflags="-s -w"
    if [ -n "$build_ver" ]; then
        ldflags="${ldflags} -X ${MODULE}/internal/cli.Version=${build_ver#v}"
    fi

    (cd "$src_dir" && CGO_ENABLED=0 go build -trimpath -ldflags "$ldflags" -o "$BIN_PATH" ./cmd/tint)
}

installed=0
if [ "$FROM_SOURCE" -eq 0 ] && ! { [ -z "$VERSION" ] && [ -f "./go.mod" ] && [ -f "./cmd/tint/main.go" ] && grep -q "^module ${MODULE}$" "./go.mod"; }; then
    if try_release_binary; then
        say "Downloaded prebuilt tint (${ARCH}) release binary"
        installed=1
    fi
fi

if [ "$installed" -eq 0 ]; then
    build_from_source
fi

install_binary "$BIN_PATH"

say "Installed: $("$INSTALL_DIR/tint" version)"
case ":${PATH}:" in
    *":${INSTALL_DIR}:"*) ;;
    *) say "Note: ${INSTALL_DIR} is not in your PATH" ;;
esac
say "Run 'tint check' to verify host prerequisites, or 'sudo tint' to launch the TUI."
