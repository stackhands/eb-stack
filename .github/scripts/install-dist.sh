#!/usr/bin/env bash
# Install the pinned dist (cargo-dist) release into ~/.cargo/bin.
#
# The release archive for this host is downloaded to a file and its SHA-256
# is compared with the value committed below before anything is extracted
# or run. The values are the contents of the `<archive>.sha256` assets of
# the cargo-dist GitHub release named by DIST_VERSION. To move to another
# dist version, change DIST_VERSION, `cargo-dist-version` in
# dist-workspace.toml and every checksum in the same commit:
#
#   gh release download "v${DIST_VERSION}" --repo axodotdev/cargo-dist \
#     --pattern 'cargo-dist-*.sha256'
set -euo pipefail

DIST_VERSION=0.30.3

case "$(uname -s)/$(uname -m)" in
  Linux/x86_64)
    asset=cargo-dist-x86_64-unknown-linux-musl.tar.xz
    want=4a6f34b19e58c59326bac2ab22adf07fe594c086bab7e8e73c533b7411e9443c
    ;;
  Linux/aarch64 | Linux/arm64)
    asset=cargo-dist-aarch64-unknown-linux-musl.tar.xz
    want=07d37c43eaf48c5acd36fada4300bdd4c40b6a403f3f322a0ad3e2d5504be36a
    ;;
  Darwin/arm64)
    asset=cargo-dist-aarch64-apple-darwin.tar.xz
    want=e5b587c7fe71a89ee3325745984ac412982d6c0e6ec8d4d5072fe579b38765cf
    ;;
  Darwin/x86_64)
    asset=cargo-dist-x86_64-apple-darwin.tar.xz
    want=81e53353e142ed4bd838be82abc59309cd580e67f8c61eebb4e932ef1982480d
    ;;
  MINGW*/x86_64 | MSYS*/x86_64 | CYGWIN*/x86_64)
    asset=cargo-dist-x86_64-pc-windows-msvc.zip
    want=8fe2d2ce1be4e6e2efe26700490b1765dff203595544bddf3e67378b72c0e228
    ;;
  *)
    echo "install-dist: no pinned dist ${DIST_VERSION} archive for $(uname -s)/$(uname -m)" >&2
    exit 1
    ;;
esac

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

curl --proto '=https' --tlsv1.2 --fail --location --silent --show-error \
  --output "$work/$asset" \
  "https://github.com/axodotdev/cargo-dist/releases/download/v${DIST_VERSION}/${asset}"

if command -v sha256sum > /dev/null 2>&1; then
  got=$(sha256sum "$work/$asset" | cut -d ' ' -f 1)
else
  got=$(shasum -a 256 "$work/$asset" | cut -d ' ' -f 1)
fi
if [ "$got" != "$want" ]; then
  echo "install-dist: ${asset} has sha256 ${got}, expected ${want}; nothing was installed" >&2
  exit 1
fi

dest="$HOME/.cargo/bin"
mkdir -p "$dest"
case "$asset" in
  *.zip)
    # The Windows runner's Git Bash has no unzip, and its tar is GNU tar,
    # which does not read zip; the system tar (bsdtar) and PowerShell do.
    if command -v unzip > /dev/null 2>&1; then
      unzip -q -o "$work/$asset" dist.exe -d "$dest"
    elif [ -x "${SYSTEMROOT:-/c/Windows}/System32/tar.exe" ]; then
      "${SYSTEMROOT:-/c/Windows}/System32/tar.exe" -xf "$(cygpath -w "$work/$asset")" -C "$(cygpath -w "$dest")" dist.exe
    else
      powershell.exe -NoProfile -Command "Expand-Archive -Force -LiteralPath '$(cygpath -w "$work/$asset")' -DestinationPath '$(cygpath -w "$work/unzipped")'"
      cp "$work/unzipped/dist.exe" "$dest/dist.exe"
    fi
    [ -f "$dest/dist.exe" ] || { echo "install-dist: dist.exe was not extracted from ${asset}" >&2; exit 1; }
    ;;
  *)
    tar -xf "$work/$asset" -C "$work"
    cp "$work/${asset%.tar.xz}/dist" "$dest/dist"
    chmod 0755 "$dest/dist"
    ;;
esac

if [ -n "${GITHUB_PATH:-}" ]; then
  if command -v cygpath > /dev/null 2>&1; then
    cygpath -w "$dest" >> "$GITHUB_PATH"
  else
    printf '%s\n' "$dest" >> "$GITHUB_PATH"
  fi
fi

"$dest/dist" --version
