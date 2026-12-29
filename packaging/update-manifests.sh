#!/usr/bin/env bash
set -euo pipefail

if [ "$#" -ne 2 ]; then
  echo "Usage: $0 <version-without-v> <path-to-SHA256SUMS.txt>" >&2
  exit 2
fi

VERSION="$1"
SUMS_FILE="$2"
ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"

lookup_sha() {
  local target="$1"
  local ext="$2"
  local asset="zecli-v${VERSION}-${target}.${ext}"
  local sha
  sha="$(awk -v f="${asset}" '$2 == f { print $1 }' "${SUMS_FILE}")"
  if [ -z "${sha}" ]; then
    echo "missing checksum for ${asset} in ${SUMS_FILE}" >&2
    exit 1
  fi
  printf '%s' "${sha}"
}

SHA_MAC_ARM="$(lookup_sha aarch64-apple-darwin tar.gz)"
SHA_MAC_X64="$(lookup_sha x86_64-apple-darwin tar.gz)"
SHA_LIN_X64="$(lookup_sha x86_64-unknown-linux-gnu tar.gz)"
SHA_LIN_ARM="$(lookup_sha aarch64-unknown-linux-gnu tar.gz)"
SHA_WIN_X64="$(lookup_sha x86_64-pc-windows-msvc zip)"

cat > "${ROOT_DIR}/packaging/homebrew/zecli.rb" <<EOF
class Zecli < Formula
  desc "Cross-platform headless Zcash utility CLI with encrypted local wallets and Near Intents swaps"
  homepage "https://github.com/rickmanelius/zecli"
  version "${VERSION}"
  license "MIT"

  on_macos do
    if Hardware::CPU.arm?
      url "https://github.com/rickmanelius/zecli/releases/download/v#{version}/zecli-v#{version}-aarch64-apple-darwin.tar.gz"
      sha256 "${SHA_MAC_ARM}"
    else
      url "https://github.com/rickmanelius/zecli/releases/download/v#{version}/zecli-v#{version}-x86_64-apple-darwin.tar.gz"
      sha256 "${SHA_MAC_X64}"
    end
  end

  on_linux do
    if Hardware::CPU.arm?
      url "https://github.com/rickmanelius/zecli/releases/download/v#{version}/zecli-v#{version}-aarch64-unknown-linux-gnu.tar.gz"
      sha256 "${SHA_LIN_ARM}"
    else
      url "https://github.com/rickmanelius/zecli/releases/download/v#{version}/zecli-v#{version}-x86_64-unknown-linux-gnu.tar.gz"
      sha256 "${SHA_LIN_X64}"
    end
  end

  def install
    bin.install "zecli"
  end

  test do
    assert_match version.to_s, shell_output("#{bin}/zecli --version")
  end
end
EOF

cat > "${ROOT_DIR}/packaging/scoop/zecli.json" <<EOF
{
  "version": "${VERSION}",
  "description": "Cross-platform headless Zcash utility CLI with encrypted local wallets and Near Intents swaps",
  "homepage": "https://github.com/rickmanelius/zecli",
  "license": "MIT",
  "architecture": {
    "64bit": {
      "url": "https://github.com/rickmanelius/zecli/releases/download/v${VERSION}/zecli-v${VERSION}-x86_64-pc-windows-msvc.zip",
      "hash": "${SHA_WIN_X64}"
    }
  },
  "bin": "zecli.exe",
  "checkver": {
    "github": "https://github.com/rickmanelius/zecli"
  },
  "autoupdate": {
    "architecture": {
      "64bit": {
        "url": "https://github.com/rickmanelius/zecli/releases/download/v\$version/zecli-v\$version-x86_64-pc-windows-msvc.zip",
        "hash": {
          "url": "https://github.com/rickmanelius/zecli/releases/download/v\$version/SHA256SUMS.txt"
        }
      }
    }
  }
}
EOF

sed -i.bak "s/^PackageVersion: .*/PackageVersion: ${VERSION}/" \
  "${ROOT_DIR}/packaging/winget/rickmanelius.zecli.yaml" \
  "${ROOT_DIR}/packaging/winget/rickmanelius.zecli.installer.yaml" \
  "${ROOT_DIR}/packaging/winget/rickmanelius.zecli.locale.en-US.yaml"
sed -i.bak "s|InstallerUrl: .*|InstallerUrl: https://github.com/rickmanelius/zecli/releases/download/v${VERSION}/zecli-v${VERSION}-x86_64-pc-windows-msvc.zip|" \
  "${ROOT_DIR}/packaging/winget/rickmanelius.zecli.installer.yaml"
sed -i.bak "s/^    InstallerSha256: .*/    InstallerSha256: ${SHA_WIN_X64}/" \
  "${ROOT_DIR}/packaging/winget/rickmanelius.zecli.installer.yaml"
rm -f "${ROOT_DIR}"/packaging/winget/*.bak

echo "Updated Homebrew, Scoop, and Winget manifests for v${VERSION}."
