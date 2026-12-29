class Zecli < Formula
  desc "Cross-platform headless Zcash utility CLI with encrypted local wallets and Near Intents swaps"
  homepage "https://github.com/rickmanelius/zecli"
  version "0.2.0"
  license "MIT"

  on_macos do
    if Hardware::CPU.arm?
      url "https://github.com/rickmanelius/zecli/releases/download/v#{version}/zecli-v#{version}-aarch64-apple-darwin.tar.gz"
      sha256 "REPLACE_WITH_AARCH64_APPLE_DARWIN_SHA256"
    else
      url "https://github.com/rickmanelius/zecli/releases/download/v#{version}/zecli-v#{version}-x86_64-apple-darwin.tar.gz"
      sha256 "REPLACE_WITH_X86_64_APPLE_DARWIN_SHA256"
    end
  end

  on_linux do
    if Hardware::CPU.arm?
      url "https://github.com/rickmanelius/zecli/releases/download/v#{version}/zecli-v#{version}-aarch64-unknown-linux-gnu.tar.gz"
      sha256 "REPLACE_WITH_AARCH64_UNKNOWN_LINUX_GNU_SHA256"
    else
      url "https://github.com/rickmanelius/zecli/releases/download/v#{version}/zecli-v#{version}-x86_64-unknown-linux-gnu.tar.gz"
      sha256 "REPLACE_WITH_X86_64_UNKNOWN_LINUX_GNU_SHA256"
    end
  end

  def install
    bin.install "zecli"
  end

  test do
    assert_match version.to_s, shell_output("#{bin}/zecli --version")
  end
end
