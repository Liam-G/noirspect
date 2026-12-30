# Homebrew formula template for noirspect.
#
# To publish in a Homebrew tap (for example `Liam-G/homebrew-tap`):
#   1. Copy this file to `Formula/noirspect.rb` in the tap repository.
#   2. Download the `.sha256` files from the GitHub Release page for the tag
#      and replace the `REPLACE_WITH_SHA256_*` placeholders below.
#   3. Users can then install with:
#        brew tap Liam-G/tap
#        brew install noirspect

class Noirspect < Formula
  desc "Static analyzer for under-constrained values in Noir zero-knowledge circuits"
  homepage "https://github.com/Liam-G/noirspect"
  version "0.4.1"
  license "MIT"

  on_macos do
    on_arm do
      url "https://github.com/Liam-G/noirspect/releases/download/v#{version}/noirspect-v#{version}-aarch64-apple-darwin.tar.gz"
      sha256 "REPLACE_WITH_SHA256_MACOS_ARM64"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/Liam-G/noirspect/releases/download/v#{version}/noirspect-v#{version}-aarch64-unknown-linux-gnu.tar.gz"
      sha256 "REPLACE_WITH_SHA256_LINUX_ARM64"
    end
    on_intel do
      url "https://github.com/Liam-G/noirspect/releases/download/v#{version}/noirspect-v#{version}-x86_64-unknown-linux-gnu.tar.gz"
      sha256 "REPLACE_WITH_SHA256_LINUX_X86_64"
    end
  end

  def install
    bin.install "noirspect"
  end

  test do
    assert_match version.to_s, shell_output("#{bin}/noirspect --version")
  end
end
