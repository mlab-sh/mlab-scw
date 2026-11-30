class MlabScw < Formula
  desc "CLI over the Scaleway API, for read-only cloud posture audits"
  homepage "https://github.com/mlab-sh/mlab-scw"
  version "1.0.1"
  license "MIT"

  on_macos do
    if Hardware::CPU.arm?
      url "https://github.com/mlab-sh/mlab-scw/releases/download/v#{version}/mlab-scw-#{version}-aarch64-apple-darwin.tar.gz"
      sha256 "d71d00e7cd0703bf5f00d2c7465918af27250a50edcdfb03623d0697cf24339e"
    else
      url "https://github.com/mlab-sh/mlab-scw/releases/download/v#{version}/mlab-scw-#{version}-x86_64-apple-darwin.tar.gz"
      sha256 "848499c35e2a7d66f10f99bc3ecb5058ff790edfdb8802d036998c2be4a20126"
    end
  end

  on_linux do
    if Hardware::CPU.intel?
      url "https://github.com/mlab-sh/mlab-scw/releases/download/v#{version}/mlab-scw-#{version}-x86_64-unknown-linux-gnu.tar.gz"
      sha256 "45ca9326cfe567000d1da72928b25e06a9df377dcd37238cb4e7a08d5f239429"
    elsif Hardware::CPU.arm?
      url "https://github.com/mlab-sh/mlab-scw/releases/download/v#{version}/mlab-scw-#{version}-aarch64-unknown-linux-gnu.tar.gz"
      sha256 "ac48795f8fe1cb7eb9fcf2e32f7ac033668e4ec55c3189b08522ff9e6d15796f"
    end
  end

  def install
    bin.install "mlab-scw"
  end

  test do
    assert_match "mlab-scw", shell_output("#{bin}/mlab-scw --version")
  end
end
