class MlabScw < Formula
  desc "CLI over the Scaleway API, for read-only cloud posture audits"
  homepage "https://github.com/mlab-sh/mlab-scw"
  version "1.0.2"
  license "MIT"

  on_macos do
    if Hardware::CPU.arm?
      url "https://github.com/mlab-sh/mlab-scw/releases/download/v#{version}/mlab-scw-#{version}-aarch64-apple-darwin.tar.gz"
      sha256 "3b8ef35b13de960355c0ff97e1df9532287d12fc0403e831aafc3a05d0edf9c6"
    else
      url "https://github.com/mlab-sh/mlab-scw/releases/download/v#{version}/mlab-scw-#{version}-x86_64-apple-darwin.tar.gz"
      sha256 "46805dbd6853b45069e8e861a85c0427e1db73cc63390d9c15b247afc057f63c"
    end
  end

  on_linux do
    if Hardware::CPU.intel?
      url "https://github.com/mlab-sh/mlab-scw/releases/download/v#{version}/mlab-scw-#{version}-x86_64-unknown-linux-gnu.tar.gz"
      sha256 "00ee71158da2088c634903584de00aeabfb5dddd5aea7052f5f2014d190675e7"
    elsif Hardware::CPU.arm?
      url "https://github.com/mlab-sh/mlab-scw/releases/download/v#{version}/mlab-scw-#{version}-aarch64-unknown-linux-gnu.tar.gz"
      sha256 "a3252dbe067c9dd0ebdfc66a10240e3ef699449fb3884432358479c376e6bc7f"
    end
  end

  def install
    bin.install "mlab-scw"
  end

  test do
    assert_match "mlab-scw", shell_output("#{bin}/mlab-scw --version")
  end
end
