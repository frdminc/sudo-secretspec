# typed: strict
# frozen_string_literal: true

# Homebrew formula for the out-of-process peer:// provider (secretspec-peer).
# Packages install files only. They never write providers.d claims, sudoers,
# users, or vaults — operators run `secretspec-peer setup` explicitly.
class SecretspecPeer < Formula
  desc "Out-of-process peer:// shared-secret provider for SecretSpec"
  homepage "https://github.com/frdminc/sudo-secretspec"
  url "https://github.com/frdminc/sudo-secretspec/archive/refs/heads/sudo-main.tar.gz"
  # Development formula until the first tagged peer release; stamp.py / release
  # flow can pin a versioned url + sha256 like sudo-secretspec.rb.
  version "0.0.0-phase2.0"
  license "Apache-2.0"
  head "https://github.com/frdminc/sudo-secretspec.git", branch: "sudo-main"

  depends_on "pkg-config" => :build
  depends_on "rust" => :build
  depends_on "sqlite"
  depends_on :macos

  def install
    system "cargo", "install", "--locked", "--root", prefix,
           "--path", "secretspec-peer", "--bin", "secretspec-peer"
  end

  def caveats
    <<~EOS
      Homebrew installed the secretspec-peer binary only. It did not write a
      providers.d claim, edit sudoers, create users, or mutate vaults.

      After install, register the peer:// scheme for your user explicitly:

        secretspec-peer setup --executable #{opt_bin}/secretspec-peer

      Then create a store (dir: or git: relay) with `secretspec-peer init`.
      Requires system/Homebrew SQLite (no rusqlite bundled feature).
    EOS
  end

  test do
    assert_match "secretspec-peer", shell_output("#{bin}/secretspec-peer --help")
  end
end
