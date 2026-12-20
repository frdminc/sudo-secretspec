# typed: strict
# frozen_string_literal: true

# Homebrew package for the upstream engine and downstream opt-in companion.
class SudoSecretspec < Formula
  desc "SecretSpec engine with an opt-in macOS privilege-boundary companion"
  homepage "https://github.com/frdminc/sudo-secretspec"
  url "https://github.com/frdminc/sudo-secretspec/archive/refs/tags/v0.21.1-sudo.17.tar.gz"
  # Homebrew parses the trailing ".1" of the tag as the whole version, which
  # breaks upgrade detection. State it explicitly.
  version "0.21.1-sudo.17"
  sha256 "f254f6e459cd8021899dd09a39dca83bba43622e818ff5a9e76d9506b95970ce"
  license "Apache-2.0"
  head "https://github.com/frdminc/sudo-secretspec.git", branch: "sudo-main"

  # Homebrew evaluates runtime requirements before a bottle pour as well as a
  # source build. A deliberately staged upgrade has its own final cleanup.
  class SingleVersionRequirement < Requirement
    fatal true

    satisfy(build_env: false) do
      rack = HOMEBREW_CELLAR/"sudo-secretspec"
      kegs = rack.directory? ? rack.children.select(&:directory?) : []
      next true if kegs.empty?

      exclusions = ENV.fetch("HOMEBREW_NO_CLEANUP_FORMULAE", "").split(",")
      next false if exclusions.any? { |name| Utils.name_from_full_name(name) == "sudo-secretspec" }
      next false if kegs.any? { |keg| keg.basename.to_s.start_with?("HEAD-") || Keg.new(keg).keepme_refs.present? }

      ENV["HOMEBREW_SUDO_SECRETSPEC_CHECKED_UPGRADE"] == "1" || !Homebrew::EnvConfig.no_install_cleanup?
    end

    def tap
      nil
    end

    def message
      "sudo-secretspec was not changed: Homebrew would be unable to remove the previous installation afterwards. " \
        "Unset HOMEBREW_NO_INSTALL_CLEANUP, take sudo-secretspec out of HOMEBREW_NO_CLEANUP_FORMULAE, " \
        "and review any HEAD build or keg that a package still references. Then retry, " \
        "or use the install-or-upgrade helper from frdminc/sudo-secretspec."
    end
  end

  depends_on "pkg-config" => :build
  depends_on "rust" => :build
  depends_on "age"
  # This formula builds the macOS layout only. Linux installs come from the
  # Debian packages, the release tarball or the Nix flake.
  depends_on :macos
  depends_on SingleVersionRequirement
  # The companion builds rusqlite against the system SQLite rather than the
  # bundled copy, which hangs in libsqlite3-sys on macOS. pkg-config finds it at
  # build time, and it resolves to Homebrew's sqlite rather than the one in
  # /usr/lib -- `otool -L` on the installed companion shows a link against
  # /opt/homebrew/opt/sqlite/lib/libsqlite3.dylib. So this is a runtime
  # dependency, not just a build one: declaring it `=> :build` would let
  # Homebrew remove sqlite and leave an installed binary that cannot start.
  depends_on "sqlite"

  def install
    # One engine answers to all three names: it selects a credential helper from
    # the name it was started by, so the helpers need no binaries of their own.
    system "cargo", "install", "--locked", "--root", prefix, "--path", "secretspec", "--bin", "secretspec"
    bin.install_symlink bin/"secretspec" => "git-credential-secretspec"
    bin.install_symlink bin/"secretspec" => "docker-credential-secretspec"

    # The companion goes to libexec, which Homebrew does not link, so it never
    # lands on PATH. It is only a bootstrap: the binary you run day to day is
    # the one `sudo-secretspec install` places at /usr/local/bin, and that path
    # is what the sudoers policy and the installed manifest are pinned to. A
    # linked keg copy would shadow it with a same-version, different-hash
    # binary that `doctor` cannot currently detect.
    staging = buildpath/"companion-root"
    system "cargo", "install", "--locked", "--root", staging, "--path", "sudo-secretspec-cli"
    libexec.install staging/"bin/sudo-secretspec"

    (share/"sudo-secretspec").install "sudo-secretspec/AI-GUIDANCE.md"
    (share/"sudo-secretspec").install "sudo-secretspec/sudo-secretspec-retired.toml"
    # Canonical skill is skills/secretspec; skills/sudo-secretspec is kept as a
    # deprecated compatibility shim for one release (#43).
    (share/"sudo-secretspec/skills").install "skills/secretspec", "skills/sudo-secretspec"
    (share/"sudo-secretspec").install "sudo-secretspec/BACKUPS.md"
    (share/"sudo-secretspec/backup").install "sudo-secretspec/backup/backup.py",
                                             "sudo-secretspec/backup/observer.py",
                                             "sudo-secretspec/backup/install.py",
                                             "sudo-secretspec/backup/benchmark.py"
  end

  def caveats
    <<~EOS
      Homebrew installed files only. It did not run sudo, edit sudoers, create
      users, or mutate /var/db. To opt in after reviewing the installed assets,
      explicitly run the bootstrap companion out of libexec:

        #{opt_libexec}/sudo-secretspec install --declarations /path/to/secretspec.toml

      That installs the client you use from then on at
      /usr/local/bin/sudo-secretspec. The libexec copy is deliberately not on
      PATH so it cannot shadow the installed client.

      Upgrading an installed boundary adopts the vault its own config records,
      so the command above is also the upgrade command. A store found only by
      path scan -- including the retired wrapper's, which migration leaves on
      disk on purpose -- is never adopted without --adopt-existing. See
      sudo-secretspec/AI-GUIDANCE.md in the source distribution.
    EOS
  end

  test do
    assert_match "0.21.1-sudo.17", shell_output("#{bin}/secretspec --version")
    assert_match "sudo-secretspec 0.21.1-sudo.17", shell_output("#{libexec}/sudo-secretspec --version")
    ["git-credential-secretspec", "docker-credential-secretspec"].each do |helper|
      assert_equal "secretspec", (bin/helper).readlink.to_s
      assert_equal "#{helper} #{version}\n", shell_output("#{bin}/#{helper} --version")
    end
    # The companion must never be linked onto PATH; see the install comment.
    refute_path_exists bin/"sudo-secretspec"
    skills = share/"sudo-secretspec/skills"
    assert_path_exists skills/"secretspec/SKILL.md"
    assert_path_exists skills/"secretspec/references/broker.md"
    assert_path_exists skills/"secretspec/references/collect.md"
    assert_path_exists skills/"secretspec/scripts/secrets-collect.py"
    # Deprecated compatibility shim (retained for one release, #43).
    assert_path_exists skills/"sudo-secretspec/SKILL.md"
  end
end
