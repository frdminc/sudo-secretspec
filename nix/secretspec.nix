# The fork's `secretspec` user CLI, built from this workspace.
#
# A separate derivation from `package.nix` on purpose. Building both packages in
# one `cargo build` would unify their features, and the privileged companion
# would then link every provider SDK this CLI enables.
{
  lib,
  rustPlatform,
  pkg-config,
  sqlite,
  aws-lc,
}:

rustPlatform.buildRustPackage {
  pname = "secretspec";
  version = (builtins.fromTOML (builtins.readFile ../Cargo.toml)).workspace.package.version;

  src = import ./source.nix { inherit lib; };

  cargoLock.lockFile = ../Cargo.lock;

  # Default features, the same provider set as an upstream `secretspec` build.
  cargoBuildFlags = [
    "--package"
    "secretspec"
  ];

  # Several provider tests need external CLIs and a network; the suite runs in
  # CI, not in the Nix sandbox.
  doCheck = false;

  nativeBuildInputs = [ pkg-config ];
  buildInputs = [
    sqlite
    aws-lc
  ];

  postInstall = ''
    bash packaging/install-skills.sh "$out/share/sudo-secretspec/skills"
  '';

  meta = {
    description = "A declarative interface for every secret provider (frdminc fork)";
    license = lib.licenses.asl20;
    mainProgram = "secretspec";
    platforms = lib.platforms.unix;
  };
}
