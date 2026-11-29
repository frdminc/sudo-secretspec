# Deletion attribution for the NixOS module (0.21.1-sudo.10+): the compiled
# kernel tracer beside the Python helpers that load and qualify it. Built only
# when `services.sudo-secretspec.backup.observer` asks for it.
{
  lib,
  stdenv,
  llvmPackages,
  libbpf,
  linuxHeaders,
  elfutils,
  zlib,
}:

stdenv.mkDerivation {
  pname = "sudo-secretspec-observer";
  version = "0.21.1";
  src = ../sudo-secretspec/backup;

  buildInputs = [
    libbpf
    linuxHeaders
    elfutils
    zlib
  ];

  # The BPF object needs the unwrapped compiler: the wrapper's hardening flags
  # are not valid for the bpf target.
  env = {
    CLANG = "${llvmPackages.clang-unwrapped}/bin/clang";
    EXTRA_CFLAGS = "-I${libbpf}/include -I${linuxHeaders}/include";
  };

  buildPhase = ''
    runHook preBuild
    # The script requires an existing output directory.
    mkdir -p out-observer
    bash ./build_observer_linux.sh "$PWD/out-observer"
    runHook postBuild
  '';

  # The Python files keep no executable bit so `patchShebangs` leaves them, and
  # therefore their benchmark fingerprint, alone.
  installPhase = ''
    runHook preInstall
    target=$out/libexec/sudo-secretspec-backup
    install -D -m755 out-observer/sudo-secretspec-fsobserve "$target/sudo-secretspec-fsobserve"
    for helper in observer.py observer_linux.py benchmark.py; do
      install -m644 "$helper" "$target/$helper"
    done
    runHook postInstall
  '';

  meta = {
    description = "sudo-secretspec vault deletion attribution";
    platforms = lib.platforms.linux;
  };
}
