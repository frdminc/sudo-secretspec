# The workspace source shared by both packages: the repository without build
# output or local development state.
{ lib }:

lib.cleanSourceWith {
  src = ../.;
  filter =
    path: type:
    lib.cleanSourceFilter path type
    && !(builtins.elem (baseNameOf path) [
      "target"
      "node_modules"
      ".devenv"
      ".direnv"
    ]);
}
