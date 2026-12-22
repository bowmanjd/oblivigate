{ lib, rustPlatform }:

rustPlatform.buildRustPackage {
  pname = "oblivigate";
  version = "0.2.0";

  src = lib.cleanSourceWith {
    src = lib.cleanSource ../.;
    filter = name: type:
      let base = baseNameOf name;
      in base != "target" && base != ".git";
  };

  cargoLock = {
    lockFile = ../Cargo.lock;
  };

  meta = {
    description = "Local HTTP proxy that injects API credentials into outbound HTTPS requests, keyed by destination host";
    homepage = "https://github.com/bowmanjd/oblivigate";
    license = lib.licenses.mit;
    mainProgram = "oblivigate";
  };
}
