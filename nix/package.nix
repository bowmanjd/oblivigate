{ lib, rustPlatform }:

rustPlatform.buildRustPackage {
  pname = "api-credential-proxy";
  version = "0.1.0";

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
    homepage = "https://github.com/bowmanjd/api-credential-proxy";
    license = lib.licenses.mit;
    mainProgram = "api-credential-proxy";
  };
}
