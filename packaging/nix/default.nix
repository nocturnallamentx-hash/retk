{ lib
, stdenv
, cmake
, ninja
, pkg-config
, capstone
, src ? lib.cleanSource ../..
}:

# Import into nixpkgs as pkgs/by-name/re/retk/package.nix and drop the
# `src` argument; the nixpkgs fetcher supplies it.
stdenv.mkDerivation {
  pname = "retk";
  version = "0.2.0";
  inherit src;

  nativeBuildInputs = [ cmake ninja pkg-config ];
  buildInputs = [ capstone ];

  cmakeFlags = [
    "-DCMAKE_BUILD_TYPE=Release"
    "-DRETK_WERROR=OFF"
  ];

  doCheck = true;

  meta = {
    description = "Modular reverse-engineering toolkit for ELF and PE binaries";
    homepage = "https://github.com/nocturnallamentx-hash/retk";
    license = lib.licenses.asl20;
    platforms = lib.platforms.unix;
    mainProgram = "retk";
  };
}
