{
  description = "krypton-core python binding";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
    flake-utils.url = "github:numtide/flake-utils";
  };

  outputs = { self, nixpkgs, flake-utils }:
    flake-utils.lib.eachDefaultSystem (system:
      let
        pkgs = import nixpkgs {
          inherit system;
        };

        python = pkgs.python312;
      in {
        devShells.default = pkgs.mkShell {
          packages = with pkgs; [
            cargo
            rustc
            rustfmt
            clippy

            python
            python.pkgs.maturin
            python.pkgs.pytest
            python.pkgs.pip
          ];

          shellHook = ''
            export PYO3_PYTHON="${python}/bin/python"
            export PYTHONPATH="$PWD:$PYTHONPATH"

            echo "Rust:   $(rustc --version)"
            echo "Python: $(python --version)"
          '';
        };
      }
    );
}
