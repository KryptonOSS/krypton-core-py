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
            # cargo
            # rustc
            # rustfmt
            # clippy
            #
            # python
            maturin
            python.pkgs.pytest
          ];

          shellHook = '' 
            echo "Rust:   $(rustc --version)"
            echo "Python: $(python --version)"
          '';
        };
      }
    );
}
