{
  description = "MailOps — Email as Code";
  inputs.nixpkgs.url = "github:NixOS/nixpkgs/9fbb54b33e91ee4ca368e35a78e0613c720600b3";
  outputs = { self, nixpkgs }:
    let
      each = nixpkgs.lib.genAttrs [ "x86_64-linux" "aarch64-linux" ];
      package = system:
        let
          pkgs = nixpkgs.legacyPackages.${system};
          inherit (pkgs) lib;
        in pkgs.rustPlatform.buildRustPackage {
          pname = "mailops";
          version = (builtins.fromTOML (builtins.readFile ./Cargo.toml)).workspace.package.version;
          src = lib.fileset.toSource {
            root = ./.;
            fileset = lib.fileset.unions [ ./Cargo.toml ./Cargo.lock ./crates ./LICENSE ./examples ];
          };
          cargoLock.lockFile = ./Cargo.lock;
          nativeBuildInputs = [ pkgs.makeWrapper pkgs.rustfmt pkgs.clippy ];
          preCheck = ''
            cargo fmt --all -- --check
            cargo clippy --locked --workspace --all-targets -- -D warnings
          '';
          postInstall = ''
            wrapProgram "$out/bin/mailops" --prefix PATH : ${lib.makeBinPath [ pkgs.dig ]}
          '';
          meta.mainProgram = "mailops";
        };
    in {
      packages = each (system: { default = package system; });
      checks = each (system: { inherit (self.packages.${system}) default; });
      devShells = each (system:
        let pkgs = nixpkgs.legacyPackages.${system};
        in { default = pkgs.mkShell {
          packages = with pkgs; [ cargo rustc rustfmt clippy dig git gnumake ];
        }; });
    };
}
