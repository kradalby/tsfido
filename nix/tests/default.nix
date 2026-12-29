# The checks of the modules. The VM tests run on x86_64-linux.
{
  pkgs,
  inputs,
  test-agent,
  nixosModule,
  homeManagerModule,
}:
let
  vmTest = import ./lib.nix {
    inherit pkgs test-agent nixosModule;
    inherit (inputs) headscale;
  };
  homeManager = inputs.home-manager;
in
{
  module-eval = import ./module-eval.nix {
    inherit
      pkgs
      homeManager
      nixosModule
      homeManagerModule
      ;
    inherit (inputs) nixpkgs;
  };
  grant = import ./grant.nix { inherit pkgs vmTest; };
  ceremony = import ./ceremony.nix { inherit pkgs vmTest; };
  user-mode = import ./user-mode.nix { inherit vmTest homeManager homeManagerModule; };
  switch = import ./switch.nix { inherit pkgs nixosModule; };
  browser = import ./browser.nix { inherit pkgs vmTest; };
}
