{
  projectRootFile = "flake.nix";

  programs = {
    nixfmt.enable = true;
    prettier.enable = true;
    rustfmt = {
      enable = true;
      edition = "2024";
    };
    taplo.enable = true;
  };

  settings.global.excludes = [
    ".tack/default.nix"
    ".tack/pins.lock.json"
    "docs/superpowers/**"
  ];

  # prettier searches for .editorconfig above the project root, so a file in
  # the home directory would make local runs disagree with the check.
  settings.formatter.prettier.options = [ "--no-editorconfig" ];
}
