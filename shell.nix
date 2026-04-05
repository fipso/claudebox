{ pkgs ? import <nixpkgs> {} }:

pkgs.mkShell {
  buildInputs = with pkgs; [
    go
    git

    # Sandbox runtime dependencies
    gvisor       # runsc
    passt        # pasta
    iptables
    iproute2     # ip
    util-linux   # nsenter, unshare
  ];
}
