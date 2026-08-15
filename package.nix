{
  lib,
  buildGoModule,
  makeWrapper,
  gvisor,
  passt,
  iptables,
  iproute2,
  util-linux,
  getent,
}:

buildGoModule rec {
  pname = "claudebox";
  version = "0.2.0";

  src = lib.cleanSource ./.;

  vendorHash = "sha256-rUqRVFa1FTzzpHn0rwmwj7WlT8llihdou7iCiMEmqg0=";

  subPackages = [ "cmd/cli" ];

  nativeBuildInputs = [ makeWrapper ];

  ldflags = [
    "-s"
    "-w"
  ];

  postInstall = ''
    mv $out/bin/cli $out/bin/claudebox
    wrapProgram $out/bin/claudebox \
      --prefix PATH : ${lib.makeBinPath [
        gvisor
        passt
        iptables
        iproute2
        util-linux
        getent
      ]}
  '';

  meta = {
    description = "Sandboxed terminal spawning using gVisor + pasta";
    homepage = "https://github.com/fipso/claudebox";
    license = lib.licenses.mit;
    mainProgram = "claudebox";
    platforms = lib.platforms.linux;
  };
}
