# RETK — distribuição em Linux, Termux e BSD

Este diretório é o kit de empacotamento. O código não muda entre canais: todos
compilam o mesmo `CMakeLists.txt`, instalam o mesmo layout e usam o mesmo
`retk caps` como contrato.

## O que o repositório já entrega

| Peça | Comando | Resultado |
|---|---|---|
| binário + lib + headers + man | `cmake --install build` | `/usr/bin/retk`, `libretk_core.a`, `include/retk/`, `share/man/man1/retk.1` |
| pkg-config | `pkg-config --cflags --libs retk_core` | flags de link, incluindo `Requires.private: capstone` |
| tarball de fonte | `cmake --build build --target dist` | `build/dist/retk-0.1.0.tar.gz` reprodutível |
| pacotes diretos | `cpack -G DEB`, `cpack -G RPM`, `cpack -G TGZ` | artefatos em `build/` |
| pacotes nativos | `debian/`, `packaging/arch`, `packaging/fedora`, `packaging/alpine`, `packaging/termux`, `packaging/freebsd`, `packaging/nix`, `packaging/homebrew` | fontes de pacote |

Antes de qualquer envio, confirme a tag `v0.1.0`, o e-mail de maintainer e os
checksums. Os arquivos já apontam para `nocturnallamentx-hash/retk`.

## Antes de publicar — checklist única

1. Repositório público no GitHub com `LICENSE` na raiz e tag anotada:

   ```bash
   git tag -a v0.1.0 -m "retk 0.1.0"
   git push origin main --tags
   ```

2. Tarball oficial do release anexado à release do GitHub:

   ```text
   https://github.com/nocturnallamentx-hash/retk/releases/download/v0.1.0/retk-0.1.0.tar.gz
   sha256 82bf74478a8704791e9bb51e6b01999b5e8db84636ae97374be0bad4649e1d48
   ```

   É dele que Arch, Alpine, Fedora, Homebrew e Termux puxam o SHA-256; os
   arquivos já estão preenchidos com esse valor.
3. SHA-256 do tarball:

   ```bash
   sha256sum retk-0.1.0.tar.gz
   ```

4. Chave GPG publicada (`gpg --armor --export voce@exemplo > key.asc`) para
   assinatura de fonte no Debian e no AUR.
5. CI verde com `-DRETK_WERROR=ON` e `ctest` — os workflows em
   `.github/workflows/` já fazem isso em `ubuntu-24.04` e `ubuntu-24.04-arm`.

## Matriz de canais

| Canal | Arquivo pronto | Quem publica | Tempo realista |
|---|---|---|---|
| PPA (Ubuntu) | `debian/` | você | horas |
| Debian unstable/testing | `debian/` | sponsor Debian | 1–6 meses |
| Repositório apt próprio | `cpack -G DEB` + `aptly`/`reprepro` | você | horas |
| Arch / AUR | `packaging/arch/PKGBUILD` | você (AUR) | horas |
| Arch oficial `extra` | mesmo PKGBUILD | TU Arch | meses |
| Termux (`pkg install retk`) | `packaging/termux/build.sh` | PR em `termux/termux-packages` | dias–semanas |
| Fedora / COPR | `packaging/fedora/retk.spec` | você (COPR) | horas |
| Fedora oficial | mesmo spec | review Fedora | semanas |
| openSUSE / OBS | mesmo spec | você (OBS) | horas |
| Alpine | `packaging/alpine/APKBUILD` | PR em `alpinelinux/aports` | dias |
| Nix / nixpkgs | `packaging/nix/default.nix` | PR em `NixOS/nixpkgs` | dias–semanas |
| FreeBSD | `packaging/freebsd/` | PR no Bugzilla | semanas |
| macOS / Homebrew | `packaging/homebrew/retk.rb` | tap próprio, depois core | dias |

## Debian e Ubuntu

### PPA (caminho rápido para `apt install retk`)

```bash
# no clone, com a tag v0.1.0
sudo apt install devscripts debhelper dput
debuild -S -sa -k"SUA_CHAVE_GPG"
dput ppa:SEU_USUARIO/retk ../retk_0.1.0-1_source.changes
```

A Launchpad compila para amd64/arm64 e serve o repositório em
`ppa:SEU_USUARIO/retk`. O `debian/changelog` precisa de uma entrada por
revisão; para uma nova versão use `dch -v 0.1.1-1` e `dch -r`.

Antes do `dput`, rode o que o revisor vai rodar:

```bash
lintian -I --pedantic ../retk_0.1.0-1_amd64.changes
sbuild --dist=unstable ../retk_0.1.0-1.dsc
reprotest 'SOURCE_DATE_EPOCH=0' .
piuparts ../retk_0.1.0-1_amd64.deb
```

### Debian proper (entrar no archive)

O caminho é: bug de ITP no `wnpp`, repositório no Salsa, `mentors.debian.net`,
RFS (`debian-mentors`) e um sponsor. O pacote precisa passar em `lintian`,
`piuparts`, `reprotest` e no `dak`. A lib estática e os headers não exigem
pacote `-dev` separado porque `retk` é primariamente uma ferramenta; se um
revisor pedir, o split é `retk` (CLI + man) e `libretk-dev` (headers, `.a`,
`.pc`).

### Repositório apt próprio

```bash
mkdir -p repo/pool/main
cp build/*.deb repo/pool/main/
cd repo
apt-ftparchive packages pool > Packages
gzip -k Packages
apt-ftparchive release . > Release
gpg --clearsign -o InRelease Release
```

Sirva `repo/` por HTTPS e publique a chave com `apt-key` moderno
(`/usr/share/keyrings/retk.gpg` + `signed-by=`).

## Arch Linux / AUR

```bash
cd packaging/arch
updpkgsums                       # troca SKIP pelo sha256 real
makepkg -si                      # testa build + instala
makepkg --printsrcinfo > .SRCINFO
namcap PKGBUILD retk-0.1.0-1-x86_64.pkg.tar.zst
```

Para o AUR:

```bash
git clone ssh://aur@aur.archlinux.org/retk.git
cp PKGBUILD .SRCINFO retk.git/
cd retk.git
git add PKGBUILD .SRCINFO
git commit -m "retk 0.1.0"
git push
```

Se `retk` já existir no AUR, use um nome como `retk-bin` ou `retk-git` e
declare `provides=(retk)` / `conflicts=(retk)`.

## Termux (Android aarch64)

Hoje, sem esperar o repositório oficial:

```bash
pkg install clang cmake ninja pkg-config capstone
bash scripts/termux-build.sh
```

Para `pkg install retk` de verdade, o pacote entra em
`termux/termux-packages`:

```bash
git clone https://github.com/termux/termux-packages
cp packaging/termux/build.sh termux-packages/packages/retk/build.sh
# preencha TERMUX_PKG_SHA256 com o sha256 do tarball da tag
cd termux-packages
./scripts/run-docker.sh ./build-package.sh -a aarch64 retk
```

O `build.sh` já declara `capstone` como dependência; o backend de disassembly
usa a Capstone 5.0.9 do Termux. O debugger permanece desligado no Android
(`retk caps` reporta `"debugger": false`) porque o backend ptrace é Linux
x86_64 não-Android; loader, disassembly e `retk analyze` funcionam.

Envie o PR com um pacote só (`retk`), sem subpacotes.

## Fedora, COPR e openSUSE

Fedora/COPR:

```bash
sudo dnf install copr-cli rpm-build
copr-cli create retk --chroot fedora-42-x86_64 --chroot fedora-42-aarch64
copr-cli build retk packaging/fedora/retk.spec
```

Para o Fedora oficial, abra um review request e anexe o spec; o pacote precisa
passar em `fedora-review`, `rpmlint` e no build em mock.

openSUSE usa o mesmo spec no OBS:

```bash
osc checkout home:SEU_USUARIO
cp packaging/fedora/retk.spec home:SEU_USUARIO/retk.spec
cd home:SEU_USUARIO && osc add retk.spec && osc commit
```

## Alpine

```bash
cd packaging/alpine
abuild checksum
abuild -r
```

Para `aports`, copie `APKBUILD` para `testing/retk/`, rode
`abuild checksum` (gera o sha512 no próprio arquivo) e abra MR. O Alpine usa
`capstone-dev`; o binário final depende de `capstone`.

## Nix

```bash
nix-build packaging/nix/default.nix
```

Para nixpkgs, o arquivo vira `pkgs/by-name/re/retk/package.nix` com `src`
vindo de `fetchFromGitHub`; o `default.nix` já está no formato de chamada.

## FreeBSD

```bash
cd packaging/freebsd
make makesum
make stage && make check-plist
make package
```

O esqueleto assume `devel/capstone` e instala em `/usr/local`. Gere o
`distinfo` com `make makesum` e valide o `pkg-plist` com `make check-plist`
antes de abrir PR no Bugzilla (`Category: ports`, `Class: update`).

## macOS / Homebrew

O `packaging/homebrew/retk.rb` é um tap próprio:

```bash
brew install --build-from-source ./packaging/homebrew/retk.rb
```

Para o `homebrew-core` é preciso uma fórmula com URL/SHA fixos, teste sem
rede e um runner macOS verde. O código compila o loader e o disassembly no
macOS; o debugger reporta `false` (ptrace só em Linux x86_64).

## Pipeline de release

`.github/workflows/release.yml` dispara em tag `v*`, compila em amd64 e arm64,
roda `ctest`, gera `.deb`, `.rpm` e o tarball, calcula `SHA256SUMS` e anexa
tudo à release. Assine os artefatos:

```bash
gpg --detach-sign --armor retk-0.1.0.tar.gz
minisign -Sm retk-0.1.0.tar.gz
```

Publique `SHA256SUMS`, `.asc` e `.minisig` junto dos binários. Quem baixa
verifica antes de instalar.

## O que o mantenedor da distro vai checar

- Build offline, sem dependência vendorizada: Capstone vem do sistema.
- `-DRETK_WERROR=OFF` no pacote (CI mantém ON).
- `DESTDIR`/`CMAKE_INSTALL_PREFIX` respeitados; nada instala fora do prefixo.
- Nenhum script de pós-instalação escreve em `$HOME`. O `retk mcp install` é
  manual e explícito; não rode no `postinst`.
- Man page instalada (`retk.1`) e `retk --help` consistente.
- Licença Apache-2.0 com texto completo.
- Testes rápidos, offline, sem `/tmp` fixo e sem rede.
- Reprodutibilidade: `SOURCE_DATE_EPOCH`, tar com `--sort=name --mtime=@0`.

## Versionamento

`0.1.0` é a versão de projeto e de ABI (`retk caps` reporta as duas). A lib é
estática, então não há SONAME para quebrar; ainda assim, qualquer mudança de
struct pública ou assinatura exige nova tag de ABI e entrada no changelog.
Antes de 1.0, quebra de API sobe o minor (0.2.0), não o patch.
