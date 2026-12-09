# apt repository

`apt-repo.yml` builds one package per distribution suite, signs the metadata
and publishes the tree to the `gh-pages` branch. GitHub Pages serves it at
`https://nocturnallamentx-hash.github.io/retk`.

| Suite | Distribution | Builder image | Capstone |
| --- | --- | --- | --- |
| `noble` | Ubuntu 24.04 LTS | `ubuntu:24.04` | 4.0.2 |
| `jammy` | Ubuntu 22.04 LTS | `ubuntu:22.04` | 4.0.2 |
| `bookworm` | Debian 12 | `debian:12` | 4.0.2 |

Packages are built inside the target distribution so `dpkg-shlibdeps` records
the libc and Capstone versions that the suite actually ships. A package built
on Ubuntu 24.04 requires `libc6 (>= 2.38)` and does not install on Debian 12.

## Signing key

```
fingerprint: 86989BB548B03BC559EF3A2923F85034DEB46FAA
uid:         RETK Archive Signing Key <nocturnal.lamentx@gmail.com>
usage:       sign only, no expiry, no passphrase
```

The public half is committed as `retk-archive-keyring.asc` and
`retk-archive-keyring.pgp`. The private half is stored as the repository
secret `APT_GPG_KEY`; it exists nowhere in the tree.

To rotate the key, generate a new signing key, replace both public keyring
files, update `APT_GPG_KEY`, rerun `apt-repo`, and keep the old public key on
the download page for one release so clients can verify the transition.

## Layout

```
pool/<suite>/main/r/retk/retk_<version>_<arch>.deb
dists/<suite>/main/binary-<arch>/Packages
dists/<suite>/main/binary-<arch>/Packages.gz
dists/<suite>/Release
dists/<suite>/Release.gpg
dists/<suite>/InRelease
retk-archive-keyring.asc
retk-archive-keyring.pgp
```

Every suite carries its own pool so that two distributions can publish the
same version string without a filename clash.

## Local run

```bash
bash scripts/apt-repo.sh stage packages site   # packages/<suite>/*.deb
GNUPGHOME=~/.gnupg-retk bash scripts/apt-repo.sh index site
```

`stage` copies packages into the pool; `index` rebuilds and signs every suite
found under `site/pool`. `GPG_KEY_ID` selects the signer when the keyring holds
more than one secret key.
