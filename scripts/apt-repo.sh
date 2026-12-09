#!/bin/sh
#
# Build and sign the apt repository served from the gh-pages branch.
#
#   apt-repo.sh stage <packages-dir> <site-dir>
#       copy <packages-dir>/<suite>/*.deb into <site-dir>/pool/<suite>/main/r/retk/
#
#   apt-repo.sh index <site-dir>
#       regenerate dists/<suite>/main/binary-<arch>/Packages{,.gz},
#       dists/<suite>/Release and the signed Release.gpg and InRelease
#
# <site-dir> is the repository root served over HTTPS. Its root must hold
# retk-archive-keyring.asc. GNUPGHOME must contain exactly one signing key,
# or GPG_KEY_ID must name the key to use. Requires gpg, gzip and
# apt-ftparchive from apt-utils.
set -eu

LC_ALL=C
export LC_ALL

usage() {
    echo "usage: $0 stage <packages-dir> <site-dir>" >&2
    echo "       $0 index <site-dir>" >&2
    exit 2
}

die() {
    echo "$0: $*" >&2
    exit 1
}

require() {
    command -v "$1" >/dev/null 2>&1 || die "missing required tool: $1"
}

gpg_sign() {
    if [ -n "${GPG_KEY_ID:-}" ]; then
        gpg --batch --yes --local-user "$GPG_KEY_ID" "$@"
    else
        gpg --batch --yes "$@"
    fi
}

stage() {
    packages=$1
    site=$2
    [ -d "$packages" ] || die "no such directory: $packages"
    count=0
    for suite_dir in "$packages"/*; do
        [ -d "$suite_dir" ] || continue
        suite=$(basename "$suite_dir")
        case $suite in
            ''|*[!a-z0-9._-]*) die "refusing suite name: $suite" ;;
        esac
        dest="$site/pool/$suite/main/r/retk"
        mkdir -p "$dest"
        for deb in "$suite_dir"/*.deb; do
            [ -f "$deb" ] || continue
            cp -f "$deb" "$dest/"
            count=$((count + 1))
        done
    done
    [ "$count" -gt 0 ] || die "no .deb files under $packages"
    echo "staged $count package(s)"
}

# Split a Packages file with awk so every architecture-specific index lists
# that architecture plus Architecture: all. apt-ftparchive cannot filter by
# architecture on its own, and the Filename field must stay relative to the
# repository root, so the split happens after generation.
split_arch() {
    arch=$1
    master=$2
    awk -v want="$arch" '
        BEGIN { RS = ""; ORS = "\n\n" }
        {
            arch = ""
            n = split($0, line, "\n")
            for (i = 1; i <= n; i++) {
                if (line[i] ~ /^Architecture: /) {
                    arch = line[i]
                    sub(/^Architecture: /, "", arch)
                }
            }
            if (arch == want || arch == "all") print
        }' "$master"
}

index() {
    site=$1
    [ -d "$site" ] || die "no such directory: $site"
    require apt-ftparchive
    require dpkg-deb
    require gzip
    require gpg
    require awk
    require mktemp

    cd "$site"

    [ -f retk-archive-keyring.asc ] ||
        echo "$0: warning: retk-archive-keyring.asc is not at the repository root" >&2

    for pool_dir in pool/*; do
        [ -d "$pool_dir" ] || continue
        suite=$(basename "$pool_dir")
        pkg_dir="$pool_dir/main/r/retk"
        [ -d "$pkg_dir" ] || continue

        arch_list=""
        count=0
        for deb in "$pkg_dir"/*.deb; do
            [ -f "$deb" ] || continue
            count=$((count + 1))
            arch=$(dpkg-deb -f "$deb" Architecture)
            case $arch in
                all) ;;
                *) case " $arch_list " in
                       *" $arch "*) ;;
                       *) arch_list="$arch_list $arch" ;;
                   esac ;;
            esac
        done
        [ "$count" -gt 0 ] || continue
        [ -n "$arch_list" ] || die "no architecture-specific packages for suite $suite"
        arch_list=$(printf '%s' "$arch_list" | sed 's/^ *//')

        master=$(mktemp)
        trap 'rm -f "$master"' EXIT
        apt-ftparchive packages "$pool_dir" > "$master"

        for arch in $arch_list; do
            out="dists/$suite/main/binary-$arch"
            mkdir -p "$out"
            split_arch "$arch" "$master" > "$out/Packages"
            gzip -9n -c "$out/Packages" > "$out/Packages.gz"
        done
        rm -f "$master"
        trap - EXIT

        apt-ftparchive \
            -o APT::FTPArchive::Release::Origin="RETK" \
            -o APT::FTPArchive::Release::Label="RETK" \
            -o APT::FTPArchive::Release::Suite="$suite" \
            -o APT::FTPArchive::Release::Codename="$suite" \
            -o APT::FTPArchive::Release::Architectures="$arch_list" \
            -o APT::FTPArchive::Release::Components="main" \
            -o APT::FTPArchive::Release::Description="RETK packages for $suite" \
            release "dists/$suite" > "dists/$suite/Release"

        rm -f "dists/$suite/Release.gpg" "dists/$suite/InRelease"
        gpg_sign --armor --detach-sign --output "dists/$suite/Release.gpg" \
            "dists/$suite/Release"
        gpg_sign --clearsign --output "dists/$suite/InRelease" \
            "dists/$suite/Release"

        echo "indexed $suite: $(echo "$arch_list" | sed 's/^ *//'), $count package(s)"
    done
}

[ $# -ge 2 ] || usage
command=$1
shift

case $command in
    stage)
        [ $# -eq 2 ] || usage
        stage "$1" "$2"
        ;;
    index)
        [ $# -eq 1 ] || usage
        index "$1"
        ;;
    *)
        usage
        ;;
esac
