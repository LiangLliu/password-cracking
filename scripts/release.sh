#!/usr/bin/env bash
# Create a release commit and atomically push its branch and annotated tag.
set -euo pipefail

fail() { printf '%s\n' "error: $*" >&2; exit 1; }
release_request=${1:-}
case "$release_request" in major|minor|patch|v*) ;; *) fail "Usage: $0 major|minor|patch|vX.Y.Z" ;; esac
git rev-parse --git-dir >/dev/null 2>&1 || fail "Not a Git repository"
[ -z "$(git status --porcelain)" ] || fail "Commit or remove uncommitted changes before releasing"
release_branch=$(git symbolic-ref --quiet --short HEAD) || fail "Release from a branch, not detached HEAD"
[ -f Cargo.toml ] || fail "Run this script from the crate root"
release_current=$(git describe --tags --abbrev=0 --match 'v[0-9]*' 2>/dev/null || sed -n 's/^version = "\([^"]*\)"/v\1/p' Cargo.toml | head -n 1)
release_base=${release_current#v}
release_base=${release_base%%-*}
release_base=${release_base%%+*}
IFS=. read -r release_major release_minor release_patch <<< "$release_base"
[[ "$release_major" =~ ^[0-9]+$ && "$release_minor" =~ ^[0-9]+$ && "$release_patch" =~ ^[0-9]+$ ]] || fail "Invalid current version: $release_current"
case "$release_request" in
    major) release_tag="v$((10#$release_major + 1)).0.0" ;;
    minor) release_tag="v${release_major}.$((10#$release_minor + 1)).0" ;;
    patch) release_tag="v${release_major}.${release_minor}.$((10#$release_patch + 1))" ;;
    v*) release_tag=$release_request ;;
esac
[[ "$release_tag" =~ ^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?(\+[0-9A-Za-z.-]+)?$ ]] || fail "Invalid release tag: $release_tag"
printf 'Release %s from %s? [y/N] ' "$release_tag" "$release_branch"
read -r release_answer
case "$release_answer" in y|Y|yes|YES) ;; *) printf '%s\n' "Release cancelled"; exit 0 ;; esac

git pull --ff-only origin "$release_branch"
if git rev-parse --verify "refs/tags/$release_tag" >/dev/null 2>&1; then fail "Tag $release_tag already exists"; fi
release_version=${release_tag#v}
release_tmp=$(mktemp .Cargo.toml.release.XXXXXX)
trap 'rm -f -- "$release_tmp"' EXIT
awk -v version="$release_version" '
    /^version = / && !updated { $0 = "version = \"" version "\""; updated = 1 }
    { print }
    END { if (!updated) exit 1 }
' Cargo.toml > "$release_tmp"
mv -- "$release_tmp" Cargo.toml
# Use the existing dependency resolution while updating the local crate version.
cargo check --offline
git add -- Cargo.toml Cargo.lock
if ! git diff --cached --quiet; then git commit -m "chore: bump version to $release_tag"; fi
git tag -a "$release_tag" -m "Release $release_tag"
# A clean worktree after committing does not mean the branch was pushed.
git push --atomic origin "HEAD:refs/heads/$release_branch" "refs/tags/$release_tag"
printf '%s\n' "Pushed ${release_tag} and ${release_branch}; CI will build the release."
