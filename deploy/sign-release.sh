#!/usr/bin/env bash
# Signs and publishes a release that .github/workflows/release.yml left as a draft (docs/self-update.md, section 2).
# Run it on the maintainer's computer, anywhere in a checkout that has the release tag, once the release run for the
# tag has succeeded:
#
#   deploy/sign-release.sh v1.4.0 --key-file /path/to/release-key.txt
#
# The private key stays in its file: the signing command reads it there and never prints it.
# Before signing, the script checks that:
#   1. the tag on GitHub points at the same commit as the tag here, so the release built what was tagged here;
#   2. the release workflow's run for the tag succeeded, at that commit;
#   3. the release is a draft made by that workflow, with no signature yet;
#   4. release.json names this version and the expected images, and the registry serves the digests it names;
#   5. the private key matches deploy/release-public-key.txt at the tagged commit, the key the new images carry.
# Then it uploads release.json.sig, publishes the draft, and verifies what servers will download.
#
# --dry-run runs checks 1, 2, 4 and 5 and signs into a temporary folder, on a draft or a published release alike;
# it uploads and publishes nothing. On a published release the signature it makes must equal the published one.
set -euo pipefail

usage() {
  echo "usage: $0 <tag> --key-file <file> [--yes] [--dry-run]" >&2
  echo "       (or set KAJIGGER_RELEASE_KEY_FILE instead of --key-file)" >&2
  exit 2
}
fail() { echo "error: $*" >&2; exit 1; }

[ $# -ge 1 ] || usage
tag=$1
shift
key_file=${KAJIGGER_RELEASE_KEY_FILE:-}
yes=0
dry=0
while [ $# -gt 0 ]; do
  case $1 in
    --key-file) [ $# -ge 2 ] || usage; key_file=$2; shift 2 ;;
    --yes) yes=1; shift ;;
    --dry-run) dry=1; shift ;;
    *) usage ;;
  esac
done
[[ $tag =~ ^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$ ]] || fail "$tag is not a release tag (vX.Y.Z)"
[ -n "$key_file" ] || usage
[ -r "$key_file" ] || fail "cannot read the key file $key_file"
for c in git gh go; do command -v "$c" >/dev/null || fail "$c is not installed"; done

repo=${KAJIGGER_REPO:-Slopapalooza/it-kajigger}
owner=$(printf '%s' "${repo%%/*}" | tr '[:upper:]' '[:lower:]')
image="ghcr.io/$owner/it-kajigger"
version=${tag#v}
root=$(git rev-parse --show-toplevel)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
kajigger() { (cd "$root/server" && go run ./cmd/kajigger "$@"); }

echo "== $tag ($repo)"

# 1. The tag on GitHub is the tag made here.
here=$(git -C "$root" rev-parse --verify --quiet "refs/tags/$tag^{commit}") || fail "there is no tag $tag here"
there=$(git ls-remote "https://github.com/$repo.git" "refs/tags/$tag^{}" | cut -f1)
[ -n "$there" ] || there=$(git ls-remote "https://github.com/$repo.git" "refs/tags/$tag" | cut -f1)
[ "$there" = "$here" ] || fail "$tag is ${there:-missing} on GitHub but $here here"
echo "1. tag: $here, here and on GitHub"

# 2. The release run for the tag succeeded at that commit.
run=$(gh run list --repo "$repo" --workflow release.yml --branch "$tag" --limit 1 \
  --json databaseId,headSha,status,conclusion --jq '.[0] | "\(.databaseId) \(.headSha) \(.status) \(.conclusion)"')
read -r run_id run_sha run_status run_conclusion <<<"$run"
[ "${run_sha:-}" = "$here" ] && [ "${run_status:-}" = completed ] && [ "${run_conclusion:-}" = success ] ||
  fail "the release run for $tag did not succeed at $here (run: ${run:-none})"
echo "2. release run $run_id: succeeded"

# 3. A draft made by the workflow, not signed yet.
state=$(gh release view "$tag" --repo "$repo" --json isDraft,author,assets \
  --jq '"\(.isDraft) \(.author.login) \(any(.assets[]; .name == "release.json")) \(any(.assets[]; .name == "release.json.sig"))"')
if [ "$dry" = 1 ]; then
  echo "3. skipped (dry run): $state"
else
  [ "$state" = "true github-actions[bot] true false" ] ||
    fail "expected an unsigned draft made by the release workflow (draft, author, release.json, signature): $state"
  echo "3. draft: made by the release workflow, not signed yet"
fi

# 4. The manifest describes the images the release run pushed.
gh release download "$tag" --repo "$repo" --pattern release.json --dir "$work"
echo "4. release.json:"
kajigger release check -in "$work/release.json" -version "$version" -image "$image"

# 5. Sign with the key the new images carry.
pub=$( (git -C "$root" show "$tag:deploy/release-public-key.txt" 2>/dev/null || true) | tr -d '[:space:]')
if [ -z "$pub" ] && [ "$dry" = 1 ]; then
  pub=$(tr -d '[:space:]' < "$root/deploy/release-public-key.txt")
  echo "   ($tag predates deploy/release-public-key.txt; the dry run uses the current one)"
fi
[ -n "$pub" ] || fail "deploy/release-public-key.txt is missing or empty at $tag"
if [ "$dry" != 1 ] && [ "$yes" != 1 ]; then
  read -r -p "Sign and publish $tag? [y/N] " answer
  [ "$answer" = y ] || [ "$answer" = Y ] || fail "nothing was signed or published"
fi
echo "5. signing with the key for $pub"
kajigger release sign -in "$work/release.json" -key-file "$key_file" -pub "$pub"
kajigger release verify -in "$work/release.json" -pub "$pub"

if [ "$dry" = 1 ]; then
  if gh release download "$tag" --repo "$repo" --pattern release.json.sig --dir "$work/published" 2>/dev/null; then
    cmp -s "$work/release.json.sig" "$work/published/release.json.sig" ||
      fail "the signature made here differs from the published one"
    echo "dry run: the signature made here equals the published one"
  fi
  echo "dry run: nothing uploaded or published"
  exit 0
fi

gh release upload "$tag" "$work/release.json.sig" --repo "$repo"
gh release edit "$tag" --repo "$repo" --draft=false >/dev/null
echo "published"

# What servers will download.
mkdir "$work/published"
gh release download "$tag" --repo "$repo" --pattern 'release.json*' --dir "$work/published"
kajigger release verify -in "$work/published/release.json" -pub "$pub"
echo "done: https://github.com/$repo/releases/tag/$tag"
