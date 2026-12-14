#!/bin/sh

# Update Nettle's ML-KEM implementation from a committed mlkem-native export.
#
# Usage: tools/import-mlkem-native.sh REF [REPOSITORY]
#
# REF is a branch, tag, or full commit ID containing integration/nettle/manifest.
# REPOSITORY is a Git URL or local checkout. It defaults to
# https://github.com/pq-code-package/mlkem-native.git. Local imports read
# committed files only.
#
# To import the committed revision from a sibling mlkem-native checkout:
#   tools/import-mlkem-native.sh HEAD ../mlkem-native
#
# Requires Git and standard shell tools. The importer updates mlkem-native/,
# arm64/, and x86_64/, removes files dropped from the import, and records
# the exact commit in mlkem-native/REVISION. Review the changes before
# committing the import.

set -eu
umask 022

die ()
{
  printf '%s\n' "$*" >&2
  exit 1
}

case $# in
  1 | 2) ;;
  *) die "Usage: $0 REF [REPOSITORY]" ;;
esac

ref=$1
repository=${2-https://github.com/pq-code-package/mlkem-native.git}
if [ -d "$repository" ]; then
  repository=$(CDPATH= cd "$repository" && pwd -P)
fi
root=$(CDPATH= cd "$(dirname "$0")/.." && pwd -P)
[ -f "$root/Makefile.in" ] || die "Run the importer from a Nettle source tree."

# Git commands below operate on the temporary repository, even when called
# from an environment that was set up for a different repository.
unset GIT_DIR GIT_WORK_TREE GIT_INDEX_FILE GIT_COMMON_DIR \
  GIT_OBJECT_DIRECTORY GIT_ALTERNATE_OBJECT_DIRECTORIES

lock=$root/.mlkem-native-import
mkdir "$lock" || die "Cannot create $lock. Another import may be running."
stage=$lock/new
backup=$lock/old
changes=$lock/changes
installing=no

restore ()
{
  result=0
  while IFS= read -r path; do
    if [ -f "$backup/$path" ]; then
      mv -f "$backup/$path" "$root/$path" || result=1
    else
      rm -f "$root/$path" || result=1
    fi
  done < "$changes"
  return "$result"
}

cleanup ()
{
  status=$?
  trap - 0 HUP INT TERM
  if [ "$installing" = yes ] && ! restore; then
    die "Could not restore all files. The import backup is in $backup."
  fi
  rm -rf "$lock"
  exit "$status"
}

trap cleanup 0
trap 'exit 1' HUP INT TERM

mkdir "$stage" "$backup"
upstream=$lock/upstream
git init -q "$upstream"
git -C "$upstream" fetch --quiet --no-tags --depth 1 -- "$repository" "$ref"
commit=$(git -C "$upstream" rev-parse --verify 'FETCH_HEAD^{commit}')

# The manifest and every imported file must be a regular Git blob. Read from
# the resolved commit even when REPOSITORY refers to a local checkout.
copy_blob ()
{
  entry=$(git -C "$upstream" ls-tree "$commit" -- "$1")
  mode=${entry%% *}
  case $mode in
    100644 | 100755) ;;
    *) die "Missing or non-regular file in mlkem-native export: $1" ;;
  esac
  git -C "$upstream" cat-file blob "$commit:$1" > "$2"
  if [ "$mode" = 100755 ]; then
    chmod a+x "$2"
  fi
}

# Accept only literal relative paths. The existing destination list takes
# one field per line and the upstream manifest takes source/destination pairs.
validate_list ()
{
  awk -v fields="$1" '
    function safe_path(path, parts, n, i) {
      n = split(path, parts, "/")
      for (i = 1; i <= n; i++)
        if (parts[i] !~ /^[A-Za-z0-9_][A-Za-z0-9_.-]*$/)
          return 0
      return n > 0
    }
    /^[[:space:]]*(#|$)/ { next }
    {
      dest = $NF
      if (NF != fields || !safe_path($1) || !safe_path(dest) || seen[dest]++ ||
          dest !~ /^(mlkem-native\/|(arm64|x86_64)\/[A-Za-z0-9_.-]+[.]asm$)/ ||
          dest == "mlkem-native/import-files" || dest == "mlkem-native/REVISION")
        exit 1
      if (fields == 2)
        print $1, dest
      else
        print dest
      count++
    }
    END { if (!count) exit 1 }
  ' "$2"
}

manifest=integration/nettle/manifest
copy_blob "$manifest" "$lock/manifest"
validate_list 2 "$lock/manifest" > "$lock/pairs" \
  || die "Invalid file list in $manifest."

while read -r source destination; do
  mkdir -p "$stage/${destination%/*}"
  copy_blob "$source" "$stage/$destination"
done < "$lock/pairs"

for path in mlkem_native.c mlkem_native.h nettle-config.h; do
  [ -f "$stage/mlkem-native/$path" ] \
    || die "Missing mlkem-native/$path in $manifest."
done
for arch in arm64 x86_64; do
  [ -d "$stage/$arch" ] || die "Missing $arch assembly in $manifest."
done

new_list=$stage/mlkem-native/import-files
awk '{ print $2 }' "$lock/pairs" > "$lock/destinations"
LC_ALL=C sort "$lock/destinations" > "$new_list"

origin=$repository
if [ -d "$repository" ]; then
  # Keep a stable provenance URL when importing from a developer checkout.
  origin=$(git -C "$repository" config --get remote.origin.url 2>/dev/null) \
    || origin=$(CDPATH= cd "$repository" && pwd -P)
fi
printf 'repository %s\ncommit %s\n' "$origin" "$commit" \
  > "$stage/mlkem-native/REVISION"

check_destination ()
{
  path=$1
  [ ! -L "$root/$path" ] && { [ ! -e "$root/$path" ] || [ -f "$root/$path" ]; } \
    || die "Destination is not a regular file: $path"
  while [ "${path%/*}" != "$path" ]; do
    path=${path%/*}
    [ ! -L "$root/$path" ] && { [ ! -e "$root/$path" ] || [ -d "$root/$path" ]; } \
      || die "Destination parent is not a directory: $path"
  done
}

old_list=mlkem-native/import-files
check_destination "$old_list"
: > "$lock/owned"
if [ -f "$root/$old_list" ]; then
  validate_list 1 "$root/$old_list" > "$lock/owned" \
    || die "Invalid previous file list in $old_list."
  printf '%s\n' "$old_list" mlkem-native/REVISION >> "$lock/owned"
fi

cat "$lock/owned" "$new_list" > "$lock/affected"
printf '%s\n' "$old_list" mlkem-native/REVISION >> "$lock/affected"
LC_ALL=C sort -u "$lock/affected" > "$lock/paths"

# Check for collisions and back up every changed path before replacing any.
: > "$changes"
while IFS= read -r destination; do
  check_destination "$destination"
  if [ -f "$root/$destination" ]; then
    grep -Fqx "$destination" "$lock/owned" \
      || die "Would overwrite a file outside the previous import: $destination"
    if [ -f "$stage/$destination" ] \
       && cmp -s "$stage/$destination" "$root/$destination" \
       && { { [ -x "$stage/$destination" ] && [ -x "$root/$destination" ]; } \
            || { [ ! -x "$stage/$destination" ] && [ ! -x "$root/$destination" ]; }; }; then
      continue
    fi
    mkdir -p "$backup/${destination%/*}"
    cp -p "$root/$destination" "$backup/$destination"
  elif [ ! -f "$stage/$destination" ]; then
    continue
  fi
  printf '%s\n' "$destination" >> "$changes"
done < "$lock/paths"

installing=yes
while IFS= read -r destination; do
  if [ -f "$stage/$destination" ]; then
    mkdir -p "$root/${destination%/*}"
    mv -f "$stage/$destination" "$root/$destination"
  else
    rm -f "$root/$destination"
  fi
done < "$changes"
installing=no

printf 'Imported mlkem-native %s\n' "$commit"
