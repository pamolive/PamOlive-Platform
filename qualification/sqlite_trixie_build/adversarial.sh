#!/bin/sh
set -eu

cd /opt/sqlite-build/tree
patches=/opt/sqlite-inputs/patches
(cd "$patches" && sha256sum --check --strict ../patches.sha256)

# Apply only the upstream regression tests after building the pinned package.
# fts5content.test does not apply to Debian's 3.55.0 source and is excluded.
git apply --check --include=ext/rtree/rtreeE.test \
  "$patches/64d79a5962b8ab0dbc77526a41efdc3002c740b6.patch"
git apply --whitespace=nowarn --include=ext/rtree/rtreeE.test \
  "$patches/64d79a5962b8ab0dbc77526a41efdc3002c740b6.patch"
git apply --check \
  --include=ext/fts5/test/fts5aux.test \
  --include=ext/fts5/test/fts5corrupt3.test \
  "$patches/3504ed01978e059f6cdc1610d91e6ce77b59cd2b.patch"
git apply --whitespace=nowarn \
  --include=ext/fts5/test/fts5aux.test \
  --include=ext/fts5/test/fts5corrupt3.test \
  "$patches/3504ed01978e059f6cdc1610d91e6ce77b59cd2b.patch"

git apply --check \
  --include=ext/fts5/test/fts5aux.test \
  --include=ext/fts5/test/fts5corrupt3.test \
  --include=ext/fts5/test/fts5corrupt5.test \
  --include=ext/fts5/test/fts5misc.test \
  "$patches/028c36f0c9d947aae67fe00aa37b7464c6596d7a.patch"
git apply --whitespace=nowarn \
  --include=ext/fts5/test/fts5aux.test \
  --include=ext/fts5/test/fts5corrupt3.test \
  --include=ext/fts5/test/fts5corrupt5.test \
  --include=ext/fts5/test/fts5misc.test \
  "$patches/028c36f0c9d947aae67fe00aa37b7464c6596d7a.patch"

for patch in \
  2e21a28e8d6f579abceae3e995797a866e83356e \
  2f98790dd224128726c92a5771334d50fbab5f3a; do
  git apply --check --include='ext/fts5/test/*.test' "$patches/$patch.patch"
  git apply --whitespace=nowarn --include='ext/fts5/test/*.test' "$patches/$patch.patch"
done

make -C debian/8.6 -j2 testfixture
grep -q 'FTS5_CURSOR_PTR' debian/8.6/fts5.c

summary=/opt/sqlite-build/adversarial-summary.txt
: > "$summary"
sha256sum debian/8.6/fts5.c >> "$summary"
failures=0
for source in \
  ext/rtree/rtreeE.test \
  ext/fts5/test/fts5aux.test \
  ext/fts5/test/fts5corrupt3.test \
  ext/fts5/test/fts5corrupt5.test \
  ext/fts5/test/fts5corruptD.test \
  ext/fts5/test/fts5misc.test \
  ext/fts5/test/fts5secure.test; do
  test=${source##*/}
  test=${test%.test}
  log="/opt/sqlite-build/$test.log"
  if timeout 180 debian/8.6/testfixture "$source" > "$log" 2>&1; then
    result=$(grep -E '0 errors out of [1-9][0-9]* tests' "$log" | tail -n 1)
    if [ -n "$result" ]; then
      printf '%s: %s\n' "$test" "$result" >> "$summary"
      continue
    fi
  fi
  failures=$((failures + 1))
  printf '%s: FAILED\n' "$test" >> "$summary"
  tail -n 40 "$log"
done
log=/opt/sqlite-build/fts5content_154741.log
if timeout 180 debian/8.6/testfixture /opt/sqlite-inputs/fts5content_154741.test > "$log" 2>&1; then
  result=$(grep -E '0 errors out of [1-9][0-9]* tests' "$log" | tail -n 1)
  if [ -n "$result" ]; then
    printf 'fts5content_154741: %s\n' "$result" >> "$summary"
  else
    failures=$((failures + 1))
    printf 'fts5content_154741: FAILED\n' >> "$summary"
    tail -n 40 "$log"
  fi
else
  failures=$((failures + 1))
  printf 'fts5content_154741: FAILED\n' >> "$summary"
  tail -n 40 "$log"
fi
cat "$summary"
test "$failures" -eq 0
