#!/usr/bin/env bash
# Usage: bash tools/native.sh <pinned library checkout> <pinned upstream checkout> <bazelisk>
set -euo pipefail
ulimit -c 0
root=$(cd "$(dirname "$0")/.." && pwd)
lib=$(realpath "$1")
compiler=$(realpath "$2")
bazel=$(realpath "$3")
test "$(uname -s)" = Linux
test "$(uname -m)" = x86_64
grep -qw avx2 /proc/cpuinfo
test "$(git -C "$compiler" rev-parse HEAD)" = 3237c1496bb7566637d2bacf51c67d8c984d4e56
test -x "$compiler/rattle/build/rattle"
pin=a38df5bef702524c490adac9f926b3b7c4fc22f1
git -C "$lib" cat-file -e "$pin^{commit}"
mkdir -p "$root/.work"
work=$(mktemp -d "$root/.work/native-XXXXXXXX")
mkdir "$work/dtf"
ln -s "$compiler" "$work/rattle"
# Absolute //seedworks etc. labels belong to one module. Never copy a dirty library tree.
git -C "$lib" -c core.autocrlf=false archive "$pin" | tar -xf - -C "$work/dtf"
cp -R "$root/src" "$work/dtf/src"
cd "$work/dtf"
python3 -B -m analyzers.structure "$root"
"$bazel" build //src/Messages.Api:messages_api
"$bazel" test --test_output=errors --nocache_test_results \
  //src/Messages.Domain.Tests:domain_test //src/Messages.IntegrationTests:integration_test //src/Messages.Api:http_test \
  //src/Messages.Api:jwt_test //src/Messages.Storage:access_test
python3 -B -X utf8 "$root/tools/live.py" "$work/dtf/bazel-bin/src/Messages.Api/messages_api" --pg-bin "$(pg_config --bindir)"
