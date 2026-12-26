#!/usr/bin/env bash
# Usage: bash tools/native.sh <library checkout> <upstream checkout> <bazelisk> [output binary]
set -euo pipefail
ulimit -c 0
root=$(cd "$(dirname "$0")/.." && pwd)
lib=$(realpath "$1")
compiler=$(realpath "$2")
bazel=$(realpath "$3")
if [[ $# == 4 ]]; then output=$(realpath -m "$4"); fi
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
mkdir -p "$work/dtf/tools/messages_checks"
cp "$root/tools/messages_checks/BUILD.bazel" "$work/dtf/tools/messages_checks/"
cd "$work/dtf"
"$bazel" query --output=streamed_jsonproto '//src/...' > "$work/messages.jsonl"
python3 -B -m analyzers.dependencies . "$work/messages.jsonl"
"$bazel" build //src/Messages.Api:messages_api
"$bazel" test --test_output=all --nocache_test_results \
  //tools/messages_checks:{domain,integration,http,jwt,access}_test
binary="$work/dtf/bazel-bin/src/Messages.Api/messages_api"
python3 -B -X utf8 "$root/tools/live.py" "$binary" --pg-bin "$(pg_config --bindir)"
if [[ $# == 4 ]]; then install -m 0555 "$binary" "$output"; fi
