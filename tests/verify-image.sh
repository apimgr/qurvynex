#!/usr/bin/env bash
# @@License      : MIT
# @@Description  : Test the locally built qurvynex runtime image (AI.md PART 26)

set -eo pipefail

test_script_path="${BASH_SOURCE[0]}"
case "$test_script_path" in
  /*) ;;
  *) test_script_path="$PWD/$test_script_path" ;;
esac
test_script_dir="$(cd "${test_script_path%/*}" && pwd -P)"
exec bash "$test_script_dir/../docker/verify-image.sh" "$@"
