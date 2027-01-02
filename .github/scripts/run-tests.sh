#!/usr/bin/env bash
# Runs all tests of one machine, so that a run needs only one Linux and one Windows job.
# Usage: run-tests.sh offline PYTHON... | live ENGINE... | leftovers
set -uo pipefail

action="$1"
shift

python_in() {
  if [[ "${RUNNER_OS:-}" == Windows ]]; then echo "$1/Scripts/python"; else echo "$1/bin/python"; fi
}

# Without network; the test files run side by side. The engines are the ones a user would get
# from PyPI today, not those of uv.lock.
offline() {
  local failed=0 version python name
  local names=(core detect provision updates browsers camoucat "client sync" "client async")
  for version in "$@"; do
    uv venv -q --clear --python "$version" .venv || return 1
    uv pip install -q --upgrade . || return 1
    python="$(python_in .venv)"
    echo "Python $version: $(uv pip list 2>/dev/null |
      grep -iE "^(curl|wreq|scrapling|seleniumbase|patchright)" | tr -s ' \n' ' ')"
    local pids=() logs
    logs="$(mktemp -d)"
    for name in "${names[@]}"; do
      # shellcheck disable=SC2086  # "client sync" is a file and its argument
      set -- $name
      "$python" "tests/test_$1.py" "${@:2}" >"$logs/$name" 2>&1 &
      pids+=($!)
    done
    for index in "${!names[@]}"; do
      name="${names[$index]}"
      if wait "${pids[$index]}"; then
        echo "ok      $name"
      else
        failed=1
        echo "FAILED  $name"
        echo "::group::$name"
        tail -n 200 "$logs/$name"
        echo "::endgroup::"
      fi
    done
  done
  return "$failed"
}

# On public Cloudflare test pages, one engine after the other: they share one IP address.
live() {
  local failed=0 engine
  for engine in "$@"; do
    "$(python_in .venv)" tests/test_server.py "$engine" || failed=1
  done
  return "$failed"
}

# No browser process and no file may stay behind.
leftovers() {
  local folder=/tmp processes files
  sleep 3
  if [[ "${RUNNER_OS:-}" == Windows ]]; then
    folder="$(cygpath "$TEMP")"
    processes="$(tasklist | grep -iE "chrome|brave|camoucat" || true)"
  else
    processes="$(ps -eo pid,ppid,etime,args | grep -iE "chrome|brave|camoucat|Xvfb" |
      grep -v grep || true)"
  fi
  files="$(ls -d "$folder"/{sp-,uc_,playwright,camoucat}* downloaded_files 2>/dev/null || true)"
  echo "processes: ${processes:-none}" | cut -c1-300
  echo "files: ${files:-none}"
  [[ -z "$processes$files" ]]
}

"$action" "$@"
