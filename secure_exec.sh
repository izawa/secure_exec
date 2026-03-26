#!/usr/bin/env bash
# secure_exec: run a command under a generated macOS sandbox-exec policy.
# PoC only: sandbox-exec and custom SBPL profiles are deprecated / unsupported.
set -euo pipefail

usage() {
  cat <<'USAGE'
Usage:
  secure_exec.sh [options] -- command [args...]

Options:
  --allow PATH          Allow read/write access to PATH. Repeatable.
                        Defaults to the working directory.
  --allow-read PATH     Allow read-only access to PATH. Repeatable.
  --workdir PATH        Run the command from PATH. Defaults to the current directory.
  --preserve-env VAR    Preserve a specific environment variable from the caller.
                        Repeatable. PATH/LANG/LC_ALL/TERM are preserved by default.
  --no-network          Do not allow outbound network access.
  --print-profile       Print the generated sandbox profile and exit.
  --debug               Add (debug deny) to the profile and print extra info.
  -h, --help            Show this help.

Examples:
  ./secure_exec.sh -- python3 -m pip install requests
  ./secure_exec.sh --allow "$PWD/.venv" -- python3 -m pip install -r requirements.txt
  ./secure_exec.sh --preserve-env HTTPS_PROXY --preserve-env HTTP_PROXY \
    -- python3 -m pip install private-package

Notes:
  * This is a PoC for macOS sandbox-exec.
  * By default HOME/TMPDIR are replaced with temporary sandbox-local paths.
  * PIP_CONFIG_FILE is set to /dev/null and PIP_KEYRING_PROVIDER=disabled.
  * Current directory, extra --allow paths, and VIRTUAL_ENV are writable.
  * Paths that would include ~/.ssh, ~/.aws, ~/.gnupg, ~/.netrc, or
    ~/Library/Keychains are rejected.
USAGE
}

die() {
  echo "secure_exec: $*" >&2
  exit 1
}

warn() {
  echo "secure_exec: warning: $*" >&2
}

sb_escape() {
  local s
  s=${1//\\/\\\\}
  s=${s//\"/\\\"}
  printf '%s' "$s"
}

abs_path() {
  local target dir base
  target=$1
  if [ -d "$target" ]; then
    (
      cd "$target" >/dev/null 2>&1 && pwd -P
    )
    return
  fi

  dir=$(dirname "$target")
  base=$(basename "$target")
  dir=$(
    cd "$dir" >/dev/null 2>&1 && pwd -P
  ) || return 1
  printf '%s/%s\n' "$dir" "$base"
}

resolve_cmd() {
  local cmd found
  cmd=$1
  if [[ "$cmd" == */* ]]; then
    abs_path "$cmd"
    return
  fi

  found=$(command -v -- "$cmd" 2>/dev/null || true)
  [ -n "$found" ] || return 1
  abs_path "$found"
}

is_prefix_path() {
  local prefix path
  prefix=${1%/}
  path=$2
  [ -n "$prefix" ] || prefix=/
  if [ "$prefix" = / ]; then
    return 0
  fi
  [ "$path" = "$prefix" ] || [[ "$path" == "$prefix/"* ]]
}

append_path_lines() {
  local mode path escaped
  mode=$1
  shift
  for path in "$@"; do
    [ -n "$path" ] || continue
    escaped=$(sb_escape "$path")
    case "$mode" in
      ro)
        printf '(allow file-read* (subpath "%s"))\n' "$escaped"
        ;;
      rw)
        printf '(allow file-read* file-write* (subpath "%s"))\n' "$escaped"
        ;;
      *)
        die "internal error: unknown mode $mode"
        ;;
    esac
  done
}

network_enabled=1
print_profile=0
debug_profile=0
workdir=$PWD

allow_rw=()
allow_ro=()
preserve_env=(PATH LANG LC_ALL TERM)

while [ "$#" -gt 0 ]; do
  case "$1" in
    --allow)
      [ "$#" -ge 2 ] || die "--allow requires a path"
      allow_rw+=("$2")
      shift 2
      ;;
    --allow-read)
      [ "$#" -ge 2 ] || die "--allow-read requires a path"
      allow_ro+=("$2")
      shift 2
      ;;
    --workdir)
      [ "$#" -ge 2 ] || die "--workdir requires a path"
      workdir=$2
      shift 2
      ;;
    --preserve-env)
      [ "$#" -ge 2 ] || die "--preserve-env requires a variable name"
      preserve_env+=("$2")
      shift 2
      ;;
    --no-network)
      network_enabled=0
      shift
      ;;
    --print-profile)
      print_profile=1
      shift
      ;;
    --debug)
      debug_profile=1
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    --)
      shift
      break
      ;;
    *)
      die "unknown option: $1"
      ;;
  esac
done

[ "$#" -gt 0 ] || die "missing command after --"
cmd=("$@")

workdir_real=$(abs_path "$workdir") || die "cannot resolve workdir: $workdir"
real_home=$(abs_path "${HOME:-$workdir_real}") || die "cannot resolve HOME"
ssh_dir=$real_home/.ssh
aws_dir=$real_home/.aws
gnupg_dir=$real_home/.gnupg
netrc_path=$real_home/.netrc
keychains_dir=$real_home/Library/Keychains

resolved_cmd=$(resolve_cmd "${cmd[0]}") || die "command not found: ${cmd[0]}"
cmd_dir=$(dirname "$resolved_cmd")

# Default writable roots.
allow_rw=("$workdir_real" "${allow_rw[@]:-}")
allow_ro=("$cmd_dir" "${allow_ro[@]:-}")

# If running inside a virtualenv, allow it read/write because pip commonly
# writes into it and import resolution may depend on it.
if [ -n "${VIRTUAL_ENV:-}" ] && [ -d "${VIRTUAL_ENV}" ]; then
  allow_rw+=("$VIRTUAL_ENV")
fi

# Canonicalize user-provided paths.
canon_allow_rw=()
for p in "${allow_rw[@]:-}"; do
  [ -n "$p" ] || continue
  rp=$(abs_path "$p") || die "cannot resolve path for --allow: $p"
  canon_allow_rw+=("$rp")
done
allow_rw=("${canon_allow_rw[@]:-}")

canon_allow_ro=()
for p in "${allow_ro[@]:-}"; do
  [ -n "$p" ] || continue
  rp=$(abs_path "$p") || die "cannot resolve path for --allow-read: $p"
  canon_allow_ro+=("$rp")
done
allow_ro=("${canon_allow_ro[@]:-}")

# Reject allow paths that would expose common secret locations.
for p in "${allow_rw[@]:-}" "${allow_ro[@]:-}"; do
  [ -n "$p" ] || continue
  if is_prefix_path "$p" "$ssh_dir" || \
     is_prefix_path "$p" "$aws_dir" || \
     is_prefix_path "$p" "$gnupg_dir" || \
     is_prefix_path "$p" "$netrc_path" || \
     is_prefix_path "$p" "$keychains_dir"; then
    die "allow path is too broad and would expose a secret location: $p"
  fi
done

# Prepare isolated HOME/TMPDIR.
base_tmp=${TMPDIR:-/tmp}
base_tmp=${base_tmp%/}
temp_root=$(mktemp -d "$base_tmp/secure_exec.XXXXXX")
cleanup() {
  rm -rf "$temp_root"
}
trap cleanup EXIT HUP INT TERM

sandbox_home=$temp_root/home
sandbox_tmp=$temp_root/tmp
sandbox_cache=$sandbox_home/.cache
sandbox_pip_cache=$sandbox_cache/pip
sandbox_userbase=$sandbox_home/.local
mkdir -p "$sandbox_home" "$sandbox_tmp" "$sandbox_pip_cache" "$sandbox_userbase"

allow_rw+=("$sandbox_home" "$sandbox_tmp")
allow_ro+=("/dev")

# Common read-only system roots for normal CLI execution on macOS.
system_ro=(
  /System
  /usr
  /bin
  /sbin
  /etc
  /private/etc
  /usr/local
  /opt/homebrew
  /Library/Developer
  /Applications/Xcode.app
)

profile=$temp_root/secure_exec.sb
{
  echo '(version 1)'
  if [ "$debug_profile" -eq 1 ]; then
    echo '(debug deny)'
  fi
  echo '(deny default)'
  echo '(allow process-fork)'
  echo '(allow process-exec)'
  echo '(allow sysctl-read)'
  echo '(allow mach-lookup)'
  if [ "$network_enabled" -eq 1 ]; then
    echo '(allow network-outbound)'
  fi

  append_path_lines ro "${system_ro[@]}"
  append_path_lines ro "${allow_ro[@]:-}"
  append_path_lines rw "${allow_rw[@]:-}"

  printf '(allow file-read* file-write* (literal "%s"))\n' "$(sb_escape /dev/null)"
  printf '(allow file-read* (literal "%s"))\n' "$(sb_escape /dev/urandom)"
  printf '(allow file-read* (literal "%s"))\n' "$(sb_escape /dev/random)"
} > "$profile"

if [ "$print_profile" -eq 1 ]; then
  cat "$profile"
  exit 0
fi

[ "$(uname -s 2>/dev/null || true)" = Darwin ] || die 'sandbox-exec is only available on macOS. Use --print-profile to inspect the generated profile elsewhere.'
command -v sandbox-exec >/dev/null 2>&1 || die 'sandbox-exec was not found in PATH.'

# Build a minimal environment. env -i intentionally drops SSH_AUTH_SOCK,
# AWS credentials, tokens, etc. Only explicit allowlisted vars survive.
clean_env=(
  "HOME=$sandbox_home"
  "TMPDIR=$sandbox_tmp"
  "TMP=$sandbox_tmp"
  "TEMP=$sandbox_tmp"
  "PATH=${PATH:-/usr/bin:/bin:/usr/sbin:/sbin:/opt/homebrew/bin:/usr/local/bin}"
  "PIP_CONFIG_FILE=/dev/null"
  "PIP_KEYRING_PROVIDER=disabled"
  "PIP_DISABLE_PIP_VERSION_CHECK=1"
  "PIP_CACHE_DIR=$sandbox_pip_cache"
  "PIP_NO_INPUT=1"
  "PYTHONUSERBASE=$sandbox_userbase"
  "PYTHONNOUSERSITE=1"
  "XDG_CACHE_HOME=$sandbox_cache"
)

for name in "${preserve_env[@]:-}"; do
  case "$name" in
    HOME|TMPDIR|TMP|TEMP|PIP_CONFIG_FILE|PIP_KEYRING_PROVIDER|PIP_CACHE_DIR|PYTHONUSERBASE|PYTHONNOUSERSITE|XDG_CACHE_HOME)
      continue
      ;;
  esac
  if [ "${!name+x}" = x ]; then
    clean_env+=("$name=${!name}")
  fi
done

if [ "$debug_profile" -eq 1 ]; then
  warn "workdir=$workdir_real"
  warn "command=$resolved_cmd"
  warn "profile=$profile"
  warn "temp_root=$temp_root"
fi

cd "$workdir_real"
exec env -i "${clean_env[@]}" sandbox-exec -f "$profile" "$resolved_cmd" "${cmd[@]:1}"
