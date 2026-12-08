#!/usr/bin/env bash
# AegisOps composite-action runner (v14 hardened).
#
# Security contract (reviewer finding, verified in v13): NO GitHub
# expression interpolation of user inputs into shell. action.yml passes
# every input through env: vars; this script validates them strictly
# and builds the command as a bash array with every expansion quoted,
# so hostile input like '$(touch /tmp/pwned)', '; rm -rf', backticks,
# or embedded newlines is rejected or passed as inert argv data —
# never executed.
#
# Env in:  AEGISOPS_TARGET (required), AEGISOPS_MODE (safe|deep),
#          AEGISOPS_OWNERSHIP_TOKEN, AEGISOPS_FAIL_ON
#          (critical|high|medium|low), AEGISOPS_PACKAGES,
#          AEGISOPS_OUT, AEGISOPS_PYTHON, GITHUB_OUTPUT (optional).
set -uo pipefail

fail() {
  echo "::error::aegisops action: $1" >&2
  exit 2
}

TARGET="${AEGISOPS_TARGET:-}"
MODE="${AEGISOPS_MODE:-safe}"
TOKEN="${AEGISOPS_OWNERSHIP_TOKEN:-}"
FAIL_ON="${AEGISOPS_FAIL_ON:-high}"
PACKAGES="${AEGISOPS_PACKAGES:-}"
OUT="${AEGISOPS_OUT:-aegisops.sarif.json}"
PYTHON_BIN="${AEGISOPS_PYTHON:-python3}"

# --- Strict validation ---------------------------------------------------
# Target: single http/https URL, no whitespace or shell metacharacters.
if [[ -z "$TARGET" ]]; then fail "target input is required"; fi
if [[ "$TARGET" =~ [[:space:]] ]]; then fail "target must not contain whitespace"; fi
URL_RE='^https?://[][A-Za-z0-9._~:/?#@!$%&()*+,;=-]+$'
if [[ ! "$TARGET" =~ $URL_RE ]]; then
  fail "target must be an http:// or https:// URL"
fi

# Mode: allowlist only.
case "$MODE" in
  safe|deep) ;;
  *) fail "mode must be 'safe' or 'deep'" ;;
esac

# fail-on: allowlist only.
case "$FAIL_ON" in
  critical|high|medium|low) ;;
  *) fail "fail-on must be one of critical|high|medium|low" ;;
esac

# Ownership token: aegisops-verify=<hex-ish> shape, no metacharacters.
if [[ -n "$TOKEN" && ! "$TOKEN" =~ ^aegisops-verify=[A-Za-z0-9_-]{16,}$ ]]; then
  fail "ownership-token has an invalid format"
fi

# Packages: a plain relative path to a manifest file, nothing else.
if [[ -n "$PACKAGES" ]]; then
  if [[ ! "$PACKAGES" =~ ^[A-Za-z0-9._/-]+$ ]]; then
    fail "packages must be a plain file path"
  fi
  case "$PACKAGES" in
    /*|*..*) fail "packages must be a relative path inside the repo" ;;
  esac
fi

# Output path: plain filename/path, no metacharacters.
if [[ ! "$OUT" =~ ^[A-Za-z0-9._/-]+$ ]]; then
  fail "output path has an invalid format"
fi

# --- Build argv as an array (no word splitting, no eval) -----------------
ARGS=(-m aegisops.agent "$TARGET" --format sarif --fail-on "$FAIL_ON"
      --artifacts-dir aegisops-artifacts --evidence-dir aegisops-evidence)
if [[ "$MODE" == "deep" ]]; then
  ARGS+=(--deep)
else
  ARGS+=(--safe)
fi
if [[ -n "$TOKEN" ]]; then
  ARGS+=(--ownership-token "$TOKEN")
fi
if [[ -n "$PACKAGES" ]]; then
  ARGS+=("$PACKAGES")
fi

"$PYTHON_BIN" "${ARGS[@]}"
EXIT_CODE=$?

if [[ -n "${GITHUB_OUTPUT:-}" ]]; then
  printf 'sarif=%s\n' "$OUT" >> "$GITHUB_OUTPUT"
fi
exit "$EXIT_CODE"
