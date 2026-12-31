#!/usr/bin/env bash
set -euo pipefail

# Atomic symlink deployer with portable deploy locking, pre-flight manifest SRI check,
# post-cutover health/header gate, automatic rollback, and `--rollback` recovery.
# Usage:
#   atomic_release.sh <deploy_root> <release_name> [health_url] [audit_script]
#   atomic_release.sh <deploy_root> --rollback [health_url] [audit_script]

DEPLOY_ROOT="${1:?deploy_root required}"
RELEASE_NAME="${2:?release_name required}"
HEALTH_URL="${3:-}"
AUDIT_SCRIPT="${4:-}"
KEEP_RELEASES="${KEEP_RELEASES:-5}"
MANIFEST_REL="${MANIFEST_REL:-build/manifest.json}"
MANIFEST_URL_PATH="/${MANIFEST_REL#/}"
VERIFY_RETRIES="${VERIFY_RETRIES:-3}"
VERIFY_DELAY_SEC="${VERIFY_DELAY_SEC:-0.15}"
SKIP_PREFLIGHT="${SKIP_PREFLIGHT:-0}"
AUDIT_REQUIRE_SRI="${AUDIT_REQUIRE_SRI:-0}"
LOCK_WAIT_ITERS="${LOCK_WAIT_ITERS:-100}"

RELEASES_DIR="${DEPLOY_ROOT}/releases"
TARGET_DIR="${RELEASES_DIR}/${RELEASE_NAME}"
CURRENT_LINK="${DEPLOY_ROOT}/current"
PREVIOUS_LINK="${DEPLOY_ROOT}/previous"
LOCK_DIR="${DEPLOY_ROOT}/.deploy.lock"
LOCK_ACQUIRED=0

canonical_dir() {
  local p="$1"
  if [[ -d "$p" ]]; then
    (cd "$p" && pwd -P)
  fi
}

cleanup() {
  if [[ "${LOCK_ACQUIRED}" -eq 1 ]]; then
    rm -rf "${LOCK_DIR}" 2>/dev/null || true
  fi
}
trap cleanup EXIT

acquire_lock() {
  mkdir -p "${DEPLOY_ROOT}"
  local attempt=0
  local no_pid_iters=0
  while ! mkdir "${LOCK_DIR}" 2>/dev/null; do
    if [[ -f "${LOCK_DIR}/pid" ]]; then
      no_pid_iters=0
      local owner_pid
      owner_pid="$(cat "${LOCK_DIR}/pid" 2>/dev/null || true)"
      if [[ -z "${owner_pid}" || ! "${owner_pid}" =~ ^[0-9]+$ ]] || ! kill -0 "${owner_pid}" 2>/dev/null; then
        rm -rf "${LOCK_DIR}" 2>/dev/null || true
        continue
      fi
    else
      no_pid_iters=$((no_pid_iters + 1))
      if [[ "${no_pid_iters}" -ge 20 ]]; then
        rm -rf "${LOCK_DIR}" 2>/dev/null || true
        no_pid_iters=0
        continue
      fi
    fi
    attempt=$((attempt + 1))
    if [[ "${attempt}" -ge "${LOCK_WAIT_ITERS}" ]]; then
      echo "ERROR: timed out waiting for deploy lock ${LOCK_DIR}" >&2
      exit 3
    fi
    sleep 0.05
  done
  printf '%s\n' "$$" > "${LOCK_DIR}/pid"
  LOCK_ACQUIRED=1
}

acquire_lock

swap_symlink_atomically() {
  local dest_target="$1"
  local link_path="$2"
  local tmp_link="${link_path}.tmp.$$"
  rm -f "${tmp_link}"
  ln -s "${dest_target}" "${tmp_link}"
  if mv -Tf "${tmp_link}" "${link_path}" 2>/dev/null; then
    return 0
  fi
  # Portable fallback (macOS/BSD `mv` lacks `-T` and would move inside directory target)
  python3 -c 'import os, sys; os.replace(sys.argv[1], sys.argv[2])' "${tmp_link}" "${link_path}"
}

verify_live_gate() {
  local try=1
  while [[ "${try}" -le "${VERIFY_RETRIES}" ]]; do
    if [[ -n "${AUDIT_SCRIPT}" ]]; then
      local audit_args=(--url="${HEALTH_URL}" --manifest="${MANIFEST_URL_PATH}")
      if [[ "${AUDIT_NO_STORE:-0}" == "1" ]]; then
        audit_args+=(--check-no-store)
      fi
      if [[ "${AUDIT_NO_HSTS:-0}" == "1" ]]; then
        audit_args+=(--no-hsts)
      fi
      if [[ "${AUDIT_REQUIRE_SRI}" == "1" ]]; then
        audit_args+=(--require-sri)
      fi
      if node "${AUDIT_SCRIPT}" "${audit_args[@]}" >/dev/null 2>&1; then
        return 0
      fi
    else
      if curl -fsS -m 5 "${HEALTH_URL}" >/dev/null 2>&1; then
        return 0
      fi
    fi
    if [[ "${try}" -lt "${VERIFY_RETRIES}" ]]; then
      sleep "${VERIFY_DELAY_SEC}"
    fi
    try=$((try + 1))
  done
  return 1
}

if [[ "${RELEASE_NAME}" == "--rollback" ]]; then
  if [[ ! -L "${PREVIOUS_LINK}" ]]; then
    echo "ERROR: no previous symlink found at ${PREVIOUS_LINK}" >&2
    exit 2
  fi
  ROLLBACK_TARGET="$(readlink "${PREVIOUS_LINK}")"
  ROLLBACK_DIR="${ROLLBACK_TARGET}"
  if [[ "${ROLLBACK_DIR}" != /* ]]; then
    ROLLBACK_DIR="${DEPLOY_ROOT}/${ROLLBACK_TARGET}"
  fi
  if [[ ! -d "${ROLLBACK_DIR}" ]]; then
    echo "ERROR: previous release directory missing: ${ROLLBACK_TARGET}" >&2
    exit 2
  fi
  CURRENT_TARGET=""
  if [[ -L "${CURRENT_LINK}" ]]; then
    CURRENT_TARGET="$(readlink "${CURRENT_LINK}")"
  fi
  swap_symlink_atomically "${ROLLBACK_TARGET}" "${CURRENT_LINK}"
  if [[ -n "${CURRENT_TARGET}" && "${CURRENT_TARGET}" != "${ROLLBACK_TARGET}" ]]; then
    swap_symlink_atomically "${CURRENT_TARGET}" "${PREVIOUS_LINK}"
  fi
  echo "ROLLED_BACK ${CURRENT_LINK} -> ${ROLLBACK_TARGET}"
  if [[ -n "${HEALTH_URL}" ]]; then
    if ! verify_live_gate; then
      echo "ERROR: post-rollback verification failed for ${HEALTH_URL}" >&2
      exit 1
    fi
  fi
  exit 0
fi

if [[ -z "${RELEASE_NAME}" || "${RELEASE_NAME}" == "." || "${RELEASE_NAME}" == ".." || "${RELEASE_NAME}" == */* || "${RELEASE_NAME}" =~ [[:space:]] ]]; then
  echo "ERROR: invalid release name: ${RELEASE_NAME}" >&2
  exit 2
fi

if [[ ! -d "${TARGET_DIR}" ]]; then
  echo "ERROR: target release directory does not exist: ${TARGET_DIR}" >&2
  exit 2
fi

if [[ ! -f "${TARGET_DIR}/index.html" ]]; then
  echo "ERROR: pre-switch check failed — missing ${TARGET_DIR}/index.html" >&2
  exit 2
fi

# Pre-flight local manifest + SRI check BEFORE flipping `current`
if [[ "${SKIP_PREFLIGHT}" != "1" && -n "${AUDIT_SCRIPT}" && -f "${TARGET_DIR}/${MANIFEST_REL}" ]]; then
  preflight_args=(--local-dir="${TARGET_DIR}" --manifest="${MANIFEST_REL}")
  if [[ "${AUDIT_REQUIRE_SRI}" == "1" ]]; then
    preflight_args+=(--require-sri)
  fi
  if ! node "${AUDIT_SCRIPT}" "${preflight_args[@]}" >/dev/null 2>&1; then
    echo "ERROR: pre-flight local manifest/SRI gate failed for ${TARGET_DIR}" >&2
    exit 2
  fi
fi

PREV_TARGET=""
PREV_CANON=""
OLD_PREV_TARGET=""
if [[ -L "${PREVIOUS_LINK}" ]]; then
  OLD_PREV_TARGET="$(readlink "${PREVIOUS_LINK}")"
fi
if [[ -L "${CURRENT_LINK}" ]]; then
  PREV_TARGET="$(readlink "${CURRENT_LINK}")"
  PREV_CANON="$(canonical_dir "${CURRENT_LINK}" || true)"
  swap_symlink_atomically "${PREV_TARGET}" "${PREVIOUS_LINK}"
fi

swap_symlink_atomically "${TARGET_DIR}" "${CURRENT_LINK}"
TARGET_CANON="$(canonical_dir "${TARGET_DIR}")"
echo "SWITCHED ${CURRENT_LINK} -> ${TARGET_DIR}"

rollback() {
  local reason="$1"
  echo "ROLLBACK triggered: ${reason}" >&2
  if [[ -n "${PREV_TARGET}" ]]; then
    local restore_target="${PREV_TARGET}"
    if [[ ! -d "${restore_target}" && -n "${PREV_CANON}" && -d "${PREV_CANON}" ]]; then
      restore_target="${PREV_CANON}"
    fi
    if [[ -d "${restore_target}" || -d "${DEPLOY_ROOT}/${restore_target}" ]]; then
      swap_symlink_atomically "${restore_target}" "${CURRENT_LINK}"
      echo "RESTORED ${CURRENT_LINK} -> ${restore_target}" >&2
    fi
  fi
  if [[ -n "${OLD_PREV_TARGET}" ]]; then
    swap_symlink_atomically "${OLD_PREV_TARGET}" "${PREVIOUS_LINK}"
  elif [[ -L "${PREVIOUS_LINK}" ]]; then
    rm -f "${PREVIOUS_LINK}"
  fi
  exit 1
}

if [[ -n "${HEALTH_URL}" ]]; then
  if ! verify_live_gate; then
    if [[ -n "${AUDIT_SCRIPT}" ]]; then
      rollback "header/manifest gate failed for ${HEALTH_URL}"
    else
      rollback "health endpoint failed for ${HEALTH_URL}"
    fi
  fi
fi

# Prune older releases beyond KEEP_RELEASES while never deleting active or previous targets
if [[ "${KEEP_RELEASES}" =~ ^[0-9]+$ && "${KEEP_RELEASES}" -gt 0 ]]; then
  mapfile_compat=()
  while IFS= read -r line; do
    mapfile_compat+=("${line}")
  done < <(ls -1dt "${RELEASES_DIR}"/* 2>/dev/null || true)

  idx=0
  for dir in "${mapfile_compat[@]}"; do
    [[ -d "${dir}" ]] || continue
    idx=$((idx + 1))
    if [[ "${idx}" -gt "${KEEP_RELEASES}" ]]; then
      dir_canon="$(canonical_dir "${dir}" || true)"
      if [[ "${dir_canon}" != "${TARGET_CANON}" && "${dir_canon}" != "${PREV_CANON}" ]]; then
        rm -rf "${dir}"
      fi
    fi
  done
fi
