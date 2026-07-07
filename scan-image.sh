#!/usr/bin/env bash
#
# Scan a Docker image with Trivy and generate an HTML vulnerability report
# using html.tpl.
#
# Usage:
#   ./scan-image.sh <docker-image|image-archive> [output-file]
#
# Examples:
#   ./scan-image.sh nginx:latest
#   ./scan-image.sh alpine:3.18 ./reports/alpine-report.html
#   ./scan-image.sh ./images/myapp.tar.gz
#   ./scan-image.sh /path/to/image.tgz ./reports/myapp-report.html
#

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
TEMPLATE="${SCRIPT_DIR}/html.tpl"

usage() {
    cat <<EOF
Usage: $(basename "$0") <docker-image|image-archive> [output-file]

Scan a Docker image with Trivy and generate an HTML vulnerability report.

Arguments:
  docker-image     Docker image name or tag (e.g. nginx:latest, alpine:3.18)
  image-archive    Saved image archive (.tar, .tar.gz, .tgz)
  output-file      Optional output HTML path (default: <name>-report.html)

Options:
  -h, --help     Show this help message

Environment:
  TRIVY_SEVERITY   Comma-separated severities to include (default: all)
  TRIVY_SCANNERS   Comma-separated scanners (default: vuln)
EOF
}

log() {
    echo "[$(date '+%Y-%m-%d %H:%M:%S')] $*"
}

die() {
    log "ERROR: $*" >&2
    exit 1
}

check_dependencies() {
    command -v trivy >/dev/null 2>&1 || die "trivy is not installed or not in PATH"
    [[ -f "${TEMPLATE}" ]] || die "template not found: ${TEMPLATE}"
}

sanitize_filename() {
    local name="$1"
    name="${name//\//-}"
    name="${name//:/-}"
    name="${name//@/}"
    echo "${name}"
}

resolve_input_path() {
    local input="$1"
    if [[ "${input}" = /* ]]; then
        echo "${input}"
    else
        echo "$(cd "$(dirname "${input}")" && pwd)/$(basename "${input}")"
    fi
}

archive_basename() {
    local path="$1"
    local name
    name="$(basename "${path}")"
    name="${name%.tar.gz}"
    name="${name%.tgz}"
    name="${name%.tar}"
    echo "${name}"
}

main() {
    local image=""
    local output=""

    while [[ $# -gt 0 ]]; do
        case "$1" in
            -h|--help)
                usage
                exit 0
                ;;
            -*)
                die "unknown option: $1"
                ;;
            *)
                if [[ -z "${image}" ]]; then
                    image="$1"
                elif [[ -z "${output}" ]]; then
                    output="$1"
                else
                    die "too many arguments"
                fi
                shift
                ;;
        esac
    done

    [[ -n "${image}" ]] || {
        usage >&2
        exit 1
    }

    local scan_target=""
    local output_name=""
    local is_archive=false

    case "${image}" in
        *.tar|*.tar.gz|*.tgz)
            [[ -f "${image}" ]] || die "image archive not found: ${image}"
            scan_target="$(resolve_input_path "${image}")"
            output_name="$(archive_basename "${scan_target}")"
            is_archive=true
            ;;
        *)
            if [[ -f "${image}" ]]; then
                die "unsupported file type: ${image} (expected .tar, .tar.gz, or .tgz)"
            fi
            scan_target="${image}"
            output_name="$(sanitize_filename "${image}")"
            ;;
    esac

    if [[ -z "${output}" ]]; then
        output="${SCRIPT_DIR}/${output_name}-report.html"
    elif [[ "${output}" != /* ]]; then
        output="${SCRIPT_DIR}/${output}"
    fi

    check_dependencies

    local output_dir
    output_dir="$(dirname "${output}")"
    mkdir -p "${output_dir}"

    local scanners="${TRIVY_SCANNERS:-vuln}"
    local trivy_args=(
        image
        --format template
        --template "@${TEMPLATE}"
        --output "${output}"
        --scanners "${scanners}"
        --skip-version-check
    )

    if [[ -n "${TRIVY_SEVERITY:-}" ]]; then
        trivy_args+=(--severity "${TRIVY_SEVERITY}")
    fi

    log "Scanning: ${scan_target}"
    log "Template: ${TEMPLATE}"
    log "Output: ${output}"

    if [[ "${is_archive}" == true ]]; then
        trivy_args+=(--input "${scan_target}")
        trivy "${trivy_args[@]}"
    else
        trivy "${trivy_args[@]}" "${scan_target}"
    fi

    [[ -f "${output}" ]] || die "report was not generated: ${output}"

    log "Report generated: ${output}"
}

main "$@"
