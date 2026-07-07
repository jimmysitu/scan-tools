#!/usr/bin/env bash
#
# Scan installation packages (RPM, DEB, WHL, etc.) with Trivy and generate
# an HTML vulnerability report using html.tpl.
#
# Usage:
#   ./scan-package.sh <package|directory> [output-file]
#
# Examples:
#   ./scan-package.sh nginx-1.24.deb
#   ./scan-package.sh bash-5.1.rpm ./reports/bash-report.html
#   ./scan-package.sh requests-2.31.0-py3-none-any.whl
#   ./scan-package.sh ./packages/
#   ./scan-package.sh package.deb --distro ubuntu/22.04
#

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
TEMPLATE="${SCRIPT_DIR}/html.tpl"

SUPPORTED_EXTENSIONS=(
    rpm deb whl egg apk
)

usage() {
    cat <<EOF
Usage: $(basename "$0") [options] <package|directory> [output-file]

Scan installation packages with Trivy and generate an HTML vulnerability report.

Arguments:
  package          Single package file (.rpm, .deb, .whl, .egg, .apk)
  directory        Directory of packages or dependency lock files
  output-file      Optional output HTML path (default: <name>-report.html)

Options:
  -h, --help       Show this help message
  --distro FAMILY/VERSION
                   Target OS for OS package advisories (e.g. ubuntu/22.04,
                   debian/12, rocky/8.10, alpine/3.19). Required for .rpm and
                   recommended for .deb/.apk when not embedded in the package.

Environment:
  TRIVY_SEVERITY   Comma-separated severities to include (default: all)
  TRIVY_SCANNERS   Comma-separated scanners (default: vuln)
  TRIVY_DISTRO     Default distro for OS packages (default: debian/12 for .deb,
                   rocky/8.10 for .rpm, alpine/3.19 for .apk)
EOF
}

log() {
    echo "[$(date '+%Y-%m-%d %H:%M:%S')] $*"
}

die() {
    log "ERROR: $*" >&2
    exit 1
}

cleanup() {
    if [[ -n "${WORK_DIR:-}" && -d "${WORK_DIR}" ]]; then
        rm -rf "${WORK_DIR}"
    fi
}

check_dependencies() {
    command -v trivy >/dev/null 2>&1 || die "trivy is not installed or not in PATH"
    command -v python3 >/dev/null 2>&1 || die "python3 is not installed or not in PATH"
    [[ -f "${TEMPLATE}" ]] || die "template not found: ${TEMPLATE}"
}

package_basename() {
    local path="$1"
    local name
    name="$(basename "${path}")"
    name="${name%.tar.gz}"
    name="${name%.tgz}"
    name="${name%.tar}"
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

file_extension() {
    local path="$1"
    local name
    name="$(basename "${path}")"
    if [[ "${name}" == *.* ]]; then
        echo "${name##*.}" | tr '[:upper:]' '[:lower:]'
    else
        echo ""
    fi
}

default_distro_for_extension() {
    local ext="$1"
    case "${ext}" in
        rpm) echo "rocky/8.10" ;;
        deb) echo "debian/12" ;;
        apk) echo "alpine/3.19" ;;
        *) echo "" ;;
    esac
}

require_tool() {
    local tool="$1"
    local reason="$2"
    command -v "${tool}" >/dev/null 2>&1 || die "${tool} is required ${reason}"
}

read_deb_control_field() {
    local control_file="$1"
    local field="$2"
    grep "^${field}:" "${control_file}" | head -1 | cut -d':' -f2- | sed 's/^ //'
}

prepare_deb_rootfs() {
    local deb_file="$1"
    local rootfs="${WORK_DIR}/root"

    require_tool dpkg-deb "to extract .deb packages"

    mkdir -p "${rootfs}/var/lib/dpkg"
    dpkg-deb -x "${deb_file}" "${rootfs}"
    dpkg-deb --control "${deb_file}" "${WORK_DIR}/control"

    local control_file="${WORK_DIR}/control/control"
    [[ -f "${control_file}" ]] || die "failed to read deb control metadata: ${deb_file}"

    local pkg ver arch
    pkg="$(read_deb_control_field "${control_file}" Package)"
    ver="$(read_deb_control_field "${control_file}" Version)"
    arch="$(read_deb_control_field "${control_file}" Architecture)"

    cat > "${rootfs}/var/lib/dpkg/status" <<EOF
Package: ${pkg}
Status: install ok installed
Priority: optional
Architecture: ${arch}
Version: ${ver}
EOF

    SCAN_MODE="rootfs"
    SCAN_TARGET="${rootfs}"
}

prepare_rpm_sbom() {
    local rpm_file="$1"
    local sbom="${WORK_DIR}/sbom.cdx.json"
    local sbom_fixed="${WORK_DIR}/sbom-fixed.cdx.json"
    local family version

    IFS='/' read -r family version <<< "${DISTRO}"

    TRIVY_EXPERIMENTAL_RPM_ARCHIVE=true trivy fs \
        -f cyclonedx \
        -o "${sbom}" \
        --skip-version-check \
        "${rpm_file}"

    [[ -f "${sbom}" ]] || die "failed to generate SBOM for RPM: ${rpm_file}"

    python3 - "${sbom}" "${sbom_fixed}" "${family}" "${version}" <<'PY'
import json
import sys

sbom_in, sbom_out, family, version = sys.argv[1:5]

with open(sbom_in, encoding="utf-8") as handle:
    data = json.load(handle)

components = data.get("components", [])
if not any(component.get("type") != "operating-system" for component in components):
    sys.exit("RPM SBOM contains no package components")

for component in components:
    if component.get("type") == "operating-system":
        component["name"] = family
        component["version"] = version

with open(sbom_out, "w", encoding="utf-8") as handle:
    json.dump(data, handle)
PY

    SCAN_MODE="sbom"
    SCAN_TARGET="${sbom_fixed}"
}

prepare_whl_rootfs() {
    local whl_file="$1"
    local rootfs="${WORK_DIR}/root"

    require_tool unzip "to extract .whl/.egg packages"

    mkdir -p "${rootfs}"
    unzip -q -o "${whl_file}" -d "${rootfs}"

    SCAN_MODE="rootfs"
    SCAN_TARGET="${rootfs}"
}

prepare_apk_rootfs() {
    local apk_file="$1"
    local rootfs="${WORK_DIR}/root"
    local meta="${WORK_DIR}/apk-meta"

    require_tool tar "to extract .apk packages"

    mkdir -p "${rootfs}/lib/apk/db"
    tar -xzf "${apk_file}" -C "${meta}" .PKGINFO 2>/dev/null || \
        tar -xzf "${apk_file}" -C "${WORK_DIR}" .PKGINFO

    if [[ -f "${meta}/.PKGINFO" ]]; then
        PKGINFO="${meta}/.PKGINFO"
    elif [[ -f "${WORK_DIR}/.PKGINFO" ]]; then
        PKGINFO="${WORK_DIR}/.PKGINFO"
    else
        die "failed to read APK metadata: ${apk_file}"
    fi

    local pkg ver arch
    pkg="$(grep '^pkgname = ' "${PKGINFO}" | head -1 | cut -d' ' -f3-)"
    ver="$(grep '^pkgver = ' "${PKGINFO}" | head -1 | cut -d' ' -f3-)"
    arch="$(grep '^arch = ' "${PKGINFO}" | head -1 | cut -d' ' -f3-)"

    cat > "${rootfs}/lib/apk/db/installed" <<EOF
${pkg}-${ver} ${arch} {installed} 
EOF

    SCAN_MODE="rootfs"
    SCAN_TARGET="${rootfs}"
}

prepare_scan_target() {
    local input="$1"

    if [[ -d "${input}" ]]; then
        SCAN_MODE="fs"
        SCAN_TARGET="${input}"
        return
    fi

    [[ -f "${input}" ]] || die "input not found: ${input}"

    local ext
    ext="$(file_extension "${input}")"

    case "${ext}" in
        deb)
            [[ -n "${DISTRO}" ]] || DISTRO="$(default_distro_for_extension deb)"
            prepare_deb_rootfs "${input}"
            ;;
        rpm)
            [[ -n "${DISTRO}" ]] || DISTRO="$(default_distro_for_extension rpm)"
            prepare_rpm_sbom "${input}"
            ;;
        whl|egg)
            prepare_whl_rootfs "${input}"
            ;;
        apk)
            [[ -n "${DISTRO}" ]] || DISTRO="$(default_distro_for_extension apk)"
            prepare_apk_rootfs "${input}"
            ;;
        txt|lock|json|toml|yaml|yml)
            SCAN_MODE="fs"
            SCAN_TARGET="${input}"
            ;;
        *)
            local supported
            supported="$(IFS='|'; echo "${SUPPORTED_EXTENSIONS[*]}")"
            die "unsupported file type: ${input} (supported: ${supported}, or a directory)"
            ;;
    esac
}

run_trivy_scan() {
    local trivy_args=(
        --format template
        --template "@${TEMPLATE}"
        --output "${OUTPUT}"
        --scanners "${TRIVY_SCANNERS}"
        --skip-version-check
    )

    if [[ -n "${TRIVY_SEVERITY:-}" ]]; then
        trivy_args+=(--severity "${TRIVY_SEVERITY}")
    fi

    case "${SCAN_MODE}" in
        fs)
            trivy fs "${trivy_args[@]}" "${SCAN_TARGET}"
            ;;
        rootfs)
            if [[ -n "${DISTRO:-}" ]]; then
                trivy_args+=(--distro "${DISTRO}")
            fi
            trivy rootfs "${trivy_args[@]}" "${SCAN_TARGET}"
            ;;
        sbom)
            trivy sbom "${trivy_args[@]}" "${SCAN_TARGET}"
            ;;
        *)
            die "internal error: unknown scan mode: ${SCAN_MODE}"
            ;;
    esac
}

main() {
    local package=""
    local output=""
    local DISTRO="${TRIVY_DISTRO:-}"

    while [[ $# -gt 0 ]]; do
        case "$1" in
            -h|--help)
                usage
                exit 0
                ;;
            --distro)
                shift
                [[ $# -gt 0 ]] || die "--distro requires an argument"
                DISTRO="$1"
                ;;
            --distro=*)
                DISTRO="${1#*=}"
                ;;
            -*)
                die "unknown option: $1"
                ;;
            *)
                if [[ -z "${package}" ]]; then
                    package="$1"
                elif [[ -z "${output}" ]]; then
                    output="$1"
                else
                    die "too many arguments"
                fi
                ;;
        esac
        shift
    done

    [[ -n "${package}" ]] || {
        usage >&2
        exit 1
    }

    if [[ -f "${package}" || -d "${package}" ]]; then
        package="$(resolve_input_path "${package}")"
    fi

    local output_name
    if [[ -d "${package}" ]]; then
        output_name="$(basename "${package}")"
    else
        output_name="$(package_basename "${package}")"
    fi

    if [[ -z "${output}" ]]; then
        OUTPUT="${SCRIPT_DIR}/${output_name}-report.html"
    elif [[ "${output}" != /* ]]; then
        OUTPUT="${SCRIPT_DIR}/${output}"
    else
        OUTPUT="${output}"
    fi

    check_dependencies

    WORK_DIR="$(mktemp -d)"
    trap cleanup EXIT

    local SCAN_MODE=""
    local SCAN_TARGET=""
    local TRIVY_SCANNERS="${TRIVY_SCANNERS:-vuln}"

    prepare_scan_target "${package}"

    local output_dir
    output_dir="$(dirname "${OUTPUT}")"
    mkdir -p "${output_dir}"

    log "Scanning: ${package}"
    log "Scan mode: ${SCAN_MODE}"
    if [[ -n "${DISTRO:-}" ]]; then
        log "Distro: ${DISTRO}"
    fi
    log "Template: ${TEMPLATE}"
    log "Output: ${OUTPUT}"

    run_trivy_scan

    [[ -f "${OUTPUT}" ]] || die "report was not generated: ${OUTPUT}"

    log "Report generated: ${OUTPUT}"
}

main "$@"
