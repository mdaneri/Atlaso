#!/bin/sh
set -eu

ATLASO_SRC="${ATLASO_SRC:-/tmp/atlaso-src}"
ATLASO_HOME="${ATLASO_HOME:-/opt/atlaso}"
ATLASO_STATE="${ATLASO_STATE:-/var/lib/atlaso}"
ATLASO_PRIVILEGED_STATE=/var/lib/atlaso-privileged
ATLASO_LOG="${ATLASO_LOG:-/var/log/atlaso}"
ATLASO_MGMT_ADDRESS="${ATLASO_MGMT_ADDRESS:-192.168.49.1/24}"
ATLASO_MGMT_GATEWAY="${ATLASO_MGMT_GATEWAY:-192.168.49.254}"
ATLASO_MGMT_SOURCE_CIDR="${ATLASO_MGMT_SOURCE_CIDR:-}"
ATLASO_MGMT_DNS="${ATLASO_MGMT_DNS:-1.1.1.1 9.9.9.9}"
ATLASO_MGMT_INTERFACE="${ATLASO_MGMT_INTERFACE:-eth0}"
ATLASO_MGMT_IPV4_METHOD="${ATLASO_MGMT_IPV4_METHOD:-}"
ATLASO_IPV4_LINK_LOCAL_FALLBACK_ENABLED="${ATLASO_IPV4_LINK_LOCAL_FALLBACK_ENABLED:-true}"
case "$ATLASO_IPV4_LINK_LOCAL_FALLBACK_ENABLED" in
  true|false) ;;
  *) echo 'Invalid global IPv4 link-local fallback choice' >&2; exit 1 ;;
esac
ATLASO_MGMT_USES_DHCP=false
if [ "$ATLASO_MGMT_ADDRESS" = "dhcp" ] || [ "$ATLASO_MGMT_IPV4_METHOD" = "dhcp" ]; then
  ATLASO_MGMT_USES_DHCP=true
fi
ATLASO_DRY_RUN_SYSTEM_ADAPTERS="${ATLASO_DRY_RUN_SYSTEM_ADAPTERS:-true}"
ATLASO_GUEST_PLATFORM="${ATLASO_GUEST_PLATFORM:-vmware}"
ATLASO_INSTALLATION_MEDIA="${ATLASO_INSTALLATION_MEDIA:-}"
ATLASO_IMAGE_ASSET_DIR="${ATLASO_IMAGE_ASSET_DIR:-image/vmware-workstation}"
ATLASO_PIP_GLOBAL_INDEX="${ATLASO_PIP_GLOBAL_INDEX:-}"
ATLASO_PIP_GLOBAL_INDEX_URL="${ATLASO_PIP_GLOBAL_INDEX_URL:-}"
ATLASO_POWERCLI_MODULE_SOURCE="${ATLASO_POWERCLI_MODULE_SOURCE:-}"
ATLASO_POWERCLI_VERSION="${ATLASO_POWERCLI_VERSION:-9.1.2.25952617}"
ATLASO_SYSTEM_CONTENT_DISK="${ATLASO_SYSTEM_CONTENT_DISK:-false}"
ATLASO_SYSTEM_CONTENT_MOUNT="${ATLASO_SYSTEM_CONTENT_MOUNT:-/var/lib/atlaso-system}"
ATLASO_ROOT_SCSI_TUPLE="${ATLASO_ROOT_SCSI_TUPLE:-}"
ATLASO_SYSTEM_SCSI_TUPLE="${ATLASO_SYSTEM_SCSI_TUPLE:-}"
ATLASO_ROOT_DISK_SIZE_BYTES="${ATLASO_ROOT_DISK_SIZE_BYTES:-}"
ATLASO_SYSTEM_DISK_SIZE_BYTES="${ATLASO_SYSTEM_DISK_SIZE_BYTES:-}"
BOOTSTRAP_USERNAME="${ATLASO_BOOTSTRAP_ADMIN_USERNAME:-admin}"
BOOTSTRAP_PASSWORD="${ATLASO_BOOTSTRAP_ADMIN_PASSWORD:-}"
ATLASO_TEMPLATE_LOCKED_ADMIN="${ATLASO_TEMPLATE_LOCKED_ADMIN:-false}"
BOOTSTRAP_SHELL="${ATLASO_BOOTSTRAP_ADMIN_SHELL:-/usr/bin/pwsh}"
PIP_CACHE_DIR="/var/cache/atlaso-pip"
TDNF_PROGRESS_RUNNER="$ATLASO_SRC/scripts/run_tdnf_with_progress.py"
PHOTON_REPOSITORY_CONFIGURATOR="$ATLASO_SRC/image/common/scripts/configure_photon_repositories.py"
PHOTON_BUILD_REPOSITORY_DIR=""
DISK_IDENTITY_RULE_SOURCE="$ATLASO_SRC/image/common/udev/99-atlaso-disk-identity.rules"
DATA_DISK_POLICY_SOURCE="$ATLASO_SRC/image/common/data-disks.conf"
QEMU_GUEST_AGENT_BUILDER="$ATLASO_SRC/image/common/scripts/build-qemu-guest-agent-rpm.sh"
BOOTSTRAP_VENV_VALIDATOR="$ATLASO_SRC/image/common/scripts/validate-bootstrap-venv.py"
GUEST_AGENT_SELECTOR_SOURCE="$ATLASO_SRC/scripts/appliance/atlaso-select-guest-agent"
MACHINE_IDENTITY_INITIALIZER_SOURCE="$ATLASO_SRC/scripts/appliance/atlaso-initialize-machine-identity.py"
IMAGE_BUILD_FINALIZER_SOURCE="$ATLASO_SRC/image/common/scripts/finalize-image-build.sh"
PHOTON_PACKAGE_STATE_VERIFIER="$ATLASO_SRC/image/common/scripts/verify-photon-package-state.py"
GUEST_AGENT_UNIT_SOURCE="$ATLASO_SRC/image/common/systemd/atlaso-guest-agent-select.service"
GUEST_AGENT_STAGING="$ATLASO_STATE/first-boot-packages"
PYTHON_RUNTIME_STAGING="$ATLASO_STATE/python-runtime-packages"
QEMU_GUEST_AGENT_OUTPUT=""
QEMU_GUEST_AGENT_RPM=""
ATLASO_OFFLINE_PUBLISHED_WHEEL=""

log_step() {
  printf '\n==> Atlaso appliance: %s\n' "$1"
}

write_pip_config() {
  path="$1"

  if [ -z "$ATLASO_PIP_GLOBAL_INDEX" ] && [ -z "$ATLASO_PIP_GLOBAL_INDEX_URL" ]; then
    return
  fi

  install -d -o root -g root -m 0755 "$(dirname "$path")"
  {
    printf '[global]\n'
    if [ -n "$ATLASO_PIP_GLOBAL_INDEX" ]; then
      printf 'index = %s\n' "$ATLASO_PIP_GLOBAL_INDEX"
    fi
    if [ -n "$ATLASO_PIP_GLOBAL_INDEX_URL" ]; then
      printf 'index-url = %s\n' "$ATLASO_PIP_GLOBAL_INDEX_URL"
    fi
    printf 'cache-dir = %s\n' "$PIP_CACHE_DIR"
  } >"$path"
  chmod 0644 "$path"
}

run_tdnf() {
  label="$1"
  shift
  if [ -n "$ATLASO_INSTALLATION_MEDIA" ]; then
    python3 "$TDNF_PROGRESS_RUNNER" \
      --label "$label" \
      --cache-dir /var/cache/tdnf \
      -- \
      tdnf -c "$ATLASO_INSTALLATION_MEDIA/tdnf.conf" -y "$@"
  else
    python3 "$TDNF_PROGRESS_RUNNER" \
      --label "$label" \
      --cache-dir /var/cache/tdnf \
      -- \
      tdnf -c "$PHOTON_BUILD_REPOSITORY_DIR/tdnf.conf" -y "$@"
  fi
}

systemctl() {
  if [ -z "$ATLASO_INSTALLATION_MEDIA" ]; then
    command systemctl "$@"
    return $?
  fi

  case "${1:-}" in
    daemon-reload|daemon-reexec)
      # This script runs in the installer's chroot. Never operate on its live
      # system manager; persistent enable/mask changes still target the install.
      return 0
      ;;
    start|stop|restart|reload|try-restart|reload-or-restart)
      echo "Refusing live systemd action during installation-media provisioning: $1" >&2
      return 2
      ;;
  esac
  if [ "${2:-}" = "--now" ]; then
    action="$1"
    shift 2
    command systemctl "$action" "$@"
  else
    command systemctl "$@"
  fi
}

validate_installation_media() {
  [ -n "$ATLASO_INSTALLATION_MEDIA" ] || return 0
  case "$ATLASO_INSTALLATION_MEDIA" in
    /*) ;;
    *) echo "ATLASO_INSTALLATION_MEDIA must be an absolute media directory." >&2; exit 2 ;;
  esac
  [ -d "$ATLASO_INSTALLATION_MEDIA" ] && [ ! -L "$ATLASO_INSTALLATION_MEDIA" ] || {
    echo "Installation media must be an ordinary mounted directory." >&2
    exit 2
  }
  [ "$ATLASO_GUEST_PLATFORM" = "none" ] || {
    echo "Installation media requires ATLASO_GUEST_PLATFORM=none." >&2
    exit 2
  }
  [ "$ATLASO_SYSTEM_CONTENT_DISK" = "false" ] || {
    echo "Installation media cannot prepare a VMware system-content disk." >&2
    exit 2
  }
  [ -n "${ATLASO_SOFTWARE_MANIFEST_SHA256:-}" ] &&
    printf '%s' "$ATLASO_SOFTWARE_MANIFEST_SHA256" | grep -Eq '^[0-9a-f]{64}$' || {
      echo "Installation media requires an authenticated software manifest digest." >&2
      exit 2
    }
  [ -n "${ATLASO_SOFTWARE_SOURCE_COMMIT:-}" ] &&
    printf '%s' "$ATLASO_SOFTWARE_SOURCE_COMMIT" | grep -Eq '^[0-9a-f]{40}$' || {
      echo "Installation media requires the full software source commit." >&2
      exit 2
    }
  [ -f "$ATLASO_INSTALLATION_MEDIA/tdnf.conf" ] &&
    [ ! -L "$ATLASO_INSTALLATION_MEDIA/tdnf.conf" ] &&
    [ -d "$ATLASO_INSTALLATION_MEDIA/rpm-repos" ] &&
    [ ! -L "$ATLASO_INSTALLATION_MEDIA/rpm-repos" ] &&
    [ -d "$ATLASO_INSTALLATION_MEDIA/powercli" ] &&
    [ ! -L "$ATLASO_INSTALLATION_MEDIA/powercli" ] &&
    [ -d /tmp/atlaso-software ] && [ ! -L /tmp/atlaso-software ] || {
      echo "Installation media is missing its local RPM repository, PowerCLI bundle, or staged signed software." >&2
      exit 2
    }
  ATLASO_POWERCLI_MODULE_SOURCE="$ATLASO_INSTALLATION_MEDIA/powercli"
  # The enclosing media inventory is authenticated before disk consent. Check
  # its exact guest-tools closure again before any target package transaction.
  python3 "$ATLASO_SRC/scripts/installation/guest_tools.py" verify \
    --source "$ATLASO_INSTALLATION_MEDIA/guest-tools"
  [ -r "$ATLASO_SRC/scripts/version.py" ] &&
    [ -r "$ATLASO_SRC/image/common/scripts/verify-template-software.py" ] || {
      echo "Staged Atlaso source is missing signed software verification assets." >&2
      exit 2
    }
  ATLASO_PROJECT_RELEASE_VERSION="$(
    python3 "$ATLASO_SRC/scripts/version.py" project-get --root "$ATLASO_SRC"
  )" || {
    echo "Could not determine the staged Atlaso project version." >&2
    exit 2
  }
  ATLASO_OFFLINE_RELEASE_VERSION="$(
    python3 - "$ATLASO_INSTALLATION_MEDIA" "$ATLASO_PROJECT_RELEASE_VERSION" <<'PY'
import json
import re
import sys
from pathlib import Path

# ATLASO_OFFLINE_VERSION_RESOLVER_START
def resolve_offline_release_version(media: Path, project_version: str, system_vendor: str | None = None) -> str:
    """Resolve authenticated media's software version without a shell override.

    Args:
        media: Root of the already authenticated installation media.
        project_version: Version reported by the staged Atlaso source tree.
        system_vendor: Optional DMI vendor value, supplied by tests or sysfs.
    """
    manifest_path = media / "payload-manifest.json"
    if manifest_path.is_symlink() or not manifest_path.is_file():
        raise ValueError("authenticated installation manifest is missing or linked")
    value = json.loads(manifest_path.read_bytes())
    if not isinstance(value, dict):
        raise ValueError("authenticated installation manifest is invalid")
    development_key = "atlaso-installation-development-public-test"
    if value.get("signing_key_id") == development_key:
        development = value.get("development")
        if (
            value.get("schema") != 1
            or not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", value.get("version", ""))
            or not re.fullmatch(r"[0-9a-f]{40}", value.get("source_commit", ""))
            or not isinstance(development, dict)
            or set(development) != {"schema", "software_source_commit", "non_production"}
            or development.get("schema") != 1
            or not re.fullmatch(r"[0-9a-f]{40}", development.get("software_source_commit", ""))
            or development.get("non_production") is not True
        ):
            raise ValueError("development installation identity is invalid")
        if system_vendor is None:
            vendor_path = Path("/sys/class/dmi/id/sys_vendor")
            if vendor_path.is_symlink() or not vendor_path.is_file():
                raise ValueError("development installation requires VMware system identity")
            system_vendor = vendor_path.read_text(encoding="utf-8").strip()
        if system_vendor != "VMware, Inc.":
            raise ValueError("development installation is restricted to VMware")
        return value["version"]
    if "development" in value or "non_production" in value:
        raise ValueError("production installation manifest cannot contain development identity")
    if value.get("version") != project_version:
        raise ValueError("production installation version differs from staged source")
    return project_version
# ATLASO_OFFLINE_VERSION_RESOLVER_END

media = Path(sys.argv[1])
print(resolve_offline_release_version(media, sys.argv[2]))
PY
  )" || {
    echo "Could not determine the authenticated installation software version." >&2
    exit 2
  }
  ATLASO_OFFLINE_PUBLISHED_WHEEL="$(python3 "$ATLASO_SRC/image/common/scripts/verify-template-software.py" \
    --root /tmp/atlaso-software --manifest-sha256 "$ATLASO_SOFTWARE_MANIFEST_SHA256" \
    --version "$ATLASO_OFFLINE_RELEASE_VERSION" --commit "$ATLASO_SOFTWARE_SOURCE_COMMIT")" || {
      echo "Staged signed installation software failed validation." >&2
      exit 2
    }
  python3 - "$ATLASO_INSTALLATION_MEDIA" "$ATLASO_INSTALLATION_MEDIA/tdnf.conf" <<'PY'
import configparser
import os
import sys
from pathlib import Path
from urllib.parse import unquote, urlsplit

media = Path(sys.argv[1]).resolve(strict=True)
configuration_path = Path(sys.argv[2])
repository_directory = (media / "rpm-repos").resolve(strict=True)
configuration = configparser.ConfigParser(interpolation=None, strict=True)
try:
    configuration.read(configuration_path, encoding="utf-8")
    if configuration.sections() != ["main"]:
        raise ValueError("TDNF config must contain only [main].")
    configured_directory = configuration["main"].get("reposdir", "").strip()
    if Path(configured_directory).resolve(strict=True) != repository_directory:
        raise ValueError("TDNF reposdir must be the installation media RPM repository.")
    repository_files = sorted(repository_directory.glob("*.repo"))
    if not repository_files:
        raise ValueError("Installation media has no local TDNF repository definitions.")
    enabled_repositories = 0
    for repository_file in repository_files:
        if repository_file.is_symlink() or not repository_file.is_file():
            raise ValueError("TDNF repository definitions must be ordinary files.")
        parser = configparser.ConfigParser(interpolation=None, strict=True)
        parser.read(repository_file, encoding="utf-8")
        if not parser.sections():
            raise ValueError("TDNF repository definition is empty.")
        for section_name in parser.sections():
            section = parser[section_name]
            if section.get("mirrorlist", "").strip() or section.get("metalink", "").strip():
                raise ValueError("Installation media RPM repositories cannot use mirrorlists or metalinks.")
            if section.get("gpgcheck", "").strip() != "1":
                raise ValueError("Every installation media RPM repository must require GPG checks.")
            if section.get("enabled", "1").strip() == "1":
                enabled_repositories += 1
            baseurls = section.get("baseurl", "").split()
            if not baseurls:
                raise ValueError("Every installation media RPM repository needs a local baseurl.")
            for baseurl in baseurls:
                parsed = urlsplit(baseurl)
                if parsed.scheme != "file" or parsed.netloc or parsed.query or parsed.fragment:
                    raise ValueError("Installation media RPM repositories must use local file URLs.")
                local_path = Path(unquote(parsed.path)).resolve(strict=True)
                if os.path.commonpath((str(media), str(local_path))) != str(media):
                    raise ValueError("Installation media RPM repository points outside its media directory.")
                if not local_path.is_dir():
                    raise ValueError("Installation media RPM repository baseurl is not a directory.")
    if enabled_repositories == 0:
        raise ValueError("Installation media must provide an enabled local RPM repository.")
except (OSError, ValueError, configparser.Error) as exc:
    print(f"Installation media repository validation failed: {exc}", file=sys.stderr)
    raise SystemExit(2)
PY
}

stage_python_runtime_packages() {
  # Bind protected virtualization verification to the interpreter that remains
  # after the most recent mutating Photon transaction.
  log_step "staging signed Photon Python runtime packages for protected verification"
  rm -rf "$PYTHON_RUNTIME_STAGING"
  install -d -o root -g root -m 0700 "$PYTHON_RUNTIME_STAGING"
  run_tdnf "Photon Python runtime signed package closure" \
    install --downloadonly --downloaddir "$PYTHON_RUNTIME_STAGING" --alldeps \
    python3 python3-pip python3-virtualenv python3-curses
  if [ "$(find "$PYTHON_RUNTIME_STAGING" -maxdepth 1 -type f -name '*.rpm' | wc -l)" -eq 0 ]; then
    echo "Photon Python runtime package closure is empty." >&2
    exit 2
  fi
  find "$PYTHON_RUNTIME_STAGING" -type f -name '*.rpm' -exec chown root:root {} + -exec chmod 0600 {} +
  (
    cd "$PYTHON_RUNTIME_STAGING"
    find . -maxdepth 1 -type f -name '*.rpm' -printf '%f\n' | LC_ALL=C sort | xargs sha256sum >SHA256SUMS
  )
  chown root:root "$PYTHON_RUNTIME_STAGING/SHA256SUMS"
  chmod 0600 "$PYTHON_RUNTIME_STAGING/SHA256SUMS"
}

ensure_ntpsec_runtime_packages() {
  # Reassert the complete time-service closure after package removal or update
  # transactions so an otherwise successful image cannot omit ntpd at runtime.
  run_tdnf "Photon NTPsec runtime package installation" install ntpsec python3-ntp
}

stage_guest_agent_packages() {
  # Maintenance payloads survive the one-shot selector's secure staging cleanup.
  # Offline installs retain the media-authenticated prebuilt closures without
  # executing an RPM, resolving packages, or enabling a guest service.
  if [ -n "$ATLASO_INSTALLATION_MEDIA" ]; then
    install -d -o root -g root -m 0700 "$ATLASO_PRIVILEGED_STATE"
    python3 "$ATLASO_SRC/scripts/installation/guest_tools.py" stage \
      --source "$ATLASO_INSTALLATION_MEDIA/guest-tools" \
      --destination "$ATLASO_PRIVILEGED_STATE/guest-tools"
    log_step "staging empty guest-agent inventory for physical installation"
    install -d -o root -g root -m 0700 "$GUEST_AGENT_STAGING"
    : >"$GUEST_AGENT_STAGING/SHA256SUMS"
    chown root:root "$GUEST_AGENT_STAGING/SHA256SUMS"
    chmod 0600 "$GUEST_AGENT_STAGING/SHA256SUMS"
    return
  fi
  maintenance_staging="$ATLASO_PRIVILEGED_STATE/guest-tools"
  install -d -o root -g root -m 0700 "$ATLASO_PRIVILEGED_STATE"
  rm -rf "$maintenance_staging"
  install -d -o root -g root -m 0700 "$maintenance_staging" \
    "$maintenance_staging/vmware" "$maintenance_staging/hyperv" "$maintenance_staging/qemu"
  printf '%s\n' '{"schema":1,"distribution":"photon","release":"5.0","architecture":"x86_64"}' >"$maintenance_staging/compatibility.json"
  run_tdnf "VMware guest-tools maintenance closure" \
    install --downloadonly --downloaddir "$maintenance_staging/vmware" --alldeps open-vm-tools
  run_tdnf "Hyper-V guest-tools maintenance closure" \
    install --downloadonly --downloaddir "$maintenance_staging/hyperv" --alldeps hyper-v
  run_tdnf "QEMU guest-tools maintenance dependencies" \
    install --downloadonly --downloaddir "$maintenance_staging/qemu" --alldeps glib systemd
  install -o root -g root -m 0600 \
    "$QEMU_GUEST_AGENT_RPM" "$maintenance_staging/qemu/$(basename "$QEMU_GUEST_AGENT_RPM")"
  for maintenance_profile in vmware hyperv qemu; do
    [ "$(find "$maintenance_staging/$maintenance_profile" -maxdepth 1 -type f -name '*.rpm' | wc -l)" -gt 0 ] || {
      echo "Guest-tools maintenance RPM closure is empty: $maintenance_profile" >&2
      exit 2
    }
  done
  find "$maintenance_staging" -type d -exec chown root:root {} + -exec chmod 0700 {} +
  find "$maintenance_staging" -type f -exec chown root:root {} + -exec chmod 0600 {} +
  (cd "$maintenance_staging" && find vmware hyperv qemu -type f -name '*.rpm' -print | LC_ALL=C sort | xargs sha256sum >SHA256SUMS)
  chown root:root "$maintenance_staging/SHA256SUMS"
  chmod 0600 "$maintenance_staging/SHA256SUMS"
  if [ "$ATLASO_GUEST_PLATFORM" = "none" ]; then
    log_step "staging empty guest-agent inventory for physical installation"
    rm -rf "$GUEST_AGENT_STAGING"
    install -d -o root -g root -m 0700 "$GUEST_AGENT_STAGING"
    : >"$GUEST_AGENT_STAGING/SHA256SUMS"
    chown root:root "$GUEST_AGENT_STAGING/SHA256SUMS"
    chmod 0600 "$GUEST_AGENT_STAGING/SHA256SUMS"
    return
  fi

  log_step "staging verified offline guest-agent RPM closures"
  rm -rf "$GUEST_AGENT_STAGING"
  install -d -o root -g root -m 0700 "$GUEST_AGENT_STAGING" \
    "$GUEST_AGENT_STAGING/hyperv" "$GUEST_AGENT_STAGING/qemu"
  run_tdnf "Photon Hyper-V offline RPM closure" \
    install --downloadonly --downloaddir "$GUEST_AGENT_STAGING/hyperv" --alldeps hyper-v
  # Resolve the local RPM's signed runtime dependencies independently so an
  # unsigned Atlaso-built package can never weaken Photon repository verification.
  run_tdnf "Photon QEMU guest-agent signed dependency closure" \
    install --downloadonly --downloaddir "$GUEST_AGENT_STAGING/qemu" --alldeps glib systemd
  # The local RPM is built from Atlaso's pinned, hash-verified QEMU source and
  # remains immutable across the second signed-dependency staging pass.
  install -o root -g root -m 0600 \
    "$QEMU_GUEST_AGENT_RPM" "$GUEST_AGENT_STAGING/qemu/$(basename "$QEMU_GUEST_AGENT_RPM")"
  if [ "$(find "$GUEST_AGENT_STAGING/hyperv" -maxdepth 1 -type f -name '*.rpm' | wc -l)" -eq 0 ] ||
    [ "$(find "$GUEST_AGENT_STAGING/qemu" -maxdepth 1 -type f -name '*.rpm' | wc -l)" -eq 0 ]; then
    echo "One or more offline guest-agent RPM closures are empty." >&2
    exit 2
  fi
  find "$GUEST_AGENT_STAGING" -type d -exec chown root:root {} + -exec chmod 0700 {} +
  find "$GUEST_AGENT_STAGING" -type f -name '*.rpm' -exec chown root:root {} + -exec chmod 0600 {} +
  (
    cd "$GUEST_AGENT_STAGING"
    find hyperv qemu -type f -name '*.rpm' -print | LC_ALL=C sort | xargs sha256sum >SHA256SUMS
  )
  chown root:root "$GUEST_AGENT_STAGING/SHA256SUMS"
  chmod 0600 "$GUEST_AGENT_STAGING/SHA256SUMS"
}

write_third_party_notices() {
  log_step "writing third-party notices"
  notice_dependency_lock="$ATLASO_HOME/requirements-appliance.lock"
  if [ -n "$ATLASO_INSTALLATION_MEDIA" ]; then
    # The selected signed software can precede the installer source commit.
    # Use the same authenticated dependency set that the offline pip path installs.
    notice_dependency_lock="/tmp/atlaso-software/requirements-appliance.lock"
  fi
  notice_rpm_inventory="$(mktemp)"
  {
    rpm -qa --qf '%{NAME}\t%{VERSION}-%{RELEASE}\t%{LICENSE}\t%{URL}\n'
    find "$GUEST_AGENT_STAGING" -type f -name '*.rpm' | LC_ALL=C sort | while IFS= read -r staged_rpm; do
      rpm -qp --qf '%{NAME}\t%{VERSION}-%{RELEASE}\t%{LICENSE}\t%{URL}\n' "$staged_rpm"
    done
  } | LC_ALL=C sort -u >"$notice_rpm_inventory"
  install -d -o root -g root -m 0755 /usr/share/doc/atlaso
  "$ATLASO_HOME/.venv/bin/python" "$ATLASO_HOME/scripts/generate_third_party_notices.py" \
    --version "$ATLASO_RELEASE_VERSION" \
    --output /usr/share/doc/atlaso/THIRD_PARTY_NOTICES.md \
    --lock "$notice_dependency_lock" \
    --python-environment "$ATLASO_HOME/.venv" \
    --rpm-inventory "$notice_rpm_inventory"
  rm -f "$notice_rpm_inventory"
  chmod 0644 /usr/share/doc/atlaso/THIRD_PARTY_NOTICES.md
}

report_image_footprint() {
  label="$1"
  log_step "$label image footprint"
  for path in / /usr "$ATLASO_HOME" /usr/local/share/powershell /var/cache; do
    if [ -e "$path" ]; then
      du -x -sh "$path" 2>/dev/null || true
    fi
  done
  printf 'Largest installed packages (bytes):\n'
  rpm -qa --queryformat '%{SIZE}\t%{NAME}\n' 2>/dev/null | sort -nr | head -n 15 || true
}

zero_fill_free_space() {
  mount_path="$1"
  filesystem_name="$2"
  reserve_kib=524288
  available_kib="$(df -Pk "$mount_path" | awk 'NR == 2 { print $4 }')"
  case "$available_kib" in
    ''|*[!0-9]*)
      echo "Could not determine free space for $filesystem_name at $mount_path." >&2
      exit 2
      ;;
  esac
  if [ "$available_kib" -le "$reserve_kib" ]; then
    log_step "skipping $filesystem_name zero-fill: no space beyond the 512 MiB reserve"
    return
  fi

  zero_count_mib=$(((available_kib - reserve_kib) / 1024))
  zero_file="$mount_path/.atlaso-image-zero-fill"
  log_step "zero-filling $zero_count_mib MiB of free space on $filesystem_name"
  rm -f "$zero_file"
  if ! dd if=/dev/zero of="$zero_file" bs=1048576 count="$zero_count_mib" conv=fsync status=progress; then
    rm -f "$zero_file"
    echo "Zero-fill failed for $filesystem_name at $mount_path." >&2
    exit 2
  fi
  rm -f "$zero_file"
  sync
}

prepare_system_content_disk() {
  if [ "$ATLASO_SYSTEM_CONTENT_DISK" != "true" ]; then
    return
  fi

  log_step "preparing required Atlaso system-content disk"
  root_source="$(findmnt -n -o SOURCE / 2>/dev/null || true)"
  [ -n "$root_source" ] || {
    echo "Photon OS root source could not be identified." >&2
    exit 2
  }
  root_disks="$({ lsblk -s -n -o PATH,TYPE "$root_source" 2>/dev/null || true; } | awk '$2 == "disk" { print $1 }' | sort -u)"
  root_disk_count="$(printf '%s\n' "$root_disks" | awk 'NF { count++ } END { print count + 0 }')"
  if [ "$root_disk_count" -ne 1 ]; then
    echo "Photon OS root source resolves to $root_disk_count physical disks; expected exactly one." >&2
    exit 2
  fi
  root_disk="$(readlink -f "$root_disks")"

  scsi_tuple_for_disk() {
    disk="$(readlink -f "$1" 2>/dev/null || true)"
    [ -n "$disk" ] || return 1
    device_path="$(readlink -f "/sys/class/block/${disk##*/}/device" 2>/dev/null || true)"
    scsi_address="${device_path##*/}"
    case "$scsi_address" in
      *:*:*:*) printf '%s\n' "${scsi_address#*:}" ;;
      *) return 1 ;;
    esac
  }

  if [ -z "$ATLASO_ROOT_SCSI_TUPLE" ] || [ -z "$ATLASO_SYSTEM_SCSI_TUPLE" ] ||
    [ -z "$ATLASO_ROOT_DISK_SIZE_BYTES" ] || [ -z "$ATLASO_SYSTEM_DISK_SIZE_BYTES" ]; then
    echo "VMware payload-disk identity policy is incomplete." >&2
    exit 2
  fi
  root_tuple="$(scsi_tuple_for_disk "$root_disk" || true)"
  if [ "$root_tuple" != "$ATLASO_ROOT_SCSI_TUPLE" ]; then
    echo "Photon OS root disk must use SCSI identity $ATLASO_ROOT_SCSI_TUPLE; found ${root_tuple:-unknown}." >&2
    exit 2
  fi
  root_size="$(blockdev --getsize64 "$root_disk" 2>/dev/null || true)"
  if [ "$root_size" != "$ATLASO_ROOT_DISK_SIZE_BYTES" ]; then
    echo "Photon OS root disk must expose $ATLASO_ROOT_DISK_SIZE_BYTES bytes; found ${root_size:-unknown}." >&2
    exit 2
  fi

  candidate_count=0
  system_disk=""
  for candidate in $(lsblk -dn -o NAME,TYPE | awk '$2 == "disk" { print "/dev/" $1 }'); do
    candidate="$(readlink -f "$candidate")"
    if [ "$candidate" = "$root_disk" ]; then
      continue
    fi
    if [ "$(lsblk -nr -o TYPE "$candidate" | wc -l)" -ne 1 ]; then
      continue
    fi
    if blkid "$candidate" >/dev/null 2>&1; then
      continue
    fi
    candidate_count=$((candidate_count + 1))
    system_disk="$candidate"
  done

  if [ "$candidate_count" -ne 1 ]; then
    echo "Expected exactly one additional blank disk for Atlaso system content; found $candidate_count." >&2
    exit 2
  fi

  system_tuple="$(scsi_tuple_for_disk "$system_disk" || true)"
  if [ "$system_tuple" != "$ATLASO_SYSTEM_SCSI_TUPLE" ]; then
    echo "Atlaso system-content disk must use SCSI identity $ATLASO_SYSTEM_SCSI_TUPLE; found ${system_tuple:-unknown}." >&2
    exit 2
  fi
  system_size="$(blockdev --getsize64 "$system_disk" 2>/dev/null || true)"
  if [ "$system_size" != "$ATLASO_SYSTEM_DISK_SIZE_BYTES" ]; then
    echo "Atlaso system-content disk must expose $ATLASO_SYSTEM_DISK_SIZE_BYTES bytes; found ${system_size:-unknown}." >&2
    exit 2
  fi
  physical_disk_count="$(lsblk -dn -o TYPE | awk '$1 == "disk" { count++ } END { print count + 0 }')"
  if [ "$physical_disk_count" -ne 2 ]; then
    echo "VMware image provisioning requires exactly two payload disks; found $physical_disk_count physical disks." >&2
    exit 2
  fi

  mkfs.ext4 -F -L ATLASO_SYSTEM "$system_disk"
  if [ "$(blkid -s LABEL -o value "$system_disk" 2>/dev/null || true)" != "ATLASO_SYSTEM" ]; then
    echo "Atlaso system-content disk label was not readable after formatting." >&2
    exit 2
  fi
  system_uuid="$(blkid -s UUID -o value "$system_disk")"
  if [ -z "$system_uuid" ]; then
    echo "Atlaso system-content disk did not expose a filesystem UUID after formatting." >&2
    exit 2
  fi

  install -d -o root -g root -m 0755 "$ATLASO_SYSTEM_CONTENT_MOUNT"
  printf 'UUID=%s %s ext4 defaults 0 2\n' "$system_uuid" "$ATLASO_SYSTEM_CONTENT_MOUNT" >>/etc/fstab
  mount "$ATLASO_SYSTEM_CONTENT_MOUNT"

  install -d -o root -g root -m 0755 \
    "$ATLASO_SYSTEM_CONTENT_MOUNT/opt-atlaso" \
    "$ATLASO_SYSTEM_CONTENT_MOUNT/powershell-modules" \
    "$ATLASO_HOME" \
    /usr/local/share/powershell/Modules
  printf '%s %s none bind,x-systemd.requires-mounts-for=%s 0 0\n' \
    "$ATLASO_SYSTEM_CONTENT_MOUNT/opt-atlaso" "$ATLASO_HOME" "$ATLASO_SYSTEM_CONTENT_MOUNT" >>/etc/fstab
  printf '%s %s none bind,x-systemd.requires-mounts-for=%s 0 0\n' \
    "$ATLASO_SYSTEM_CONTENT_MOUNT/powershell-modules" /usr/local/share/powershell/Modules "$ATLASO_SYSTEM_CONTENT_MOUNT" >>/etc/fstab
  mount --bind "$ATLASO_SYSTEM_CONTENT_MOUNT/opt-atlaso" "$ATLASO_HOME"
  mount --bind "$ATLASO_SYSTEM_CONTENT_MOUNT/powershell-modules" /usr/local/share/powershell/Modules

  findmnt -rn -S "UUID=$system_uuid" -T "$ATLASO_SYSTEM_CONTENT_MOUNT" >/dev/null
  findmnt -rn -T "$ATLASO_HOME" >/dev/null
  findmnt -rn -T /usr/local/share/powershell/Modules >/dev/null
}

case "$ATLASO_TEMPLATE_LOCKED_ADMIN" in
  true)
    if [ "$ATLASO_GUEST_PLATFORM" != vmware ] || [ "$ATLASO_SYSTEM_CONTENT_DISK" != true ] ||
      [ -n "$ATLASO_INSTALLATION_MEDIA" ] || [ -n "$BOOTSTRAP_PASSWORD" ]; then
      echo "Locked admin provisioning requires a VMware template and no build password." >&2
      exit 2
    fi
    BOOTSTRAP_PASSWORD=INITIALIZATION_REQUIRED
    ;;
  false)
    if [ -z "$BOOTSTRAP_PASSWORD" ]; then
      echo "ATLASO_BOOTSTRAP_ADMIN_PASSWORD is required for appliance provisioning" >&2
      exit 2
    fi
    ;;
  *)
    echo "Invalid locked admin provisioning mode." >&2
    exit 2
    ;;
esac
if [ ! -r "$TDNF_PROGRESS_RUNNER" ] || [ ! -r "$PHOTON_REPOSITORY_CONFIGURATOR" ]; then
  echo "Photon repository preparation assets are missing from staged Atlaso sources." >&2
  exit 2
fi
if [ ! -r "$DISK_IDENTITY_RULE_SOURCE" ]; then
  echo "Virtual-disk identity policy is missing from staged Atlaso sources: $DISK_IDENTITY_RULE_SOURCE" >&2
  exit 2
fi
if [ ! -r "$DATA_DISK_POLICY_SOURCE" ]; then
  echo "Platform data-disk policy is missing from staged Atlaso sources: $DATA_DISK_POLICY_SOURCE" >&2
  exit 2
fi
if [ ! -r "$BOOTSTRAP_VENV_VALIDATOR" ]; then
  echo "Bootstrap virtualenv identity validator is missing from staged Atlaso sources." >&2
  exit 2
fi
if { [ -z "$ATLASO_INSTALLATION_MEDIA" ] && [ ! -r "$QEMU_GUEST_AGENT_BUILDER" ]; } ||
  [ ! -r "$GUEST_AGENT_SELECTOR_SOURCE" ] ||
  [ ! -r "$MACHINE_IDENTITY_INITIALIZER_SOURCE" ] || [ ! -r "$IMAGE_BUILD_FINALIZER_SOURCE" ] ||
  [ ! -r "$PHOTON_PACKAGE_STATE_VERIFIER" ] || [ ! -r "$GUEST_AGENT_UNIT_SOURCE" ]; then
  echo "Provider-neutral guest-agent build or first-boot assets are missing from staged Atlaso sources." >&2
  exit 2
fi

validate_installation_media
if [ -n "$ATLASO_INSTALLATION_MEDIA" ]; then
  # Offline installation always consumes the authenticated embedded bundle.
  ATLASO_PIP_GLOBAL_INDEX=""
  ATLASO_PIP_GLOBAL_INDEX_URL=""
fi

log_step "system adapter dry-run mode: $ATLASO_DRY_RUN_SYSTEM_ADAPTERS"
log_step "guest platform: $ATLASO_GUEST_PLATFORM"

log_step "establishing the trusted Photon 5 updates repository"
if [ -z "$ATLASO_INSTALLATION_MEDIA" ]; then
  python3 "$PHOTON_REPOSITORY_CONFIGURATOR"
  # Upgrading photon-repos can install a stock snapshot repository that
  # points at the historical aggregate. Keep this build on the repository
  # admitted above, even after the upgrade changes the installed definitions.
  PHOTON_BUILD_REPOSITORY_DIR="$(mktemp -d /run/atlaso-build-photon.XXXXXXXX)"
  trap 'rm -f -- "$PHOTON_BUILD_REPOSITORY_DIR/photon-updates.repo" "$PHOTON_BUILD_REPOSITORY_DIR/tdnf.conf"; rmdir -- "$PHOTON_BUILD_REPOSITORY_DIR"' 0
  install -m 0600 /etc/yum.repos.d/photon-updates.repo "$PHOTON_BUILD_REPOSITORY_DIR/photon-updates.repo"
  printf '%s\n' '[main]' "reposdir=$PHOTON_BUILD_REPOSITORY_DIR" 'gpgcheck=1' 'keepcache=0' \
    'installonly_limit=3' 'clean_requirements_on_remove=true' >"$PHOTON_BUILD_REPOSITORY_DIR/tdnf.conf"
  log_step "refreshing Photon package metadata"
  run_tdnf "Photon build package cache cleanup" clean all
  run_tdnf "Photon package metadata refresh" makecache
  log_step "applying Photon OS updates"
  run_tdnf "Photon OS update" update
else
  log_step "refreshing metadata from the authenticated local Photon repository"
  run_tdnf "Photon local package metadata refresh" makecache
fi

# Atlaso owns first-boot customization through its platform-specific services.
# Photon's minimal install includes cloud-init incidentally, and leaving it in
# the image permits its systemd generator to compete with that owned lifecycle.
log_step "removing unsupported cloud-init lifecycle"
if rpm -q cloud-init >/dev/null 2>&1; then
  run_tdnf "Cloud-init package removal" --noautoremove remove cloud-init
fi
# Photon upgrades have left files from an older cloud-init payload behind after
# the RPM transaction. Remove only cloud-init's exact unsupported lifecycle,
# configuration, persistent state, and log paths before systemd reloads.
rm -rf /usr/lib/cloud-init /etc/cloud /var/lib/cloud
rm -f \
  /usr/lib/systemd/system-generators/cloud-init-generator \
  /usr/lib/systemd/system/cloud-config.service \
  /usr/lib/systemd/system/cloud-final.service \
  /usr/lib/systemd/system/cloud-init-hotplugd.service \
  /usr/lib/systemd/system/cloud-init-hotplugd.socket \
  /usr/lib/systemd/system/cloud-init-local.service \
  /usr/lib/systemd/system/cloud-init-main.service \
  /usr/lib/systemd/system/cloud-init-network.service \
  /usr/lib/systemd/system/cloud-init.service \
  /usr/lib/systemd/system/cloud-init.target \
  /var/log/cloud-init-output.log \
  /var/log/cloud-init.log
if rpm -q cloud-init >/dev/null 2>&1; then
  echo "Unsupported cloud-init package remains installed after removal." >&2
  exit 1
fi

log_step "installing Photon appliance packages"
GUEST_INTEGRATION_PACKAGES=""
case "$ATLASO_GUEST_PLATFORM" in
  vmware)
    # Photon 5 subrelease 91+ split hostname from net-tools; their packages
    # conflict over /usr/bin/hostname, while open-vm-tools requires hostname.
    log_step "removing conflicting Photon legacy network tools"
    if NET_TOOLS_QUERY="$(LC_ALL=C rpm -q net-tools 2>&1)"; then
      run_tdnf "Photon legacy network tools removal" --noautoremove remove net-tools
      if NET_TOOLS_QUERY="$(LC_ALL=C rpm -q net-tools 2>&1)"; then
        echo "Conflicting Photon net-tools package remains installed after removal." >&2
        exit 1
      else
        NET_TOOLS_QUERY_STATUS=$?
        if [ "$NET_TOOLS_QUERY_STATUS" -ne 1 ] ||
          [ "$NET_TOOLS_QUERY" != "package net-tools is not installed" ]; then
          echo "Could not verify removal of the conflicting Photon net-tools package." >&2
          exit 1
        fi
      fi
    else
      NET_TOOLS_QUERY_STATUS=$?
      if [ "$NET_TOOLS_QUERY_STATUS" -ne 1 ] ||
        [ "$NET_TOOLS_QUERY" != "package net-tools is not installed" ]; then
        echo "Could not determine whether the conflicting Photon net-tools package is installed." >&2
        exit 1
      fi
    fi
    GUEST_INTEGRATION_PACKAGES="open-vm-tools"
    GUEST_INTEGRATION_PACKAGES="$GUEST_INTEGRATION_PACKAGES hostname"
    ;;
  none)
    GUEST_INTEGRATION_PACKAGES=""
    ;;
  *)
    echo "Unsupported ATLASO_GUEST_PLATFORM: $ATLASO_GUEST_PLATFORM" >&2
    exit 2
    ;;
esac
run_tdnf "Photon appliance package installation" \
  install python3 python3-pip python3-devel python3-setuptools python3-virtualenv python3-curses python3-ntp sudo openssh-server curl rsync tar gzip xz shadow e2fsprogs sqlite procps-ng gnupg rpm-build gcc binutils linux-api-headers make glib-devel systemd-devel ninja-build pkg-config $GUEST_INTEGRATION_PACKAGES iproute2 iputils traceroute tcpdump ethtool lsof strace nftables conntrack-tools dnsmasq ntpsec nfs-utils rpcbind openldap openldap-servers ipxe syslinux nginx powershell

# sudo -E preserves Packer's communicator environment. Clear the complete pip
# namespace without printing values, then admit only Atlaso's generated config
# and explicit index before QEMU configure can invoke mkvenv.
for pip_environment_name in $(env | sed -n 's/^\(PIP_[A-Za-z0-9_]*\)=.*/\1/p'); do
  unset "$pip_environment_name"
done
unset XDG_CONFIG_HOME XDG_CONFIG_DIRS
install -d -o root -g root -m 0755 "$PIP_CACHE_DIR"
write_pip_config /etc/pip.conf
export HOME=/root
export PIP_CACHE_DIR
export PIP_CONFIG_FILE=/etc/pip.conf
export PIP_DISABLE_PIP_VERSION_CHECK=1
if [ -n "$ATLASO_PIP_GLOBAL_INDEX_URL" ]; then
  export PIP_INDEX_URL="$ATLASO_PIP_GLOBAL_INDEX_URL"
fi

if [ -n "$ATLASO_INSTALLATION_MEDIA" ]; then
  log_step "skipping virtual guest-agent build for offline installation"
elif [ -n "$QEMU_GUEST_AGENT_BUILDER" ]; then
  log_step "building the pinned QEMU guest-agent RPM"
  QEMU_GUEST_AGENT_OUTPUT=/tmp/atlaso-qemu-guest-agent-rpm
  rm -rf "$QEMU_GUEST_AGENT_OUTPUT"
  sh "$QEMU_GUEST_AGENT_BUILDER" "$QEMU_GUEST_AGENT_OUTPUT"
  qemu_rpm_count="$(find "$QEMU_GUEST_AGENT_OUTPUT" -maxdepth 1 -type f -name 'atlaso-qemu-guest-agent-*.rpm' | wc -l)"
  if [ "$qemu_rpm_count" -ne 1 ]; then
    echo "Expected one built QEMU guest-agent RPM; found $qemu_rpm_count." >&2
    exit 2
  fi
  QEMU_GUEST_AGENT_RPM="$(find "$QEMU_GUEST_AGENT_OUTPUT" -maxdepth 1 -type f -name 'atlaso-qemu-guest-agent-*.rpm')"
fi
stage_guest_agent_packages

prepare_system_content_disk

log_step "installing VCF PowerCLI $ATLASO_POWERCLI_VERSION"
export ATLASO_POWERCLI_VERSION
if [ -n "$ATLASO_POWERCLI_MODULE_SOURCE" ]; then
  if [ ! -d "$ATLASO_POWERCLI_MODULE_SOURCE" ]; then
    echo "ATLASO_POWERCLI_MODULE_SOURCE must be a directory containing an offline PowerShell module bundle" >&2
    exit 2
  fi
  install -d -o root -g root -m 0755 /usr/local/share/powershell/Modules
  pwsh -NoLogo -NoProfile -NonInteractive -File "$ATLASO_SRC/image/common/powershell/provision-powercli.ps1" \
    -Mode Validate -ModuleRoot "$ATLASO_POWERCLI_MODULE_SOURCE"
  cp -R "$ATLASO_POWERCLI_MODULE_SOURCE"/. /usr/local/share/powershell/Modules/
else
  if [ "$(awk '$2 == "/tmp" { print $3; exit }' /proc/mounts)" = "tmpfs" ]; then
    log_step "expanding build-time /tmp tmpfs to 4 GiB for VCF PowerCLI"
    mount -o remount,size=4G /tmp
  fi
  pwsh -NoLogo -NoProfile -NonInteractive -File "$ATLASO_SRC/image/common/powershell/provision-powercli.ps1" \
    -Mode Install
fi
chmod 0755 /usr/local/share/powershell /usr/local/share/powershell/Modules
chmod -R a+rX,go-w /usr/local/share/powershell/Modules
pwsh -NoLogo -NoProfile -NonInteractive -File "$ATLASO_SRC/image/common/powershell/provision-powercli.ps1" \
  -Mode Verify -ConfigureCeip
# PowerCLI creates AllUsers configuration under the build's restrictive umask.
# Keep the shared preference root-writable and readable by local pwsh users.
chmod 0755 /var/opt/VMware /var/opt/VMware/PowerCLI
chmod 0644 /var/opt/VMware/PowerCLI/PowerCLI_Settings.xml

log_step "verifying Photon OS updates after package install"
if [ -z "$ATLASO_INSTALLATION_MEDIA" ]; then
  run_tdnf "Photon OS update verification" update
fi

# Preserve the exact signed Photon packages that own the appliance interpreter.
# The protected hosted finalizer authenticates these RPMs against Atlaso's
# admitted Photon keys and compares their payload to the read-only guest disk;
# a Windows producer therefore cannot substitute Python or its standard library.
stage_python_runtime_packages

log_step "leaving only Photon NTPsec available for desired-state activation"
systemctl disable --now ntpd.service 2>/dev/null || true
systemctl disable --now systemd-timesyncd.service 2>/dev/null || true
systemctl disable --now chronyd.service 2>/dev/null || true

log_step "leaving ESX NFS services disabled until global appliance apply"
systemctl disable --now nfs-server.service 2>/dev/null || true
systemctl disable --now rpcbind.service rpcbind.socket 2>/dev/null || true

log_step "installing stable virtual-disk identity policy"
install -d -o root -g root -m 0755 /etc/udev/rules.d
install -o root -g root -m 0644 "$DISK_IDENTITY_RULE_SOURCE" /etc/udev/rules.d/99-atlaso-disk-identity.rules
if [ -z "$ATLASO_INSTALLATION_MEDIA" ]; then
  udevadm control --reload-rules
  udevadm trigger --subsystem-match=block --action=add
fi

install -d -o root -g root -m 0755 /etc/atlaso
install -o root -g root -m 0644 "$DATA_DISK_POLICY_SOURCE" /etc/atlaso/data-disks.conf

log_step "disabling systemd SSH-over-vsock auto generator"
install -d -o root -g root -m 0755 /etc/systemd/system-generators
ln -sfn /dev/null /etc/systemd/system-generators/systemd-ssh-generator

if ! getent group atlaso >/dev/null 2>&1; then
  groupadd --system atlaso
fi

if ! id atlaso >/dev/null 2>&1; then
  useradd --system --gid atlaso --home-dir "$ATLASO_STATE" --shell /sbin/nologin atlaso
fi
if ! getent group atlaso-automation >/dev/null 2>&1; then
  groupadd --system atlaso-automation
fi
if ! id atlaso-automation >/dev/null 2>&1; then
  useradd --system --gid atlaso-automation --home-dir "$ATLASO_STATE/automation" --shell /sbin/nologin atlaso-automation
fi
if ! getent group atlaso-kmip >/dev/null 2>&1; then
  groupadd --system atlaso-kmip
fi
if ! id atlaso-kmip >/dev/null 2>&1; then
  useradd --system --gid atlaso-kmip --home-dir "$ATLASO_STATE/kmip" --shell /sbin/nologin atlaso-kmip
fi
usermod -a -G atlaso-automation atlaso

install -d -o root -g root -m 0755 "$ATLASO_HOME"
install -d -o atlaso -g atlaso -m 0750 "$ATLASO_STATE"
install -d -o root -g atlaso -m 0750 /var/lib/atlaso-privileged
install -d -o root -g atlaso -m 0750 /var/lib/atlaso-privileged/factory-reset
install -d -o root -g root -m 0700 /var/lib/atlaso-privileged/management-front-door
install -d -o root -g root -m 0700 /var/lib/atlaso-privileged/guest-agent
install -d -o root -g root -m 0700 /var/lib/atlaso-privileged/appliance-update-status
install -d -o atlaso -g atlaso -m 0750 "$ATLASO_STATE/apply/firewall"
install -d -o atlaso -g atlaso -m 0750 "$ATLASO_STATE/apply/dnsmasq"
install -d -o atlaso -g atlaso -m 0750 "$ATLASO_STATE/apply/kms"
install -d -o atlaso -g atlaso -m 0750 "$ATLASO_STATE/apply/ldap"
install -d -o atlaso -g atlaso -m 0750 "$ATLASO_STATE/apply/local-users"
install -d -o atlaso -g atlaso -m 0750 "$ATLASO_STATE/apply/ntpd"
install -d -o atlaso -g atlaso -m 0750 "$ATLASO_STATE/apply/esx-storage"
install -d -o atlaso -g atlaso -m 0750 "$ATLASO_STATE/apply/vcf-backups"
install -d -o atlaso -g atlaso -m 0750 "$ATLASO_STATE/apply/vcf-offline-depot"
install -d -o atlaso -g atlaso -m 0750 "$ATLASO_STATE/vcfDownloadTool/active-tool"
install -d -o atlaso -g atlaso -m 0700 "$ATLASO_STATE/vcfDownloadTool/active-tool/secrets"
install -d -o atlaso -g atlaso -m 0750 "$ATLASO_STATE/dnsmasq"
install -d -o atlaso-kmip -g atlaso-kmip -m 0700 "$ATLASO_STATE/kmip"
install -d -o atlaso -g atlaso -m 0700 "$ATLASO_STATE/ldap/recovery"
install -d -o root -g root -m 0755 "$ATLASO_STATE/users"
install -d -o atlaso -g atlaso-automation -m 0750 "$ATLASO_STATE/automation"
install -d -o atlaso -g atlaso-automation -m 0750 "$ATLASO_STATE/automation/scripts"
install -d -o atlaso-automation -g atlaso-automation -m 0750 "$ATLASO_STATE/automation/runs"
install -d -o atlaso -g atlaso -m 0750 "$ATLASO_LOG"
install -d -o root -g root -m 0755 /mnt/atlaso-esx-storage /srv/atlaso/esx-storage /etc/exports.d /etc/nfs.conf.d
install -d -o atlaso-kmip -g atlaso-kmip -m 0700 "$ATLASO_LOG/kmip"
install -d -o root -g root -m 0755 /etc/atlaso
install -d -o root -g root -m 0755 /etc/atlaso/dnsmasq.d
install -d -o root -g atlaso-kmip -m 0750 /etc/atlaso/kmip
install -d -o root -g atlaso-kmip -m 0750 /etc/atlaso/kmip/certs
install -d -o root -g root -m 0755 /etc/atlaso/kmip/clients/certs
install -d -o root -g root -m 0755 /etc/atlaso/ldap/tls
install -d -o root -g root -m 0755 /etc/atlaso/nginx/sites.d
install -d -o root -g root -m 0755 /etc/atlaso/ssh/authorized_keys
install -d -o root -g root -m 0755 /etc/ssh/sshd_config.d
install -d -o root -g root -m 0755 /etc/systemd/network
install -d -o root -g root -m 0755 /usr/local/lib/atlaso
install -d -o root -g root -m 0755 /mnt/atlaso-vcf-backups
install -d -o root -g root -m 0755 /mnt/atlaso-vcf-registry
install -d -o atlaso -g atlaso -m 0755 /mnt/atlaso-vcf-offline-depot

if ! id "$BOOTSTRAP_USERNAME" >/dev/null 2>&1; then
  useradd --home-dir "$ATLASO_STATE/users/$BOOTSTRAP_USERNAME" --create-home --shell "$BOOTSTRAP_SHELL" "$BOOTSTRAP_USERNAME"
else
  usermod --shell "$BOOTSTRAP_SHELL" "$BOOTSTRAP_USERNAME"
fi
touch /etc/shells
grep -qxF "$BOOTSTRAP_SHELL" /etc/shells || printf '%s\n' "$BOOTSTRAP_SHELL" >>/etc/shells
if [ "$ATLASO_TEMPLATE_LOCKED_ADMIN" = true ]; then
  usermod --password '!' "$BOOTSTRAP_USERNAME"
else
  printf '%s:%s\n' "$BOOTSTRAP_USERNAME" "$BOOTSTRAP_PASSWORD" | chpasswd
fi
cat >/etc/sudoers.d/atlaso-bootstrap-admin <<EOF
# Managed by Atlaso image provisioning. Bootstrap appliance administrator.
$BOOTSTRAP_USERNAME ALL=(ALL) ALL
EOF
chmod 0440 /etc/sudoers.d/atlaso-bootstrap-admin
visudo -cf /etc/sudoers.d/atlaso-bootstrap-admin
verify_bootstrap_powercli() {
  sudo -H -u "$BOOTSTRAP_USERNAME" env -u PSModulePath ATLASO_POWERCLI_VERSION="$ATLASO_POWERCLI_VERSION" \
    pwsh -NoLogo -NoProfile -NonInteractive -File "$ATLASO_SRC/image/common/powershell/provision-powercli.ps1" \
    -Mode Verify
}
verify_bootstrap_powercli

install_powershell_profile() {
  # Re-resolve and validate the package-owned runtime home after every mutating
  # Photon update before atomically replacing the complete Atlaso-owned profile.
  python3 "$ATLASO_HOME/scripts/appliance/atlaso_install_powershell_profile.py" \
    --pwsh-path "$(command -v pwsh)" \
    --profile-source "$ATLASO_HOME/bin/atlaso-powershell-profile.ps1"
}

default_boot_kernel() {
  kernel_config="$(readlink -f /boot/photon.cfg)"
  case "$kernel_config" in
    /boot/linux-*.cfg) ;;
    *)
      echo "Photon default kernel configuration resolved outside /boot: $kernel_config" >&2
      exit 2
      ;;
  esac
  kernel_image="$(sed -n 's/^photon_linux=//p' "$kernel_config")"
  case "$kernel_image" in
    vmlinuz-*/* | vmlinuz-) kernel_image="" ;;
    vmlinuz-*) ;;
    *) kernel_image="" ;;
  esac
  if [ -z "$kernel_image" ] || [ ! -f "/boot/$kernel_image" ]; then
    echo "Photon default kernel image is missing or invalid in $kernel_config" >&2
    exit 2
  fi
  printf '%s\n' "${kernel_image#vmlinuz-}"
}

write_build_info() {
  if ! boot_kernel="$(default_boot_kernel)"; then
    echo "Could not resolve the Photon default boot kernel for build information." >&2
    return 2
  fi
  if [ -n "$ATLASO_INSTALLATION_MEDIA" ]; then
    package_update="tdnf -y install completed from authenticated local media"
  else
    package_update="tdnf -y update completed during image provisioning"
  fi
  cat >/etc/atlaso/build-info <<EOF
build_time_utc=$(date -u +"%Y-%m-%dT%H:%M:%SZ")
photon_release=$(cat /etc/photon-release 2>/dev/null || true)
kernel=$boot_kernel
python=$(python3 --version 2>&1)
powershell=$(pwsh -NoLogo -NoProfile -NonInteractive -Command '$PSVersionTable.PSVersion.ToString()')
powercli=$(pwsh -NoLogo -NoProfile -NonInteractive -Command '(Get-Module -Name VCF.PowerCLI -ListAvailable | Sort-Object Version -Descending | Select-Object -First 1).Version.ToString()')
vcf_sdk=$(
  if [ -x "$ATLASO_HOME/.venv/bin/python" ]; then
    "$ATLASO_HOME/.venv/bin/python" -c 'from importlib.metadata import version; print(version("vcf-sdk"))'
  else
    printf 'not-installed\n'
  fi
)
package_update=$package_update
final_mgmt_address=$ATLASO_MGMT_ADDRESS
final_mgmt_gateway=$ATLASO_MGMT_GATEWAY
final_mgmt_interface=$ATLASO_MGMT_INTERFACE
EOF
  chmod 0644 /etc/atlaso/build-info
}
write_build_info

rm -f /etc/sudoers.d/90-atlaso-build

log_step "syncing Atlaso application files"
rsync -a --delete \
  --exclude ".git" \
  --exclude ".venv" \
  --exclude ".pytest_cache" \
  --exclude "data" \
  --exclude "test-results" \
  "$ATLASO_SRC"/ "$ATLASO_HOME"/

install -d -o root -g root -m 0755 "$ATLASO_HOME/bin"

IPXE_BOOTLOADER_SOURCE_DIR="$ATLASO_HOME/third_party/ipxe/bootloaders"
IPXE_BOOTLOADER_TARGET_DIR="$ATLASO_STATE/pxe/bootloaders"
if [ -f "$IPXE_BOOTLOADER_SOURCE_DIR/undionly.kpxe" ] && [ -f "$IPXE_BOOTLOADER_SOURCE_DIR/snponly.efi" ]; then
  log_step "staging bundled iPXE bootloaders"
  install -d -o root -g root -m 0755 "$IPXE_BOOTLOADER_TARGET_DIR"
  install -o root -g root -m 0644 "$IPXE_BOOTLOADER_SOURCE_DIR/undionly.kpxe" "$IPXE_BOOTLOADER_TARGET_DIR/undionly.kpxe"
  install -o root -g root -m 0644 "$IPXE_BOOTLOADER_SOURCE_DIR/snponly.efi" "$IPXE_BOOTLOADER_TARGET_DIR/snponly.efi"
else
  echo "Bundled iPXE bootloaders are missing from $IPXE_BOOTLOADER_SOURCE_DIR" >&2
  echo "Expected undionly.kpxe and snponly.efi so ESXi PXE apply can validate on first boot." >&2
  exit 2
fi

log_step "installing Atlaso Python environment"
install -d -o root -g root -m 0755 "$ATLASO_HOME/releases"
if [ -n "$ATLASO_INSTALLATION_MEDIA" ]; then
  ATLASO_RELEASE_VERSION="$ATLASO_OFFLINE_RELEASE_VERSION"
else
  if ! ATLASO_RELEASE_VERSION="$(
    python3 "$ATLASO_HOME/scripts/version.py" project-get --root "$ATLASO_HOME"
  )"; then
    echo "Could not determine Atlaso release version from staged repository metadata" >&2
    exit 2
  fi
fi
ATLASO_RELEASE_DIR="$ATLASO_HOME/releases/bootstrap-$ATLASO_RELEASE_VERSION"
install -d -o root -g root -m 0755 "$ATLASO_RELEASE_DIR"
python3 -m venv "$ATLASO_RELEASE_DIR/.venv"
ATLASO_BOOTSTRAP_PYTHON_ABI="$(python3 -c 'import sys; print(f"cp{sys.version_info.major}{sys.version_info.minor}")')"
printf '{\n  "schema_version": 1,\n  "version": "%s",\n  "bootstrap": true,\n  "supported_python_abis": ["%s"]\n}\n' \
  "$ATLASO_RELEASE_VERSION" "$ATLASO_BOOTSTRAP_PYTHON_ABI" >"$ATLASO_RELEASE_DIR/bundle-metadata.json"
ln -sfn "releases/bootstrap-$ATLASO_RELEASE_VERSION" "$ATLASO_HOME/current"
ln -sfn "current/.venv" "$ATLASO_HOME/.venv"
write_pip_config "$ATLASO_HOME/.venv/pip.conf"
if [ -n "${ATLASO_SOFTWARE_MANIFEST_SHA256:-}" ]; then
  [ "$ATLASO_BOOTSTRAP_PYTHON_ABI" = "cp314" ] || { echo "Published software requires CPython 3.14." >&2; exit 2; }
  published_wheel=$(python3 "$ATLASO_HOME/image/common/scripts/verify-template-software.py" \
    --root /tmp/atlaso-software --manifest-sha256 "$ATLASO_SOFTWARE_MANIFEST_SHA256" \
    --version "$ATLASO_RELEASE_VERSION" --commit "$ATLASO_SOFTWARE_SOURCE_COMMIT")
  # The signed wheelhouse is authoritative even when a host pip mirror is configured.
  # Photon may seed a patched pip with the same version as the locked wheel;
  # reinstall so version equality cannot retain bytes outside the signed bundle.
  PIP_CONFIG_FILE=/dev/null "$ATLASO_HOME/.venv/bin/python" -m pip install \
    --force-reinstall --no-index --no-compile --require-hashes --find-links /tmp/atlaso-software/wheelhouse/cp314 \
    --requirement /tmp/atlaso-software/wheelhouse/cp314/requirements-wheelhouse.lock
  PIP_CONFIG_FILE=/dev/null "$ATLASO_HOME/.venv/bin/python" -m pip install \
    --no-index --no-compile --no-deps "$published_wheel"
  install -o root -g root -m 0644 /tmp/atlaso-software/virtualization-source.json "$ATLASO_RELEASE_DIR/virtualization-source.json"
else
"$ATLASO_HOME/.venv/bin/python" -m pip install \
  --no-compile \
  --require-hashes \
  --requirement "$ATLASO_HOME/requirements-appliance.lock"
"$ATLASO_HOME/.venv/bin/python" -m pip install --no-compile --no-deps "$ATLASO_HOME"
fi
"$ATLASO_HOME/.venv/bin/python" -m pip check
if [ -z "$ATLASO_INSTALLATION_MEDIA" ]; then
  rm -rf /tmp/atlaso-software
fi
ATLASO_LOGICAL_SITE_PACKAGES="$("$ATLASO_HOME/.venv/bin/python" -c 'import sysconfig; print(sysconfig.get_path("purelib"))')"
ATLASO_SITE_PACKAGES="$(
  python3 "$BOOTSTRAP_VENV_VALIDATOR" \
    --atlaso-home "$ATLASO_HOME" \
    --version "$ATLASO_RELEASE_VERSION" \
    --purelib "$ATLASO_LOGICAL_SITE_PACKAGES"
)"
install -d -o root -g root -m 0755 /usr/local/bin
ln -sfn "$ATLASO_HOME/.venv/bin/atlaso-vault" /usr/local/bin/atlaso-vault
ln -sfn "$ATLASO_HOME/.venv/bin/atlaso-vault" /usr/bin/atlaso-vault
install -o root -g root -m 0644 \
  "$ATLASO_HOME/image/common/powershell/atlaso-vault-profile.ps1" \
  "$ATLASO_HOME/bin/atlaso-vault-profile.ps1"
# Promote the repository profile into the already root-owned runtime directory
# before the privileged installer reads it. Packer uploads repository content as
# its communicator user, so the immutable destination must not trust that owner.
install -o root -g root -m 0644 \
  "$ATLASO_HOME/image/common/powershell/profile.ps1" \
  "$ATLASO_HOME/bin/atlaso-powershell-profile.ps1"
# The complete global profile is Atlaso-owned so producer state cannot inject commands.
install_powershell_profile
"$ATLASO_HOME/.venv/bin/python" "$ATLASO_HOME/scripts/check_photon_compatibility.py"
write_build_info

write_third_party_notices

log_step "writing appliance runtime configuration"
SECRET_KEY="$("$ATLASO_HOME/.venv/bin/python" -c 'import secrets; print(secrets.token_urlsafe(48))')"
SECRETS_KEY="$("$ATLASO_HOME/.venv/bin/python" -c 'import secrets; print(secrets.token_urlsafe(48))')"
cat >/etc/atlaso/atlaso.env <<EOF
ATLASO_ENVIRONMENT=appliance
ATLASO_DATABASE_URL=sqlite:////var/lib/atlaso/atlaso.db
ATLASO_SECRET_KEY=$SECRET_KEY
ATLASO_SECRETS_KEY=$SECRETS_KEY
ATLASO_BOOTSTRAP_ADMIN_USERNAME=$BOOTSTRAP_USERNAME
ATLASO_BOOTSTRAP_ADMIN_PASSWORD=$BOOTSTRAP_PASSWORD
ATLASO_DRY_RUN_SYSTEM_ADAPTERS=$ATLASO_DRY_RUN_SYSTEM_ADAPTERS
ATLASO_CONSOLE_REFRESH_SECONDS=5
ATLASO_REPOSITORY_PATH=/mnt/atlaso-vcf-offline-depot
ATLASO_VCF_BACKUP_PATH=/mnt/atlaso-vcf-backups
ATLASO_APPLIANCE_MANAGEMENT_CIDR=$ATLASO_MGMT_ADDRESS
ATLASO_APPLIANCE_EXTERNAL_DNS_SERVERS=$(if [ "$ATLASO_MGMT_USES_DHCP" = "true" ]; then printf ''; else printf '%s' "$ATLASO_MGMT_DNS" | tr ' ' ','; fi)
ATLASO_IPV4_LINK_LOCAL_FALLBACK_ENABLED=$ATLASO_IPV4_LINK_LOCAL_FALLBACK_ENABLED
EOF
chmod 0640 /etc/atlaso/atlaso.env
chown root:atlaso /etc/atlaso/atlaso.env

log_step "installing appliance service definitions"
install -o root -g root -m 0644 "$ATLASO_HOME/image/common/systemd/atlaso.service" /etc/systemd/system/atlaso.service
install -d -o root -g root -m 0755 /etc/systemd/system/atlaso.service.d
install -o root -g root -m 0644 "$ATLASO_HOME/image/common/systemd/atlaso-require-data-disks.conf" /etc/systemd/system/atlaso.service.d/atlaso-data-disks.conf
install -o root -g root -m 0644 "$ATLASO_HOME/image/common/systemd/atlaso-console.service" /etc/systemd/system/atlaso-console.service
install -o root -g root -m 0644 "$ATLASO_HOME/image/common/systemd/atlaso-worker.service" /etc/systemd/system/atlaso-worker.service
install -o root -g root -m 0644 "$ATLASO_HOME/image/common/systemd/atlaso-data-disks.service" /etc/systemd/system/atlaso-data-disks.service
install -o root -g root -m 0644 "$GUEST_AGENT_UNIT_SOURCE" /etc/systemd/system/atlaso-guest-agent-select.service
install -o root -g root -m 0644 "$ATLASO_HOME/image/common/systemd/atlaso-bootstrap-https.service" /etc/systemd/system/atlaso-bootstrap-https.service
if [ -n "$ATLASO_INSTALLATION_MEDIA" ]; then
  cat >/etc/systemd/system/atlaso-external-history-install.service <<'EOF'
[Unit]
Description=Prepare Atlaso application and external log history
After=nginx.service atlaso-bootstrap-https.service atlaso.service atlaso-worker.service
Wants=atlaso.service atlaso-worker.service
Requires=nginx.service
ConditionPathExists=!/var/lib/atlaso-privileged/log-history/installation-complete
RequiresMountsFor=/var/log/nginx /var/lib/atlaso-privileged

[Service]
Type=oneshot
EnvironmentFile=/etc/atlaso/atlaso.env
Environment=PYTHONDONTWRITEBYTECODE=1
TimeoutStartSec=10min
UMask=0077
ExecStart=/opt/atlaso/.venv/bin/python -I -B -m atlaso.app.services.app_history_cutover --prepare-roots
ExecStart=/opt/atlaso/.venv/bin/python -I -B -m atlaso.app.services.external_history_lifecycle install
ExecStartPost=/usr/bin/install -o root -g root -m 0600 /dev/null /var/lib/atlaso-privileged/log-history/installation-complete

[Install]
WantedBy=multi-user.target
EOF
  chmod 0644 /etc/systemd/system/atlaso-external-history-install.service
fi
install -d -o root -g root -m 0755 /etc/systemd/system.conf.d
install -o root -g root -m 0644 "$ATLASO_HOME/image/common/systemd/atlaso-console-manager.conf" /etc/systemd/system.conf.d/atlaso-console.conf
install -o root -g root -m 0755 "$ATLASO_HOME/scripts/appliance/atlaso-helper" "$ATLASO_HOME/bin/atlaso-helper"
install -o root -g root -m 0755 "$ATLASO_HOME/scripts/appliance/atlaso-install-boot-branding" "$ATLASO_HOME/bin/atlaso-install-boot-branding"
install -o root -g root -m 0755 "$ATLASO_HOME/scripts/appliance/atlaso-mount-data-disks" "$ATLASO_HOME/bin/atlaso-mount-data-disks"
install -o root -g root -m 0755 "$GUEST_AGENT_SELECTOR_SOURCE" "$ATLASO_HOME/bin/atlaso-select-guest-agent"
install -o root -g root -m 0755 "$MACHINE_IDENTITY_INITIALIZER_SOURCE" "$ATLASO_HOME/bin/atlaso-initialize-machine-identity.py"
# Packer invokes this transient root helper after the communicator exits. Keep
# it inside Atlaso's existing product-helper boundary so no global local-sbin
# directory is assumed or created solely for image construction.
install -o root -g root -m 0700 "$IMAGE_BUILD_FINALIZER_SOURCE" "$ATLASO_HOME/bin/atlaso-finalize-image-build"
install -o root -g root -m 0755 "$ATLASO_HOME/scripts/appliance/atlaso-bootstrap-https" "$ATLASO_HOME/bin/atlaso-bootstrap-https"
log_step "installing release trust keys"
trust_source_dir="$ATLASO_HOME/image/common/update-trust"
if [ ! -d "$trust_source_dir" ]; then
  echo "Atlaso release trust source directory is missing: $trust_source_dir" >&2
  exit 1
fi
install -d -o root -g root -m 0755 /etc/atlaso/update-trust.d
trust_key_count=0
for trust_key in "$trust_source_dir"/*.pem; do
  [ -f "$trust_key" ] || continue
  if ! trust_key_details="$(openssl pkey -pubin -in "$trust_key" -text -noout 2>/dev/null)"; then
    echo "Atlaso release trust key is not a valid public key: $trust_key" >&2
    exit 1
  fi
  case "$trust_key_details" in
    *ED25519*) ;;
    *)
      echo "Atlaso release trust key is not Ed25519: $trust_key" >&2
      exit 1
      ;;
  esac
  install -o root -g root -m 0644 "$trust_key" "/etc/atlaso/update-trust.d/$(basename "$trust_key")"
  trust_key_count=$((trust_key_count + 1))
done
if [ "$trust_key_count" -eq 0 ]; then
  echo "No Atlaso release trust keys were staged under $trust_source_dir" >&2
  exit 1
fi
if [ "$ATLASO_GUEST_PLATFORM" = "vmware" ]; then
  install -o root -g root -m 0755 "$ATLASO_HOME/scripts/appliance/atlaso-vmware-ovf-customize.py" "$ATLASO_HOME/bin/atlaso-vmware-ovf-customize.py"
  install -o root -g root -m 0644 "$ATLASO_HOME/$ATLASO_IMAGE_ASSET_DIR/systemd/atlaso-vmware-ovf-customize.service" /etc/systemd/system/atlaso-vmware-ovf-customize.service
  install -o root -g root -m 0644 "$ATLASO_HOME/$ATLASO_IMAGE_ASSET_DIR/systemd/atlaso-vmware-ovf-prepare.service" /etc/systemd/system/atlaso-vmware-ovf-prepare.service
fi
install -o root -g root -m 0440 "$ATLASO_HOME/image/common/sudoers.d/atlaso-helper" /etc/sudoers.d/atlaso-helper
log_step "validating privileged helper policy"
sed -i 's/\r$//' /etc/systemd/system/atlaso.service /etc/systemd/system/atlaso-worker.service /etc/systemd/system/atlaso-console.service /etc/systemd/system/atlaso-guest-agent-select.service /etc/systemd/system.conf.d/atlaso-console.conf "$ATLASO_HOME/bin/atlaso-helper" "$ATLASO_HOME/bin/atlaso-install-boot-branding" "$ATLASO_HOME/bin/atlaso-mount-data-disks" "$ATLASO_HOME/bin/atlaso-select-guest-agent" "$ATLASO_HOME/bin/atlaso-initialize-machine-identity.py" "$ATLASO_HOME/bin/atlaso-bootstrap-https" /etc/sudoers.d/atlaso-helper
if [ "$ATLASO_GUEST_PLATFORM" = "vmware" ]; then
  sed -i 's/\r$//' "$ATLASO_HOME/bin/atlaso-vmware-ovf-customize.py" /etc/systemd/system/atlaso-vmware-ovf-customize.service
  sed -i 's/\r$//' /etc/systemd/system/atlaso-vmware-ovf-prepare.service
fi
visudo -cf /etc/sudoers.d/atlaso-helper

# Capture static ACD failures from the first networkd start on the deployed guest.
if [ -z "$ATLASO_INSTALLATION_MEDIA" ]; then
  "$ATLASO_HOME/bin/atlaso-helper" network prepare-observation --real
fi
# Installed-host worker/tty1 startup repeats this operation with a live manager.

chown -R root:root "$ATLASO_HOME"
chmod 0755 /opt "$ATLASO_HOME"
find "$ATLASO_HOME/atlaso" "$ATLASO_HOME/scripts" "$ATLASO_HOME/image" -type d -exec chmod 0755 {} +
find "$ATLASO_HOME/atlaso" "$ATLASO_HOME/scripts" "$ATLASO_HOME/image" -type f -exec chmod 0644 {} +
find "$ATLASO_RELEASE_DIR/.venv" -type d -exec chmod 0755 {} +
find "$ATLASO_RELEASE_DIR/.venv" -type f -exec chmod u+rw,go+r {} +
find "$ATLASO_RELEASE_DIR/.venv/bin" -type f -exec chmod a+rx {} +
chmod 0755 "$ATLASO_HOME/bin" "$ATLASO_HOME/bin/atlaso-helper" "$ATLASO_HOME/bin/atlaso-install-boot-branding"
log_step "installing appliance boot branding"
"$ATLASO_HOME/bin/atlaso-install-boot-branding" \
  "$ATLASO_HOME/image/common/boot/grub/theme.txt" \
  "$ATLASO_HOME/image/common/boot/grub/atlaso.png"
cat >/etc/ssh/sshd_config.d/atlaso-root-login.conf <<'EOF'
# Managed by Atlaso. Local changes may be overwritten by Appliance Settings apply.
PermitRootLogin no
EOF
chmod 0644 /etc/ssh/sshd_config.d/atlaso-root-login.conf
# OpenSSH uses the first value it reads. Load the managed policy before the
# stock Photon PermitRootLogin directive so VMware first boot can honor its setting.
sed -i -E '/^[[:space:]]*Include[[:space:]]+\/etc\/ssh\/sshd_config\.d\/\*\.conf[[:space:]]*$/d' /etc/ssh/sshd_config
sed -i '1i Include /etc/ssh/sshd_config.d/*.conf' /etc/ssh/sshd_config
# The first-boot RPM closure is a root-only trust boundary. Apply ordinary
# Atlaso state ownership without ever traversing or relabeling that subtree.
find "$ATLASO_STATE" -path "$GUEST_AGENT_STAGING" -prune -o -exec chown atlaso:atlaso {} +
chown -R atlaso:atlaso "$ATLASO_LOG"
chmod 0711 "$ATLASO_STATE"
if id "$BOOTSTRAP_USERNAME" >/dev/null 2>&1 && [ -d "$ATLASO_STATE/users/$BOOTSTRAP_USERNAME" ]; then
  chown "$BOOTSTRAP_USERNAME:$(id -gn "$BOOTSTRAP_USERNAME")" "$ATLASO_STATE/users/$BOOTSTRAP_USERNAME"
  chmod 0750 "$ATLASO_STATE/users/$BOOTSTRAP_USERNAME"
fi

log_step "configuring final appliance management network"
{
  printf '# Atlaso IPv4LL fallback enabled=%s\n' "$ATLASO_IPV4_LINK_LOCAL_FALLBACK_ENABLED"
  printf '# Atlaso bootstrap dynamic routes=main\n'
  printf '[Match]\n'
  printf 'Name=%s\n\n' "$ATLASO_MGMT_INTERFACE"
  printf '[Network]\n'
  if [ "$ATLASO_MGMT_USES_DHCP" = "true" ]; then
    printf 'DHCP=ipv4\nIPv6AcceptRA=yes\n'
    if [ "$ATLASO_IPV4_LINK_LOCAL_FALLBACK_ENABLED" = "true" ]; then
      printf 'LinkLocalAddressing=yes\nConfigureWithoutCarrier=no\nIPv4LLRoute=no\n'
    else
      printf 'LinkLocalAddressing=ipv6\n'
    fi
    # First boot has no applied routing-domain source-rule owner. Keep connected
    # DHCP/RA routes usable in main until Network Apply installs that owner.
    printf '\n[DHCPv4]\nSendRelease=no\nSendDecline=yes\nMaxAttempts=infinity\nRouteTable=main\n'
    printf '\n[Route]\nDestination=0.0.0.0/0\nGateway=_dhcp4\nGatewayOnLink=yes\nTable=main\n'
    printf '\n[IPv6AcceptRA]\nRouteTable=main\n'
    printf '\n[Route]\nDestination=::/0\nGateway=_ipv6ra\nTable=main\n'
  else
    if [ -n "$ATLASO_MGMT_GATEWAY" ]; then
      printf 'Gateway=%s\n' "$ATLASO_MGMT_GATEWAY"
    fi
    for dns_server in $ATLASO_MGMT_DNS; do
      printf 'DNS=%s\n' "$dns_server"
    done
    printf '\n[Address]\nAddress=%s\nDuplicateAddressDetection=ipv4\n' "$ATLASO_MGMT_ADDRESS"
  fi
} >/etc/systemd/network/00-atlaso-mgmt.network
chmod 0644 /etc/systemd/network/00-atlaso-mgmt.network
rm -f /etc/systemd/network/50-static-en.network /etc/systemd/network/99-dhcp-en.network

if [ "$ATLASO_MGMT_USES_DHCP" != "true" ] && [ -n "$ATLASO_MGMT_DNS" ]; then
  {
    for dns_server in $ATLASO_MGMT_DNS; do
      printf 'nameserver %s\n' "$dns_server"
    done
  } >/etc/resolv.conf
  chmod 0644 /etc/resolv.conf
fi

log_step "configuring first-boot Atlaso management nginx bootstrap"
install -d -o root -g root -m 0755 /etc/nginx/conf.d
rm -f /etc/nginx/conf.d/default.conf /etc/nginx/conf.d/default_server.conf
cat >/etc/nginx/conf.d/atlaso.conf <<'EOF'
# Managed by Atlaso. Local changes may be overwritten.
include /etc/atlaso/nginx/sites.d/*.conf;
EOF
chmod 0644 /etc/nginx/conf.d/atlaso.conf
# Share exact-stock recognition with later Settings/Network activation.
# Custom virtual hosts remain untouched.
python3 - "$ATLASO_HOME/bin/atlaso-helper" <<'PY'
import runpy
import sys
from pathlib import Path

path = Path("/etc/nginx/nginx.conf")
if path.is_file():
    text = path.read_text(encoding="utf-8")
    cleaned = runpy.run_path(sys.argv[1])["_without_stock_nginx_welcome_server"](text)
    if cleaned != text:
        path.write_text(cleaned, encoding="utf-8")
PY
if [ -f /etc/nginx/nginx.conf ] &&
  ! grep -Eq 'include[[:space:]]+/etc/nginx/conf\.d/\*\.conf;' /etc/nginx/nginx.conf &&
  ! grep -Fq '/etc/nginx/conf.d/atlaso.conf' /etc/nginx/nginx.conf; then
  python3 - <<'PY'
from pathlib import Path

path = Path("/etc/nginx/nginx.conf")
text = path.read_text(encoding="utf-8")
start = text.find("http")
brace = text.find("{", start)
if start >= 0 and brace >= 0:
    depth = 1
    index = brace + 1
    while index < len(text):
        char = text[index]
        if char == "{":
            depth += 1
        elif char == "}":
            depth -= 1
            if depth == 0:
                include = "\n    # Managed by Atlaso. Local changes may be overwritten.\n    include /etc/nginx/conf.d/atlaso.conf;\n"
                text = text[:index].rstrip() + include + text[index:]
                path.write_text(text, encoding="utf-8")
                break
        index += 1
PY
fi
nginx -t

log_step "enabling appliance services"
systemctl daemon-reexec
systemctl daemon-reload
# Run outside the producer startup transaction: queued start jobs are not proof
# of quiescence. Both units consume the same atomic selection after migration.
if [ -z "$ATLASO_INSTALLATION_MEDIA" ]; then
  systemctl stop atlaso-worker.service atlaso.service
  systemd-run --quiet --wait --collect --unit=atlaso-app-history-cutover \
    --property=Type=oneshot --property=EnvironmentFile=/etc/atlaso/atlaso.env \
    --property=TimeoutStartSec=10min --property=UMask=0077 \
    --setenv=PYTHONDONTWRITEBYTECODE=1 \
    "$ATLASO_HOME/.venv/bin/python" -I -m atlaso.app.services.app_history_cutover \
    --already-stopped --prepare-roots
fi
systemctl enable systemd-networkd
systemctl enable systemd-resolved || true
systemctl enable sshd
if [ "$ATLASO_GUEST_PLATFORM" = "vmware" ]; then
  install -o root -g root -m 0640 /dev/null "$ATLASO_STATE/vmware-ovf-initializing"
  systemctl enable --now vmtoolsd
  systemctl enable atlaso-vmware-ovf-customize.service
  systemctl enable atlaso-vmware-ovf-prepare.service
fi
systemctl enable atlaso-guest-agent-select.service
systemctl enable atlaso-data-disks.service
systemctl enable atlaso-bootstrap-https.service
if [ -n "$ATLASO_INSTALLATION_MEDIA" ]; then
  # The chroot cannot prepare running App producers or Nginx. At first boot,
  # prepare App history with its lifecycle controller before installing the
  # existing external-history collector; publish success only after both pass.
  systemctl enable atlaso-external-history-install.service
fi
systemctl enable atlaso
systemctl enable atlaso-worker.service
systemctl mask getty@tty1.service
systemctl mask --force ctrl-alt-del.target
systemctl enable atlaso-console.service
systemctl enable --now nginx
install -d -o root -g root -m 0755 /etc/systemd/system/nginx.service.d
install -o root -g root -m 0644 "$ATLASO_HOME/image/common/systemd/nginx-atlaso-data-disks.conf" /etc/systemd/system/nginx.service.d/atlaso-data-disks.conf
sed -i 's/\r$//' /etc/systemd/system/nginx.service.d/atlaso-data-disks.conf
systemctl daemon-reload

if [ -z "$ATLASO_INSTALLATION_MEDIA" ]; then
  log_step "preserving and activating external service log history"
  "$ATLASO_HOME/.venv/bin/python" -I -m atlaso.app.services.external_history_lifecycle install
fi

log_step "configuring Atlaso nftables firewall"
# A DHCP deployment must not inherit the temporary builder's connected subnet.
# Static defaults come from the final configuration; explicit source policy wins.
if [ -z "$ATLASO_MGMT_SOURCE_CIDR" ] && [ "$ATLASO_MGMT_USES_DHCP" != "true" ]; then
  ATLASO_MGMT_SOURCE_CIDR="$(python3 -c 'import ipaddress, sys; print(ipaddress.ip_interface(sys.argv[1]).network)' "$ATLASO_MGMT_ADDRESS")"
fi
# Persist the empty DHCP policy too, overriding the application's static default.
printf '\nATLASO_MANAGEMENT_SOURCE_CIDR=%s\n' "$ATLASO_MGMT_SOURCE_CIDR" >>/etc/atlaso/atlaso.env
if [ -n "$ATLASO_MGMT_SOURCE_CIDR" ]; then
  ATLASO_MGMT_ACCESS_RULE="    iifname \"$ATLASO_MGMT_INTERFACE\" ip saddr $ATLASO_MGMT_SOURCE_CIDR tcp dport { 22, 80, 443 } accept comment \"Atlaso management access\""
else
  ATLASO_MGMT_ACCESS_RULE="    iifname \"$ATLASO_MGMT_INTERFACE\" meta nfproto ipv4 tcp dport { 22, 80, 443 } accept comment \"Atlaso management access\""
fi
install -d -o root -g root -m 0755 /etc/atlaso/nftables.d
# Numeric ICMPv6 avoids a protocol-name lookup when /etc/protocols is absent.
cat >/etc/atlaso/nftables.d/atlaso.nft <<EOF
# Managed by Atlaso. Local changes may be overwritten.
# nftables firewall state for Photon OS appliance images.
flush ruleset
table inet atlaso {
  chain input {
    type filter hook input priority filter; policy drop;
    iifname "lo" accept comment "Atlaso loopback"
    ct state established,related accept comment "Atlaso established traffic"
$ATLASO_MGMT_ACCESS_RULE
    meta l4proto icmp accept comment "Atlaso ICMP diagnostics"
    meta l4proto 58 accept comment "Atlaso IPv6 ICMP diagnostics"
  }
  chain forward {
    type filter hook forward priority filter; policy drop;
    ct state established,related accept comment "Atlaso established traffic"
    meta l4proto icmp accept comment "Atlaso ICMP diagnostics"
    meta l4proto 58 accept comment "Atlaso IPv6 ICMP diagnostics"
  }
  chain output {
    type filter hook output priority filter; policy accept;
    ct state established,related accept comment "Atlaso established traffic"
    meta l4proto icmp accept comment "Atlaso ICMP diagnostics"
    meta l4proto 58 accept comment "Atlaso IPv6 ICMP diagnostics"
  }
}
EOF
chmod 0644 /etc/atlaso/nftables.d/atlaso.nft
cat >/etc/systemd/system/atlaso-firewall.service <<'EOF'
[Unit]
Description=Atlaso nftables firewall
DefaultDependencies=no
RequiresMountsFor=/opt/atlaso
Before=network-pre.target
Wants=network-pre.target

[Service]
Type=oneshot
ExecStart=/opt/atlaso/bin/atlaso-helper firewall replay --real
RemainAfterExit=yes

[Install]
WantedBy=multi-user.target
EOF
systemctl daemon-reload
systemctl enable --now atlaso-firewall.service
if [ -z "$ATLASO_INSTALLATION_MEDIA" ] && command -v iptables >/dev/null 2>&1; then
  iptables -P INPUT ACCEPT || true
  iptables -P FORWARD ACCEPT || true
  iptables -P OUTPUT ACCEPT || true
  iptables -F || true
  iptables -X || true
fi
systemctl disable --now iptables || true

log_step "running Photon compatibility check"
"$ATLASO_HOME/.venv/bin/python" "$ATLASO_HOME/scripts/check_photon_compatibility.py"

report_image_footprint "pre-cleanup"

log_step "scrubbing template credentials and machine identity"
python3 - /etc/atlaso/atlaso.env <<'PY'
import os
import sys
from pathlib import Path

path = Path(sys.argv[1])
replacements = {
    "ATLASO_SECRET_KEY": "INITIALIZATION_REQUIRED",
    "ATLASO_SECRETS_KEY": "INITIALIZATION_REQUIRED",
    "ATLASO_BOOTSTRAP_ADMIN_PASSWORD": "INITIALIZATION_REQUIRED",
}
lines = []
for line in path.read_text(encoding="utf-8").splitlines():
    key = line.partition("=")[0]
    lines.append(f"{key}={replacements[key]}" if key in replacements else line)
path.write_text("\n".join(lines) + "\n", encoding="utf-8")
os.chmod(path, 0o640)
PY
usermod --password '!' "$BOOTSTRAP_USERNAME"
usermod --password '!' root
rm -f /etc/ssh/ssh_host_* /etc/machine-id /var/lib/dbus/machine-id
rm -f /root/.bash_history "/home/$BOOTSTRAP_USERNAME/.bash_history"
sync

log_step "removing build-only packages and caches"
# Photon enables clean_requirements_on_remove, which can otherwise prune RPM,
# systemd, and the release package while removing this temporary toolchain.
run_tdnf "Build-only package removal" --noautoremove remove python3-devel python3-setuptools rpm-build gcc binutils linux-api-headers make glib-devel systemd-devel ninja-build pkg-config
ensure_ntpsec_runtime_packages
command -v python3 >/dev/null
command -v pwsh >/dev/null
command -v vmtoolsd >/dev/null 2>&1 || [ "$ATLASO_GUEST_PLATFORM" != "vmware" ]
"$ATLASO_HOME/.venv/bin/python" -c 'import atlaso'
pwsh -NoLogo -NoProfile -NonInteractive -File "$ATLASO_HOME/image/common/powershell/provision-powercli.ps1" \
  -Mode Verify
python3 "$PHOTON_PACKAGE_STATE_VERIFIER" --guest-platform "$ATLASO_GUEST_PLATFORM"

run_tdnf "Final Photon package cache cleanup" clean all
run_tdnf "Final Photon repository refresh" makecache
if [ -z "$ATLASO_INSTALLATION_MEDIA" ]; then
  run_tdnf "Final Photon OS update verification" update
fi
ensure_ntpsec_runtime_packages
stage_guest_agent_packages
rm -rf "$QEMU_GUEST_AGENT_OUTPUT"
stage_python_runtime_packages
write_third_party_notices
log_step "revalidating Photon compatibility and runtime capabilities after final update"
command -v python3 >/dev/null
command -v pwsh >/dev/null
command -v vmtoolsd >/dev/null 2>&1 || [ "$ATLASO_GUEST_PLATFORM" != "vmware" ]
install_powershell_profile
verify_bootstrap_powercli
nginx -t
"$ATLASO_HOME/.venv/bin/python" "$ATLASO_HOME/scripts/check_photon_compatibility.py"
"$ATLASO_HOME/.venv/bin/python" -c 'import atlaso'
pwsh -NoLogo -NoProfile -NonInteractive -File "$ATLASO_HOME/image/common/powershell/provision-powercli.ps1" \
  -Mode Verify
python3 "$PHOTON_PACKAGE_STATE_VERIFIER" --guest-platform "$ATLASO_GUEST_PLATFORM"
timeout 10s tcpdump --version
log_step "scrubbing host identity after final Photon update"
rm -f /etc/ssh/ssh_host_* /etc/machine-id /var/lib/dbus/machine-id
if find /etc/ssh -maxdepth 1 -type f -name 'ssh_host_*' -print -quit | grep -q . \
  || [ -e /etc/machine-id ] || [ -e /var/lib/dbus/machine-id ]; then
  echo "Final Photon update left reusable host identity material in the image." >&2
  exit 2
fi
if [ -n "$ATLASO_INSTALLATION_MEDIA" ]; then
  python3 "$ATLASO_HOME/image/common/scripts/verify-template-state.py" --installation-media
else
  python3 "$ATLASO_HOME/image/common/scripts/verify-template-state.py"
fi
if [ "$ATLASO_GUEST_PLATFORM" = "vmware" ]; then
  rpm -q open-vm-tools >/dev/null
fi
write_build_info
run_tdnf "Final Photon package cache cleanup" clean all
rm -rf /var/cache/tdnf/* "$PIP_CACHE_DIR" /root/.cache/pip \
  /root/.cache/powershell /root/.local/share/powershell/PowerShellGet
rm -rf "$ATLASO_SRC"
if [ -z "$ATLASO_INSTALLATION_MEDIA" ]; then
  journalctl --rotate 2>/dev/null || true
  journalctl --vacuum-time=1s 2>/dev/null || true
fi
# Compatibility, notice and account checks import the installed environment.
# Clear only its validated bootstrap path after the final imports, so strict
# wheel inspection does not encounter provisioning-generated executable caches.
find "$ATLASO_SITE_PACKAGES" -type f -name '*.pyc' -delete
find "$ATLASO_SITE_PACKAGES" -depth -type d -name __pycache__ -empty -delete
sync

if [ -z "$ATLASO_INSTALLATION_MEDIA" ]; then
  zero_fill_free_space / "Photon OS filesystem"
  if [ "$ATLASO_SYSTEM_CONTENT_DISK" = "true" ]; then
    zero_fill_free_space "$ATLASO_SYSTEM_CONTENT_MOUNT" "Atlaso system-content filesystem"
  fi
else
  log_step "skipping image-compaction zero-fill for installation media"
fi
if [ -z "$ATLASO_INSTALLATION_MEDIA" ]; then
  if ! fstrim -av; then
    echo "Warning: filesystem discard is unavailable; Packer disk compaction will still run." >&2
  fi
fi

report_image_footprint "post-cleanup"
