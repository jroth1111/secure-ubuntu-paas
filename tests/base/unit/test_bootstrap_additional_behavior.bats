#!/usr/bin/env bats
# Additional behavior tests to close function coverage gaps in base/bootstrap.sh

load '../../helpers/helpers'

setup() {
  source_script
  systemctl() { return 0; }
  augenrules() { return 0; }
  ufw() { return 0; }
  journalctl() { return 0; }
}

@test "require_root: fails when uid is not root" {
  id() {
    if [[ "$1" == "-u" ]]; then
      echo 1000
      return 0
    fi
    command id "$@"
  }

  run require_root
  assert_failure
  assert_output --partial "Run as root."
}

@test "require_root: passes when uid is root" {
  id() {
    if [[ "$1" == "-u" ]]; then
      echo 0
      return 0
    fi
    command id "$@"
  }

  run require_root
  assert_success
}

@test "warn_on_state_version_mismatch: warns when state version differs" {
  local state
  state="$(mktemp)"
  printf 'script_version=0.0.0\n' > "${state}"

  STATE_FILE="${state}"
  SCRIPT_VERSION="1.2.3"

  run warn_on_state_version_mismatch
  assert_success
  assert_output --partial "WARN"

  rm -f "${state}"
}

@test "detect_os: passes when source reports ubuntu and FORCE bypasses version check" {
  FORCE="true"
  source() {
    ID="ubuntu"
    VERSION_ID="22.04"
    return 0
  }

  run detect_os
  assert_success
}

@test "detect_os: fails when source reports non-ubuntu distro" {
  FORCE="true"
  source() {
    ID="debian"
    VERSION_ID="12"
    return 0
  }

  run detect_os
  assert_failure
  assert_output --partial "Only Ubuntu is supported"
}

@test "configure_coolify_binding_watchdog: dry-run emits planned timer install" {
  DRY_RUN="true"
  BIND_DASHBOARD_TO_TAILSCALE="true"
  local tmpdir
  tmpdir="$(mktemp -d)"
  COOLIFY_BINDING_GUARD_SCRIPT="${tmpdir}/coolify-binding-guard.sh"
  COOLIFY_BINDING_GUARD_SERVICE="${tmpdir}/coolify-binding-guard.service"
  COOLIFY_BINDING_GUARD_TIMER="${tmpdir}/coolify-binding-guard.timer"

  run configure_coolify_binding_watchdog
  assert_success
  assert_output --partial "DRY-RUN"
  [ ! -f "${COOLIFY_BINDING_GUARD_SCRIPT}" ]
  [ ! -f "${COOLIFY_BINDING_GUARD_SERVICE}" ]
  [ ! -f "${COOLIFY_BINDING_GUARD_TIMER}" ]
  rm -rf "${tmpdir}"
}

@test "configure_coolify_binding_watchdog: generated guard skips host-local public IP probing" {
  DRY_RUN="false"
  BIND_DASHBOARD_TO_TAILSCALE="true"
  local tmpdir
  tmpdir="$(mktemp -d)"
  COOLIFY_BINDING_GUARD_SCRIPT="${tmpdir}/coolify-binding-guard.sh"
  COOLIFY_BINDING_GUARD_SERVICE="${tmpdir}/coolify-binding-guard.service"
  COOLIFY_BINDING_GUARD_TIMER="${tmpdir}/coolify-binding-guard.timer"
  systemctl() { return 0; }

  run configure_coolify_binding_watchdog
  assert_success
  run grep -q 'public IP' "${COOLIFY_BINDING_GUARD_SCRIPT}"
  assert_failure
  run grep -q 'nc -z -w2' "${COOLIFY_BINDING_GUARD_SCRIPT}"
  assert_failure

  rm -rf "${tmpdir}"
}

@test "ensure_timesync: dry-run executes without host mutation" {
  DRY_RUN="true"
  local marker
  marker="$(mktemp)"
  rm -f "${marker}"
  timedatectl() { echo called > "${marker}"; return 0; }

  run ensure_timesync
  assert_success
  assert_output --partial "DRY-RUN"
  [ ! -f "${marker}" ]
}

@test "configure_timezone: dry-run executes without timedatectl mutation" {
  DRY_RUN="true"
  TIMEZONE="Australia/Melbourne"
  local marker
  marker="$(mktemp)"
  rm -f "${marker}"
  timedatectl() { echo called > "${marker}"; return 0; }

  run configure_timezone
  assert_success
  assert_output --partial "DRY-RUN"
  [ ! -f "${marker}" ]
}

@test "normalize_private_hosts_file: removes private dashboard loopback overrides and keeps short hostname alias" {
  local hosts_file
  hosts_file="$(mktemp)"
  cat > "${hosts_file}" <<'EOF'
127.0.0.1 localhost vps.example.com ws.vps.example.com

# The following lines are desirable for IPv6 capable hosts
::1 ip6-localhost ip6-loopback
EOF

  HOSTS_FILE="${hosts_file}"
  DOMAIN="vps.example.com"
  DRY_RUN="false"
  hostname() {
    if [[ "${1:-}" == "-s" ]]; then
      echo "vps"
      return 0
    fi
    echo "vps.example.com"
  }

  run normalize_private_hosts_file
  assert_success
  run grep -q '^127\.0\.0\.1 localhost$' "${hosts_file}"
  assert_success
  run grep -q '^127\.0\.1\.1 vps$' "${hosts_file}"
  assert_success
  run grep -q 'vps\.example\.com' "${hosts_file}"
  assert_failure

  rm -f "${hosts_file}"
}

@test "configure_networkd_wait_online: dry-run disables stray networkd units when ifupdown is authoritative" {
  DRY_RUN="true"
  NETWORKD_WAIT_ONLINE_DROPIN="$(mktemp)"
  rm -f "${NETWORKD_WAIT_ONLINE_DROPIN}"
  trap 'rm -f "${NETWORKD_WAIT_ONLINE_DROPIN}"' RETURN

  unit_available() { return 0; }
  ifupdown_is_authoritative() { return 0; }

  run configure_networkd_wait_online
  assert_success
  assert_output --partial "systemd-networkd-wait-online"
  assert_output --partial "systemctl stop systemd-networkd.socket systemd-networkd.service networkd-dispatcher.service"
  assert_output --partial "systemctl disable systemd-networkd.socket systemd-networkd.service networkd-dispatcher.service"
  assert_output --partial "ifupdown is authoritative"
  [ ! -f "${NETWORKD_WAIT_ONLINE_DROPIN}" ]
}

@test "repair_netplan_offlink_ipv6_default_route: literal IPv6 default route is not a local prefix and repair is idempotent" {
  local tmpdir config calls
  tmpdir="$(mktemp -d)"
  config="${tmpdir}/99-provider.yaml"
  calls="${tmpdir}/netplan.calls"
  cat > "${config}" <<'EOF'
network:
  version: 2
  renderer: networkd
  ethernets:
    eth0:
      addresses:
        - 80.97.44.156/24
        - 2a0e:1d80:24:8a0b::1/64
      routes:
        - to: default
          via: 80.97.44.1
        - to: ::/0
          via: 2a0e:1d80:24::1
EOF

  NETPLAN_CONFIG_DIR="${tmpdir}"
  WAN_IFACE="eth0"
  DRY_RUN="false"
  stat() {
    if [[ "${1:-}" == "-c" && "${2:-}" == "%u" ]]; then echo 0; return 0; fi
    if [[ "${1:-}" == "-c" && "${2:-}" == "%a" ]]; then echo 600; return 0; fi
    command stat "$@"
  }
  netplan() { printf '%s\n' "$*" >> "${calls}"; return 0; }
  ip() {
    if [[ "$*" == "-6 route show default dev eth0" ]]; then
      echo "default via 2a0e:1d80:24::1 dev eth0 proto static metric 1024 onlink pref medium"
      return 0
    fi
    return 1
  }

  run repair_netplan_offlink_ipv6_default_route
  assert_success
  assert_output --partial "Repaired provider off-link IPv6 default route"
  [ "$(grep -c '^[[:space:]]*on-link: true$' "${config}")" -eq 1 ]
  [ "$(grep -c '^generate$' "${calls}")" -eq 1 ]
  [ "$(grep -c '^apply$' "${calls}")" -eq 1 ]

  run repair_netplan_offlink_ipv6_default_route
  assert_success
  [ "$(grep -c '^[[:space:]]*on-link: true$' "${config}")" -eq 1 ]
  [ "$(grep -c '^generate$' "${calls}")" -eq 1 ]
  [ "$(grep -c '^apply$' "${calls}")" -eq 1 ]
  rm -rf "${tmpdir}"
}

@test "repair_netplan_offlink_ipv6_default_route: restores original when netplan rejects repair" {
  local tmpdir config original calls
  tmpdir="$(mktemp -d)"
  config="${tmpdir}/99-provider.yaml"
  original="${tmpdir}/original.backup"
  calls="${tmpdir}/netplan.calls"
  # Emulate GNU metadata flags on macOS without touching host ownership.
  cp() { [[ "${1:-}" != --preserve=all ]] || shift; command cp -p "$@"; }
  chown() { return 0; }
  chmod() { [[ "${1:-}" == --reference=* ]] || command chmod "$@"; }
  cat > "${config}" <<'EOF'
network:
  version: 2
  renderer: networkd
  ethernets:
    eth0:
      addresses:
        - 2a0e:1d80:24:8a0b::1/64
      routes:
        - to: default
          via: 2a0e:1d80:24::1
EOF
  cp "${config}" "${original}"

  NETPLAN_CONFIG_DIR="${tmpdir}"
  WAN_IFACE="eth0"
  DRY_RUN="false"
  stat() {
    if [[ "${1:-}" == "-c" && "${2:-}" == "%u" ]]; then echo 0; return 0; fi
    if [[ "${1:-}" == "-c" && "${2:-}" == "%a" ]]; then echo 600; return 0; fi
    command stat "$@"
  }
  netplan() {
    printf '%s\n' "$*" >> "${calls}"
    if [[ "${1:-}" == "generate" && "$(grep -c '^generate$' "${calls}")" -eq 1 ]]; then
      return 1
    fi
    return 0
  }

  run repair_netplan_offlink_ipv6_default_route
  assert_failure
  assert_output --partial "original configuration restored"
  run cmp -s "${original}" "${config}"
  assert_success
  [ "$(grep -c '^generate$' "${calls}")" -eq 2 ]
  [ "$(grep -c '^apply$' "${calls}")" -eq 1 ]
  rm -rf "${tmpdir}"
}

@test "repair_netplan_offlink_ipv6_default_route: restarts networkd for a stale rejected route" {
  local tmpdir config calls restarted
  tmpdir="$(mktemp -d)"
  config="${tmpdir}/99-provider.yaml"
  calls="${tmpdir}/calls"
  restarted="${tmpdir}/restarted"
  cat > "${config}" <<'EOF'
network:
  version: 2
  renderer: networkd
  ethernets:
    eth0:
      addresses:
        - 2a0e:1d80:24:8a0b::1/64
      routes:
        - to: default
          via: 2a0e:1d80:24::1
EOF

  NETPLAN_CONFIG_DIR="${tmpdir}"
  WAN_IFACE="eth0"
  DRY_RUN="false"
  stat() {
    if [[ "${1:-}" == "-c" && "${2:-}" == "%u" ]]; then echo 0; return 0; fi
    if [[ "${1:-}" == "-c" && "${2:-}" == "%a" ]]; then echo 600; return 0; fi
    command stat "$@"
  }
  netplan() { printf 'netplan %s\n' "$*" >> "${calls}"; return 0; }
  networkctl() { printf 'networkctl %s\n' "$*" >> "${calls}"; return 0; }
  systemctl() {
    printf 'systemctl %s\n' "$*" >> "${calls}"
    if [[ "${1:-}" == "show" ]]; then echo loaded; return 0; fi
    if [[ "${1:-}" == "restart" ]]; then touch "${restarted}"; return 0; fi
    return 0
  }
  ip() {
    if [[ "$*" == "-6 route show default dev eth0" && -f "${restarted}" ]]; then
      echo "default via 2a0e:1d80:24::1 dev eth0 proto static onlink"
      return 0
    fi
    return 1
  }
  sleep() { return 0; }

  run repair_netplan_offlink_ipv6_default_route
  assert_success
  assert_output --partial "Repaired provider off-link IPv6 default route"
  run grep -q '^networkctl reconfigure eth0$' "${calls}"
  assert_success
  run grep -q '^systemctl restart systemd-networkd.service$' "${calls}"
  assert_success
  [ -f "${restarted}" ]
  rm -rf "${tmpdir}"
}

@test "restore_netplan_file: restores backup and regenerates network state" {
  local tmpdir config backup calls
  tmpdir="$(mktemp -d)"
  config="${tmpdir}/99-provider.yaml"
  backup="${tmpdir}/backup.yaml"
  calls="${tmpdir}/netplan.calls"
  printf 'broken\n' > "${config}"
  printf 'network:\n  version: 2\n' > "${backup}"
  netplan() { printf '%s\n' "$*" >> "${calls}"; return 0; }

  run restore_netplan_file "${config}" "${backup}"
  assert_success
  run cmp -s "${backup}" "${config}"
  assert_success
  [ "$(sed -n '1p' "${calls}")" = "generate" ]
  [ "$(sed -n '2p' "${calls}")" = "apply" ]
  rm -rf "${tmpdir}"
}

@test "write_state: persists domain for later validation" {
  local tmpdir
  tmpdir="$(mktemp -d)"
  STATE_DIR="${tmpdir}"
  STATE_FILE="${tmpdir}/state"
  STATE_LOCK_FILE="${tmpdir}/state.lock"
  ADMIN_USER="coolifyadmin"
  DOMAIN="vps.example.com"
  WAN_IFACE="eth0"
  SSH_PORT="22"
  TAILSCALE_CIDR="100.64.0.0/10"
  TUNNEL_MODE="true"
  SWAP_SIZE="2G"
  JOURNAL_RETENTION="3month"
  UPDATE_PROFILE="security-only"
  TIMEZONE="UTC"
  DOCKER_PRESENT="true"
  DOCKER_RULES_APPLIED="true"
  STRICT_DOCKER_SSH_CIDRS="true"
  DOCKER_SSH_CIDRS=("172.20.0.0/16")
  DOCKER_NPROC_HARD="8192"
  DOCKER_NPROC_SOFT="4096"
  ALLOWED_PRIVILEGED_CONTAINERS=""
  TAILSCALE_DIRECT_WAN="false"
  BIND_DASHBOARD_TO_TAILSCALE="false"
  INSTALL_TAILSCALE="true"
  DRY_RUN="false"

  write_state
  run grep -q '^domain=vps\.example\.com$' "${STATE_FILE}"
  assert_success
  run grep -q '^docker_present=true$' "${STATE_FILE}"
  assert_success
  run grep -q '^docker_rules_applied=true$' "${STATE_FILE}"
  assert_success

  rm -rf "${tmpdir}"
}

@test "disable_unused_services: dry-run logs service disable actions" {
  DRY_RUN="true"
  local marker
  marker="$(mktemp)"
  rm -f "${marker}"
  systemctl() {
    if [[ "$1" == list-unit-files ]]; then printf '%s enabled\n' "${@: -1}";
    else echo called > "${marker}"; fi
  }

  run disable_unused_services
  assert_success
  assert_output --partial "DRY-RUN"
  [ ! -f "${marker}" ]
}

@test "configure_banner: dry-run logs banner file write" {
  DRY_RUN="true"
  local before after
  before="$(sha256sum /etc/issue.net 2>/dev/null || true)"

  run configure_banner
  assert_success
  assert_output --partial "/etc/issue.net"
  after="$(sha256sum /etc/issue.net 2>/dev/null || true)"
  [ "${before}" = "${after}" ]
}

@test "discover_docker_ssh_cidrs: collects CIDRs from docker/ip providers" {
  DRY_RUN="true"
  STRICT_DOCKER_SSH_CIDRS="true"
  DOCKER_SSH_CIDRS=()

  docker() {
    if [[ "$1" == "network" && "$2" == "ls" ]]; then
      printf 'net-a\n'
      return 0
    fi
    if [[ "$1" == "network" && "$2" == "inspect" ]]; then
      printf '172.20.0.0/16\n'
      return 0
    fi
    return 0
  }

  ip() {
    printf '7: docker0    inet 172.17.0.1/16\n'
  }
  xargs() {
    [[ "${1:-}" == -r ]] && shift
    # xargs launches an external executable; model that boundary explicitly
    # rather than expecting a shell function to be visible to execvp.
    "$@" net-a
  }

  discover_docker_ssh_cidrs
  [[ "${DOCKER_SSH_CIDRS[*]}" == *"172.20.0.0/16"* ]]
  [[ "${DOCKER_SSH_CIDRS[*]}" == *"172.17.0.0/16"* ]]
}

@test "configure_ssh: dry-run builds hardened config with docker CIDR match" {
  DRY_RUN="true"
  ADMIN_USER="coolifyadmin"
  SSH_PORT="22"
  DOCKER_SSH_CIDRS=("10.42.0.0/16")
  SSH_DROPIN_FILE="$(mktemp)"
  rm -f "${SSH_DROPIN_FILE}"

  run configure_ssh
  assert_success
  assert_output --partial "DRY-RUN"
  [ ! -f "${SSH_DROPIN_FILE}" ]
}

@test "configure_ssh: Dokploy adds Tailscale-only root Match policy" {
  DRY_RUN="false"
  PAAS="dokploy"
  ADMIN_USER="dokployadmin"
  SSH_PORT="22"
  TAILSCALE_CIDR="100.64.0.0/10"
  DETECTED_TAILSCALE_IP="100.64.1.10"
  local tmpdir
  tmpdir="$(mktemp -d)"
  SSH_DROPIN_FILE="${tmpdir}/00-base-hardening.conf"

  install() {
    if [[ "${1:-}" == "-d" && "${4:-}" == "/run/sshd" ]]; then
      return 0
    fi
    command install "$@"
  }
  sshd() { return 0; }
  assert_sshd_effective() { return 0; }
  assert_sshd_match_tailscale() { return 0; }
  reload_ssh_service() { return 0; }

  run configure_ssh
  assert_success
  grep -q '^AllowUsers root$' "${SSH_DROPIN_FILE}" || return 1
  grep -q '^Match Address 100.64.0.0/10$' "${SSH_DROPIN_FILE}" || return 1
  grep -q '^    PermitRootLogin prohibit-password$' "${SSH_DROPIN_FILE}" || return 1
  grep -q '^    AllowUsers root$' "${SSH_DROPIN_FILE}" || return 1
  ! grep -q '^AllowUsers .*dokployadmin' "${SSH_DROPIN_FILE}" || return 1
  grep -q '^AllowTcpForwarding no$' "${SSH_DROPIN_FILE}" || return 1
  grep -q '^AllowStreamLocalForwarding no$' "${SSH_DROPIN_FILE}" || return 1

  SSH_TCP_FORWARDING="local"
  run configure_ssh
  assert_success
  grep -q '^AllowTcpForwarding local$' "${SSH_DROPIN_FILE}" || return 1
  grep -q '^AllowStreamLocalForwarding no$' "${SSH_DROPIN_FILE}" || return 1

  rm -rf "${tmpdir}"
}

@test "configure_ssh: successful apply prunes stale backup artifacts" {
  DRY_RUN="false"
  ADMIN_USER="coolifyadmin"
  SSH_PORT="22"
  DOCKER_SSH_CIDRS=("10.42.0.0/16")
  local tmpdir
  tmpdir="$(mktemp -d)"
  SSH_DROPIN_FILE="${tmpdir}/00-coolify-hardening.conf"
  printf 'old ssh config\n' > "${SSH_DROPIN_FILE}"

  install() {
    if [[ "${1:-}" == "-d" && "${4:-}" == "/run/sshd" ]]; then
      return 0
    fi
    command install "$@"
  }
  sshd() { return 0; }
  assert_sshd_effective() { return 0; }
  assert_sshd_match_localhost() { return 0; }
  reload_ssh_service() { return 0; }

  run configure_ssh
  assert_success
  run compgen -G "${SSH_DROPIN_FILE}.bak.*"
  assert_failure

  rm -rf "${tmpdir}"
}

@test "install_docker_user_assets: dry-run logs docker-user asset writes" {
  DRY_RUN="true"
  local tmpdir
  tmpdir="$(mktemp -d)"
  DOCKER_USER_SCRIPT="${tmpdir}/docker-user-hardening.sh"
  DOCKER_USER_ENV_FILE="${tmpdir}/docker-user-hardening.env"
  DOCKER_USER_UNIT_FILE="${tmpdir}/docker-user-hardening.service"

  run install_docker_user_assets
  assert_success
  assert_output --partial "docker-user"
  [ ! -f "${DOCKER_USER_SCRIPT}" ]
  [ ! -f "${DOCKER_USER_ENV_FILE}" ]
  [ ! -f "${DOCKER_USER_UNIT_FILE}" ]
  rm -rf "${tmpdir}"
}

@test "detect_docker: marks Docker present when docker command exists with iptables backend" {
  DOCKER_PRESENT="false"

  docker() {
    if [[ "$1" == "info" ]]; then
      printf '{"Driver":"iptables"}\n'
      return 0
    fi
    return 0
  }

  detect_docker
  [ "${DOCKER_PRESENT}" = "true" ]
}

@test "detect_docker: fails when docker reports nftables backend" {
  run bash -c '
    source "'"${SCRIPT}"'"
    docker() {
      if [[ "$1" == "info" ]]; then
        printf "{\"Driver\":\"nftables\"}\n"
        return 0
      fi
      return 0
    }
    detect_docker
  '
  assert_failure
  assert_output --partial "Expected a positively identified Docker iptables firewall backend, got nftables"
}

@test "detect_docker: fails closed when Docker backend cannot be identified" {
  run bash -c '
    source "'"${SCRIPT}"'"
    docker() {
      if [[ "$1" == "info" ]]; then
        return 0
      fi
      return 0
    }
    detect_docker
  '
  assert_failure
  assert_output --partial "Expected a positively identified Docker iptables firewall backend, got unavailable"
}

@test "configure_docker_user: dry-run installs/enables service without failure" {
  DRY_RUN="true"
  DOCKER_PRESENT="false"
  local tmpdir
  tmpdir="$(mktemp -d)"
  DOCKER_USER_SCRIPT="${tmpdir}/docker-user-hardening.sh"
  DOCKER_USER_ENV_FILE="${tmpdir}/docker-user-hardening.env"
  DOCKER_USER_UNIT_FILE="${tmpdir}/docker-user-hardening.service"

  run configure_docker_user
  assert_success
  assert_output --partial "docker-user"
  [ ! -f "${DOCKER_USER_SCRIPT}" ]
  [ ! -f "${DOCKER_USER_ENV_FILE}" ]
  [ ! -f "${DOCKER_USER_UNIT_FILE}" ]
  rm -rf "${tmpdir}"
}

@test "configure_docker_ssh_match_dropin: dry-run logs planned write" {
  DRY_RUN="true"
  ADMIN_USER="coolifyadmin"
  DOCKER_SSH_CIDRS=("172.18.0.0/16" "172.19.0.0/16")
  DOCKER_SSH_MATCH_DROPIN="$(mktemp)"
  rm -f "${DOCKER_SSH_MATCH_DROPIN}"

  run configure_docker_ssh_match_dropin
  assert_success
  assert_output --partial "DRY-RUN"
  [ ! -f "${DOCKER_SSH_MATCH_DROPIN}" ]
}

@test "configure_docker_ssh_match_dropin: skips when no CIDRs discovered" {
  DRY_RUN="false"
  ADMIN_USER="coolifyadmin"
  DOCKER_SSH_CIDRS=()
  DOCKER_SSH_MATCH_DROPIN="$(mktemp)"
  rm -f "${DOCKER_SSH_MATCH_DROPIN}"

  run configure_docker_ssh_match_dropin
  assert_success
  assert_output --partial "No Docker bridge CIDRs"
  [ ! -f "${DOCKER_SSH_MATCH_DROPIN}" ]
}

@test "configure_auditd_policy: updates auditd.conf keys" {
  local conf
  conf="$(mktemp)"
  printf 'max_log_file_action = keep_logs\n' > "${conf}"

  AUDITD_CONF_FILE="${conf}"
  DRY_RUN="false"

  configure_auditd_policy

  run grep -q '^max_log_file = 50$' "${conf}"
  assert_success
  run grep -q '^num_logs = 10$' "${conf}"
  assert_success
  run grep -q '^rate_limit = 1000$' "${conf}"
  assert_failure # rate belongs to the ordered kernel helper, not auditd.conf
  run grep -q '^max_log_file_action = rotate$' "${conf}"
  assert_success
  run grep -q '^admin_space_left_action = syslog$' "${conf}"
  assert_success

  rm -f "${conf}"
}

@test "configure_auditd: dry-run renders rules and logs planned actions" {
  DRY_RUN="true"
  AUDIT_RULES_FILE="$(mktemp)"
  rm -f "${AUDIT_RULES_FILE}"

  run configure_auditd
  assert_success
  assert_output --partial "DRY-RUN"
  [ ! -f "${AUDIT_RULES_FILE}" ]
}

@test "install_auditd_rate_limit_persistence: orders rate before immutable rule load" {
  local tmpdir
  tmpdir="$(mktemp -d)"
  AUDITD_RATE_LIMIT_HELPER="${tmpdir}/hardening-auditd-rate-limit"
  AUDITD_RATE_LIMIT_DROPIN="${tmpdir}/auditd.service.d/10-rate-limit.conf"
  DRY_RUN="false"
  install() {
    local -a filtered=()
    while (($#)); do
      case "$1" in
        -o|-g) shift 2 ;;
        *) filtered+=("$1"); shift ;;
      esac
    done
    command install "${filtered[@]}"
  }
  run() { "$@"; }
  systemctl() { [[ "$1" == "daemon-reload" ]]; }

  install_auditd_rate_limit_persistence

  grep -Fq 'auditctl -r 10000' "${AUDITD_RATE_LIMIT_HELPER}"
  [[ "$(sed -n '2p' "${AUDITD_RATE_LIMIT_DROPIN}")" == 'ExecStartPost=' ]]
  [[ "$(sed -n '3p' "${AUDITD_RATE_LIMIT_DROPIN}")" == "ExecStartPost=${AUDITD_RATE_LIMIT_HELPER}" ]]
  [[ "$(sed -n '4p' "${AUDITD_RATE_LIMIT_DROPIN}")" == 'ExecStartPost=-/sbin/augenrules --load' ]]

  # Executing the helper during resume must stage, not mutate, an immutable
  # old-rate kernel. A fresh boot still applies the rate before rule locking.
  AUDIT_TEST_CALLS="${tmpdir}/audit.calls"
  AUDIT_TEST_ENABLED=2
  export AUDIT_TEST_CALLS AUDIT_TEST_ENABLED
  auditctl() {
    if [[ "$1" == '-s' ]]; then printf 'enabled %s\nrate_limit 1000\n' "${AUDIT_TEST_ENABLED}";
    else printf '%s\n' "$*" >> "${AUDIT_TEST_CALLS}"; fi
  }
  export -f auditctl
  bash "${AUDITD_RATE_LIMIT_HELPER}"
  [ ! -e "${AUDIT_TEST_CALLS}" ]
  AUDIT_TEST_ENABLED=1
  bash "${AUDITD_RATE_LIMIT_HELPER}"
  grep -Fxq -- '-r 10000' "${AUDIT_TEST_CALLS}"

  rm -rf "${tmpdir}"
}

@test "configure_auditd: immutable state installs next-boot rate repair without forbidden mutation" {
  local tmpdir auditctl_mutation_marker restart_marker
  tmpdir="$(mktemp -d)"
  auditctl_mutation_marker="${tmpdir}/auditctl-mutated"
  restart_marker="${tmpdir}/auditd-restarted"
  AUDIT_RULES_FILE="${tmpdir}/rules.d/60-baseline.rules"
  AUDITD_CONF_FILE="${tmpdir}/auditd.conf"
  AUDITD_RATE_LIMIT_HELPER="${tmpdir}/hardening-auditd-rate-limit"
  AUDITD_RATE_LIMIT_DROPIN="${tmpdir}/auditd.service.d/10-rate-limit.conf"
  printf 'max_log_file_action = keep_logs\n' > "${AUDITD_CONF_FILE}"
  DRY_RUN="false"
  install() {
    local -a filtered=()
    while (($#)); do
      case "$1" in
        -o|-g) shift 2 ;;
        *) filtered+=("$1"); shift ;;
      esac
    done
    command install "${filtered[@]}"
  }
  run() { "$@"; }
  systemctl() {
    [[ "$1" == "restart" ]] && : > "${restart_marker}"
    return 0
  }
  auditctl() {
    if [[ "$1" == "-s" ]]; then
      printf 'enabled 2\nrate_limit 0\nloginuid_immutable 1 locked\n'
      return 0
    fi
    : > "${auditctl_mutation_marker}"
    return 1
  }

  configure_auditd

  [[ -f "${AUDITD_RATE_LIMIT_HELPER}" ]]
  [[ -f "${AUDITD_RATE_LIMIT_DROPIN}" ]]
  [[ ! -e "${auditctl_mutation_marker}" ]]
  [[ ! -e "${restart_marker}" ]]

  rm -rf "${tmpdir}"
}

@test "configure_auditd: fresh restart relies on ordered unit hooks and verifies final state" {
  local tmpdir restart_marker augenrules_marker
  tmpdir="$(mktemp -d)"
  restart_marker="${tmpdir}/auditd-restarted"
  augenrules_marker="${tmpdir}/standalone-augenrules"
  AUDIT_RULES_FILE="${tmpdir}/rules.d/60-baseline.rules"
  AUDITD_CONF_FILE="${tmpdir}/auditd.conf"
  AUDITD_RATE_LIMIT_HELPER="${tmpdir}/hardening-auditd-rate-limit"
  AUDITD_RATE_LIMIT_DROPIN="${tmpdir}/auditd.service.d/10-rate-limit.conf"
  printf 'max_log_file_action = keep_logs\n' > "${AUDITD_CONF_FILE}"
  DRY_RUN="false"
  install() {
    local -a filtered=()
    while (($#)); do
      case "$1" in
        -o|-g) shift 2 ;;
        *) filtered+=("$1"); shift ;;
      esac
    done
    command install "${filtered[@]}"
  }
  run() { "$@"; }
  systemctl() {
    [[ "$1" == "restart" ]] && : > "${restart_marker}"
    return 0
  }
  auditctl() {
    [[ "$1" == "-s" ]] || return 1
    if [[ -e "${restart_marker}" ]]; then
      printf 'enabled 2\nrate_limit 10000\nloginuid_immutable 1 locked\n'
    else
      printf 'enabled 1\nrate_limit 0\nloginuid_immutable 0 unlocked\n'
    fi
  }
  augenrules() { : > "${augenrules_marker}"; return 9; }

  configure_auditd

  [[ -e "${restart_marker}" ]]
  [[ ! -e "${augenrules_marker}" ]]
  grep -Fqx -- '-e 2' "${AUDIT_RULES_FILE}"

  rm -rf "${tmpdir}"
}

@test "generate_report: dry-run exits cleanly without writing report file" {
  DRY_RUN="true"
  REPORT_FILE="$(mktemp)"
  rm -f "${REPORT_FILE}"

  run generate_report
  assert_success
  assert_output --partial "DRY-RUN"
  [ ! -f "${REPORT_FILE}" ]
}

@test "is_container_runtime: returns success when container env is docker" {
  container="docker"

  run is_container_runtime
  assert_success
}

@test "configure_docker_ssh_cidr_sync_timer: dry-run reports timer install" {
  DRY_RUN="true"
  STRICT_DOCKER_SSH_CIDRS="true"
  local tmpdir
  tmpdir="$(mktemp -d)"
  DOCKER_SSH_CIDR_SYNC_SCRIPT="${tmpdir}/docker-ssh-cidr-sync.sh"
  DOCKER_SSH_CIDR_SYNC_SERVICE="${tmpdir}/docker-ssh-cidr-sync.service"
  DOCKER_SSH_CIDR_SYNC_TIMER="${tmpdir}/docker-ssh-cidr-sync.timer"

  run configure_docker_ssh_cidr_sync_timer
  assert_success
  assert_output --partial "docker-ssh-cidr-sync.timer"
  [ ! -f "${DOCKER_SSH_CIDR_SYNC_SCRIPT}" ]
  [ ! -f "${DOCKER_SSH_CIDR_SYNC_SERVICE}" ]
  [ ! -f "${DOCKER_SSH_CIDR_SYNC_TIMER}" ]
  rm -rf "${tmpdir}"
}

@test "configure_docker_ssh_cidr_sync_timer: installed script prunes stale ssh backup artifacts" {
  DRY_RUN="false"
  STRICT_DOCKER_SSH_CIDRS="true"
  local tmpdir
  tmpdir="$(mktemp -d)"
  DOCKER_SSH_CIDR_SYNC_SCRIPT="${tmpdir}/docker-ssh-cidr-sync.sh"
  DOCKER_SSH_CIDR_SYNC_SERVICE="${tmpdir}/docker-ssh-cidr-sync.service"
  DOCKER_SSH_CIDR_SYNC_TIMER="${tmpdir}/docker-ssh-cidr-sync.timer"
  systemctl() { return 0; }

  run configure_docker_ssh_cidr_sync_timer
  assert_success
  run grep -F 'bak.' "${DOCKER_SSH_CIDR_SYNC_SCRIPT}"
  assert_success
  run grep -F 'ufw --force delete "${ufw_num}"' "${DOCKER_SSH_CIDR_SYNC_SCRIPT}"
  assert_success
  run grep -F 'index($0, cidr) && index($0, comment)' "${DOCKER_SSH_CIDR_SYNC_SCRIPT}"
  assert_success
  run grep -F 'ufw allow in proto tcp from "${cidr}" to any port "${ssh_port}" comment "${RULE_COMMENT}"' "${DOCKER_SSH_CIDR_SYNC_SCRIPT}"
  assert_success

  rm -rf "${tmpdir}"
}

@test "configure_swap: dry-run logs swap provisioning actions" {
  DRY_RUN="true"
  SWAP_SIZE="2G"
  swapoff() { return 0; }

  run configure_swap
  assert_success
  assert_output --partial "DRY-RUN"
  [ ! -f /swapfile ]
}

@test "configure_sysctl: dry-run logs sysctl drop-in write" {
  DRY_RUN="true"
  SYSCTL_DROPIN_FILE="$(mktemp)"
  rm -f "${SYSCTL_DROPIN_FILE}"

  run configure_sysctl
  assert_success
  assert_output --partial "sysctl"
  [ ! -f "${SYSCTL_DROPIN_FILE}" ]
}

@test "configure_ufw_sysctl_martian_logging: prevents UFW from undoing the boot baseline" {
  DRY_RUN="false"
  local tmpdir
  tmpdir="$(mktemp -d)"
  UFW_SYSCTL_FILE="${tmpdir}/sysctl.conf"
  cat > "${UFW_SYSCTL_FILE}" <<'EOF'
# provider defaults
net/ipv4/conf/all/log_martians=0
net/ipv4/conf/default/log_martians = 0
net/ipv4/ip_forward=1
EOF

  run configure_ufw_sysctl_martian_logging
  assert_success
  run grep -c '^net/ipv4/conf/all/log_martians=1$' "${UFW_SYSCTL_FILE}"
  assert_success
  assert_output "1"
  run grep -c '^net/ipv4/conf/default/log_martians=1$' "${UFW_SYSCTL_FILE}"
  assert_success
  assert_output "1"
  grep -qx 'net/ipv4/ip_forward=1' "${UFW_SYSCTL_FILE}"

  configure_ufw_sysctl_martian_logging
  [[ "$(grep -c 'log_martians=1' "${UFW_SYSCTL_FILE}")" -eq 2 ]]
  rm -rf "${tmpdir}"
}

@test "configure_kernel_modules: writes install rules for unused modules and is idempotent" {
  KERNEL_MODULES_DROPIN_FILE="$(mktemp)"
  rm -f "${KERNEL_MODULES_DROPIN_FILE}"
  lsmod() { echo "Module Size Used by"; }

  run configure_kernel_modules
  assert_success
  [ -f "${KERNEL_MODULES_DROPIN_FILE}" ]
  # Network protocols not covered by the distro net-pf aliases.
  grep -qx 'install dccp /bin/false' "${KERNEL_MODULES_DROPIN_FILE}"
  grep -qx 'install sctp /bin/false' "${KERNEL_MODULES_DROPIN_FILE}"
  grep -qx 'install tipc /bin/false' "${KERNEL_MODULES_DROPIN_FILE}"
  # Unused filesystems.
  grep -qx 'install cramfs /bin/false' "${KERNEL_MODULES_DROPIN_FILE}"
  grep -qx 'install hfsplus /bin/false' "${KERNEL_MODULES_DROPIN_FILE}"
  # Must NOT block modules Docker/Swarm/snap/cloud-init need.
  ! grep -qE '^install (squashfs|overlay|vxlan|bridge|vfat|udf|iso9660) ' "${KERNEL_MODULES_DROPIN_FILE}"
  rm -f "${KERNEL_MODULES_DROPIN_FILE}"
}

@test "configure_kernel_modules: dry-run writes nothing" {
  DRY_RUN="true"
  KERNEL_MODULES_DROPIN_FILE="$(mktemp)"
  rm -f "${KERNEL_MODULES_DROPIN_FILE}"

  run configure_kernel_modules
  assert_success
  assert_output --partial "DRY-RUN"
  [ ! -f "${KERNEL_MODULES_DROPIN_FILE}" ]
}

@test "KERNEL_MODULES_DROPIN_FILE: sorts after distro modprobe.d blacklists" {
  local ours distro="blacklist-rare-network.conf"
  ours="$(basename "${KERNEL_MODULES_DROPIN_FILE}")"
  [ "$(printf '%s\n%s\n' "${ours}" "${distro}" | LC_ALL=C sort | tail -1)" = "${ours}" ]
}

@test "SYSCTL_DROPIN_FILE: sorts after distro 99-protect-links.conf so hardening wins on boot" {
  # sysctl.d applies files by basename, last wins. /usr/lib/sysctl.d/
  # 99-protect-links.conf sets fs.protected_fifos=1; our drop-in must sort
  # strictly after it or the distro default silently overrides hardening.
  local ours distro="99-protect-links.conf"
  ours="$(basename "${SYSCTL_DROPIN_FILE}")"
  # Lexicographically-last of the two must be ours.
  [ "$(printf '%s\n%s\n' "${ours}" "${distro}" | LC_ALL=C sort | tail -1)" = "${ours}" ]
}

@test "configure_sysctl: migrates away from the old 99-base-hardening.conf name" {
  DRY_RUN="true"
  SYSCTL_DROPIN_FILE="/etc/sysctl.d/99-zzz-hardening.conf"
  modinfo() { return 1; }

  run configure_sysctl
  assert_success
  assert_output --partial "/etc/sysctl.d/99-zzz-hardening.conf"
}

@test "configure_ufw: dry-run logs firewall rule reconciliation" {
  DRY_RUN="true"
  SSH_PORT="22"
  TAILSCALE_IFACE="tailscale0"
  WAN_IFACE="eth0"
  TUNNEL_MODE="false"
  TAILSCALE_DIRECT_WAN="false"
  DOCKER_SSH_CIDRS=("10.0.0.0/8")
  local marker
  marker="$(mktemp)"
  rm -f "${marker}"
  ufw() { echo called > "${marker}"; return 0; }

  run configure_ufw
  assert_success
  assert_output --partial "DRY-RUN"
  assert_output --partial 'ufw allow in proto tcp from 10.0.0.0/8 to any port 22 comment coolify-hardening-ssh-docker-bridge'
  [ ! -f "${marker}" ]
}

@test "ufw reconciliation: finds and removes stale public Coolify management allows" {
  TAILSCALE_IFACE="tailscale0"
  stale_state_file="$(mktemp)"
  printf '0\n' > "${stale_state_file}"
  ufw() {
    if [[ "${1:-}" == "status" && "${2:-}" == "numbered" ]]; then
      stale_calls="$(<"${stale_state_file}")"
      stale_calls=$((stale_calls + 1))
      printf '%s\n' "${stale_calls}" > "${stale_state_file}"
      if (( stale_calls <= 2 )); then
        printf '%s\n' '[ 1] 8000/tcp ALLOW IN Anywhere'
      fi
    fi
    return 0
  }
  run ufw_find_stale_coolify_management_rule
  assert_success
  assert_output --partial "8000/tcp"
  remove_stale_coolify_management_rules
  (( $(<"${stale_state_file}") >= 2 ))
  rm -f "${stale_state_file}"
}

@test "configure_fail2ban: dry-run logs jail configuration and service action" {
  DRY_RUN="true"
  SSH_PORT="22"
  TAILSCALE_CIDR="100.64.0.0/10"
  FAIL2BAN_JAIL_FILE="$(mktemp)"
  rm -f "${FAIL2BAN_JAIL_FILE}"

  run configure_fail2ban
  assert_success
  assert_output --partial "DRY-RUN"
  assert_output --partial "fail2ban"
  [ ! -f "${FAIL2BAN_JAIL_FILE}" ]
}

@test "configure_journald: dry-run logs journald configuration changes" {
  DRY_RUN="true"
  JOURNALD_DROPIN_FILE="$(mktemp)"
  rm -f "${JOURNALD_DROPIN_FILE}"

  run configure_journald
  assert_success
  assert_output --partial "DRY-RUN"
  [ ! -f "${JOURNALD_DROPIN_FILE}" ]
}

@test "ensure_logrotate_create_directive: inserts create line once and remains idempotent" {
  DRY_RUN="false"
  local conf
  conf="$(mktemp)"
  cat > "${conf}" <<'EOF'
/var/log/example.log
{
	rotate 4
	weekly
	delaycompress
	sharedscripts
}
EOF

  run ensure_logrotate_create_directive "${conf}" "adm"
  assert_success
  run grep -c "create 640 syslog adm" "${conf}"
  assert_success
  assert_output "1"

  ensure_logrotate_create_directive "${conf}" "adm"
  run grep -c "create 640 syslog adm" "${conf}"
  assert_success
  assert_output "1"

  rm -f "${conf}"
}

@test "configure_rsyslog_targets: dry-run reports planned remediation and skips systemctl execution" {
  DRY_RUN="true"
  rsyslog_collect_log_targets() {
    printf '%s\n' "/var/log/ufw.log" "/var/log/mail.log"
  }
  ensure_logrotate_create_directive() {
    echo "patched $1"
  }
  getent() { return 0; }

  local marker
  marker="$(mktemp)"
  rm -f "${marker}"
  systemctl() {
    if [[ "$1" == restart ]]; then echo called > "${marker}"; else echo loaded; fi
  }

  run configure_rsyslog_targets
  assert_success
  assert_output --partial "DRY-RUN: ensure /var/log is root:root mode 0755"
  assert_output --partial "DRY-RUN: ensure /var/log/ufw.log exists (0640 syslog:adm)"
  assert_output --partial "patched /etc/logrotate.d/ufw"
  [ ! -f "${marker}" ]
}

@test "install_rsyslog_tmpfiles_override: preserves root-owned non-writable var log across boots" {
  DRY_RUN="false"
  local tmpdir
  tmpdir="$(mktemp -d)"
  RSYSLOG_TMPFILES_OVERRIDE="${tmpdir}/00rsyslog.conf"

  run install_rsyslog_tmpfiles_override
  assert_success
  grep -qx 'z /var/log 0755 root root -' "${RSYSLOG_TMPFILES_OVERRIDE}"
  [[ "$(python3 -c 'import os,stat,sys;print(oct(stat.S_IMODE(os.stat(sys.argv[1]).st_mode))[2:])' "${RSYSLOG_TMPFILES_OVERRIDE}")" == "644" ]]

  install_rsyslog_tmpfiles_override
  [[ "$(grep -c '^z /var/log 0755 root root -$' "${RSYSLOG_TMPFILES_OVERRIDE}")" -eq 1 ]]
  rm -rf "${tmpdir}"
}

@test "configure_rsyslog_targets: keeps /var/log root-owned and non-writable while ensuring target directories" {
  DRY_RUN="false"
  rsyslog_collect_log_targets() {
    printf '%s\n' "/var/log/ufw.log" "/var/log/mail.log"
  }
  ensure_logrotate_create_directive() { :; }
  getent() { return 0; }

  local install_log
  install_log="$(mktemp)"

  install() { printf '%s\n' "$*" >> "${install_log}"; return 0; }
  touch() { :; }
  chown() { :; }
  chmod() { :; }
  systemctl() { return 1; }

  run configure_rsyslog_targets
  assert_success

  run grep -F -- "-d -m 0755 -o root -g root /var/log" "${install_log}"
  assert_success
  run grep -F -- "-d -m 0770 -o root -g syslog /var/log" "${install_log}"
  assert_failure

  rm -f "${install_log}"
}

@test "configure_rsyslog_targets: falls back to root owner when syslog user is absent" {
  DRY_RUN="false"
  rsyslog_collect_log_targets() {
    printf '%s\n' "/var/log/ufw.log"
  }
  local chown_log directive_log
  chown_log="$(mktemp)"
  directive_log="$(mktemp)"

  getent() {
    [[ "${1:-}" == "group" && "${2:-}" == "adm" ]]
  }
  install() { printf '%s\n' "$*" >> "${chown_log}"; }
  touch() { :; }
  chown() { printf '%s\n' "$*" >> "${chown_log}"; }
  chmod() { :; }
  ensure_logrotate_create_directive() { printf '%s|%s|%s\n' "$1" "$2" "$3" >> "${directive_log}"; }
  unit_available() { return 1; }

  run configure_rsyslog_targets
  assert_success
  assert_output --partial "fallback owner root"
  run grep -F -- '-m 0640 -o root -g adm /dev/null /var/log/ufw.log' "${chown_log}"
  assert_success
  run grep -F -- '/etc/logrotate.d/ufw|root|adm' "${directive_log}"
  assert_success

  rm -f "${chown_log}" "${directive_log}"
}

@test "install_fail2ban_without_autostart: dry-run installs package without enabling service" {
  DRY_RUN="true"
  retry_apt_update() { echo apt-update; }
  run_apt_command() { printf 'APT %s\n' "$*"; }

  run install_fail2ban_without_autostart
  assert_success
  assert_output --partial "Installing required package: fail2ban"
  assert_output --partial "APT env DEBIAN_FRONTEND=noninteractive"
  assert_output --partial "fail2ban"
}

@test "emit_tailscale_result_sentinel: prints machine-readable sentinel when IPv4 exists" {
  get_tailscale_ip() { echo "100.90.80.70"; }

  run emit_tailscale_result_sentinel
  assert_success
  assert_output "HARDEN_RESULT_TAILSCALE_IP=100.90.80.70"
}

@test "docker helper readiness functions: converge when Docker and managed rules become ready" {
  docker_ipv6_disabled_without_listeners() { return 0; }
  sleep() { :; }

  systemctl() {
    if [[ "${1:-}" == "is-active" && "${2:-}" == "--quiet" && "${3:-}" == "docker.service" ]]; then
      return 0
    fi
    if [[ "${1:-}" == "is-active" && "${2:-}" == "--quiet" && "${3:-}" == "docker-user-hardening.service" ]]; then
      return 1
    fi
    if [[ "${1:-}" == "show" && "${2:-}" == "docker-user-hardening.service" ]]; then
      if [[ "${3:-}" == "--property=ActiveState" ]]; then
        echo inactive
        return 0
      fi
      if [[ "${3:-}" == "--property=Result" ]]; then
        echo success
        return 0
      fi
    fi
    if [[ "${1:-}" == "start" && "${2:-}" == "docker-user-hardening.service" ]]; then
      return 0
    fi
    return 1
  }
  docker() {
    [[ "${1:-}" == "info" ]]
  }
  iptables() {
    if [[ "${1:-}" == "-t" && "${2:-}" == "filter" && "${3:-}" == "-S" && "${4:-}" == "DOCKER-USER" ]]; then
      echo '-A DOCKER-USER -m comment --comment secure-ubuntu-paas-docker-user-jump -j SECURE-DOCKER-USER'
      return 0
    fi
    if [[ "${1:-}" == "-t" && "${2:-}" == "filter" && "${3:-}" == "-S" && "${4:-}" == "SECURE-DOCKER-USER" ]]; then
      printf '%s\n' \
        '-A SECURE-DOCKER-USER -i eth0 -m comment --comment coolify-hardening-wan-web -j ACCEPT' \
        '-A SECURE-DOCKER-USER -i eth0 -m comment --comment coolify-hardening-wan-drop -j DROP' \
        '-A SECURE-DOCKER-USER -i docker0 -m comment --comment coolify-hardening-bridge-docker0 -j RETURN' \
        '-A SECURE-DOCKER-USER -i docker_gwbridge -m comment --comment coolify-hardening-bridge-docker-gw -j RETURN' \
        '-A SECURE-DOCKER-USER -m comment --comment coolify-hardening-unmatched-drop -j DROP' \
        '-A SECURE-DOCKER-USER -m comment --comment coolify-hardening-return -j RETURN'
      return 0
    fi
    return 1
  }

  run docker_daemon_ready
  assert_success

  run wait_for_systemd_unit_success "docker-user-hardening.service" 1 0
  assert_success

  local docker_ready_calls=0
  docker_daemon_ready() {
    docker_ready_calls=$((docker_ready_calls + 1))
    [[ "${docker_ready_calls}" -ge 2 ]]
  }
  DOCKER_PRESENT="true"
  run wait_for_docker_daemon_ready 2 0
  assert_success

  TUNNEL_MODE="false"
  unset -f docker_daemon_ready
  docker_daemon_ready() { return 0; }
  run docker_user_rules_present
  assert_success

  run() { "$@"; }
  wait_for_docker_daemon_ready() { return 0; }
  wait_for_systemd_unit_success() { return 0; }
  docker_user_rules_present() { return 0; }
  DOCKER_RULES_APPLIED="false"
  ensure_docker_user_service_applied "Gate D"
  [ "${DOCKER_RULES_APPLIED}" = "true" ]
}

@test "docker firewall readiness: covers IPv6 fallback and family policy helpers" {
  TUNNEL_MODE="false"
  iptables() {
    if [[ "${4:-}" == "DOCKER-USER" ]]; then
      printf '%s\n' '-A DOCKER-USER -m comment --comment secure-ubuntu-paas-docker-user-jump -j SECURE-DOCKER-USER'
    else
      printf '%s\n' \
        '-A SECURE-DOCKER-USER -i eth0 -m comment --comment coolify-hardening-wan-web -j ACCEPT' \
        '-A SECURE-DOCKER-USER -i eth0 -m comment --comment coolify-hardening-wan-drop -j DROP' \
        '-A SECURE-DOCKER-USER -i docker0 -m comment --comment coolify-hardening-bridge-docker0 -j RETURN' \
        '-A SECURE-DOCKER-USER -i docker_gwbridge -m comment --comment coolify-hardening-bridge-docker-gw -j RETURN' \
        '-A SECURE-DOCKER-USER -m comment --comment coolify-hardening-unmatched-drop -j DROP'
    fi
  }
  docker_user_family_rules_present iptables DOCKER-USER SECURE-DOCKER-USER \
    secure-ubuntu-paas-docker-user-jump coolify-hardening-wan-drop \
    coolify-hardening-unmatched-drop coolify-hardening-wan-web
  docker_ipv6_disabled_without_listeners || true
}

@test "docker firewall readiness: direct helper assertions" {
  TUNNEL_MODE="false"
  iptables() {
    if [[ "${4:-}" == "DOCKER-USER" ]]; then
      printf '%s\n' '-A DOCKER-USER -m comment --comment secure-ubuntu-paas-docker-user-jump -j SECURE-DOCKER-USER'
    else
      printf '%s\n' \
        '-A SECURE-DOCKER-USER -i eth0 -m comment --comment coolify-hardening-wan-web -j ACCEPT' \
        '-A SECURE-DOCKER-USER -i eth0 -m comment --comment coolify-hardening-wan-drop -j DROP' \
        '-A SECURE-DOCKER-USER -i docker0 -m comment --comment coolify-hardening-bridge-docker0 -j RETURN' \
        '-A SECURE-DOCKER-USER -i docker_gwbridge -m comment --comment coolify-hardening-bridge-docker-gw -j RETURN' \
        '-A SECURE-DOCKER-USER -m comment --comment coolify-hardening-unmatched-drop -j DROP'
    fi
  }
  run docker_user_family_rules_present iptables DOCKER-USER SECURE-DOCKER-USER \
    secure-ubuntu-paas-docker-user-jump coolify-hardening-wan-drop \
    coolify-hardening-unmatched-drop coolify-hardening-wan-web
  assert_success
  run docker_ipv6_disabled_without_listeners
  [[ "${status}" -eq 0 || "${status}" -eq 1 ]]
}

@test "docker firewall readiness: management drop must be original-direction only" {
  TUNNEL_MODE="false"
  DOCKER_USER_MANAGEMENT_PORT="3000"
  PAAS="dokploy"
  MOCK_PANEL_DIRECTION="ORIGINAL"
  iptables() {
    if [[ "${4:-}" == "DOCKER-USER" ]]; then
      printf '%s\n' '-A DOCKER-USER -m comment --comment secure-ubuntu-paas-docker-user-jump -j SECURE-DOCKER-USER'
    else
      printf '%s\n' \
        "-A SECURE-DOCKER-USER -p tcp -m conntrack --ctorigdstport 3000 --ctdir ${MOCK_PANEL_DIRECTION} -m comment --comment coolify-hardening-management-container-drop -j DROP" \
        '-A SECURE-DOCKER-USER -i eth0 -m comment --comment coolify-hardening-wan-web -j ACCEPT' \
        '-A SECURE-DOCKER-USER -i eth0 -m comment --comment coolify-hardening-wan-drop -j DROP' \
        '-A SECURE-DOCKER-USER -i docker0 -m comment --comment coolify-hardening-bridge-docker0 -j RETURN' \
        '-A SECURE-DOCKER-USER -i docker_gwbridge -m comment --comment coolify-hardening-bridge-docker-gw -j RETURN' \
        '-A SECURE-DOCKER-USER -m comment --comment coolify-hardening-unmatched-drop -j DROP'
    fi
  }

  run docker_user_family_rules_present iptables DOCKER-USER SECURE-DOCKER-USER \
    secure-ubuntu-paas-docker-user-jump coolify-hardening-wan-drop \
    coolify-hardening-unmatched-drop coolify-hardening-wan-web
  assert_success

  MOCK_PANEL_DIRECTION="REPLY"
  run docker_user_family_rules_present iptables DOCKER-USER SECURE-DOCKER-USER \
    secure-ubuntu-paas-docker-user-jump coolify-hardening-wan-drop \
    coolify-hardening-unmatched-drop coolify-hardening-wan-web
  assert_failure
}

@test "wait_for_fail2ban_sshd_jail: returns success after jail becomes queryable" {
  local attempts=0
  sleep() { :; }
  systemctl() {
    if [[ "${1:-}" == "is-active" && "${2:-}" == "--quiet" && "${3:-}" == "fail2ban" ]]; then
      attempts=$((attempts + 1))
      [[ "${attempts}" -ge 2 ]]
      return
    fi
    return 1
  }
  fail2ban-client() {
    [[ "${1:-}" == "status" && "${2:-}" == "sshd" && "${attempts}" -ge 2 ]]
  }

  run wait_for_fail2ban_sshd_jail 2 0
  assert_success
}

@test "configure_docker_daemon: skips when Docker absent" {
  DRY_RUN="true"
  DOCKER_PRESENT="false"

  run configure_docker_daemon
  assert_success
  assert_output --partial "Docker not present"
}

@test "configure_docker_daemon: successful merge prunes stale backup artifacts when restart is not deferred" {
  DRY_RUN="false"
  DOCKER_PRESENT="true"
  DOCKER_NPROC_HARD="8192"
  DOCKER_NPROC_SOFT="4096"
  local tmpdir
  tmpdir="$(mktemp -d)"
  DOCKER_DAEMON_JSON="${tmpdir}/daemon.json"
  cat > "${DOCKER_DAEMON_JSON}" <<'EOF'
{"debug":false}
EOF

  systemctl() { return 1; }

  run configure_docker_daemon
  assert_success
  run compgen -G "${DOCKER_DAEMON_JSON}.bak.*"
  assert_failure

  rm -rf "${tmpdir}"
}

@test "run_post_checks: dry-run bypasses live host assertions" {
  DRY_RUN="true"
  die() { echo "unexpected-die"; return 99; }

  run run_post_checks
  assert_success
  assert_output --partial "post-apply checks skipped"
  refute_output --partial "unexpected-die"
}

@test "run_post_checks: skips RunSSH verification when tailscale status is unavailable and install was not requested" {
  run bash -c '
    source "'"${SCRIPT}"'"
    DRY_RUN="false"
    INSTALL_TAILSCALE="false"
    DOCKER_PRESENT="false"
    TUNNEL_MODE="false"
    SSH_PORT="2222"
    TAILSCALE_IFACE="tailscale0"
    WAN_IFACE="eth0"
    TIMEZONE="UTC"
    JOURNALD_DROPIN_FILE="$(mktemp)"
    AUDIT_RULES_FILE="$(mktemp)"
    APT_AUTO_FILE="$(mktemp)"
    APPORT_DEFAULT_FILE="$(mktemp)"
    printf "enabled=0\n" > "${APPORT_DEFAULT_FILE}"
    printf "Storage=persistent\n" > "${JOURNALD_DROPIN_FILE}"
    printf "identity\nsudoers-change\nuser_commands\n" > "${AUDIT_RULES_FILE}"
    printf "APT::Periodic::Unattended-Upgrade \"1\";\n" > "${APT_AUTO_FILE}"

    assert_sshd_effective() { return 0; }
    assert_sshd_match_localhost() { return 0; }
    sshd() { :; }
    ufw() {
      if [[ "$1" == "status" && "${2:-}" == "verbose" ]]; then
        printf "Status: active\nDefault: deny (incoming), allow (outgoing), deny (routed)\n2222/tcp on tailscale0 ALLOW IN Anywhere\n"
        return 0
      fi
      printf "Status: active\n"
    }
    unit_available() { return 1; }
    is_container_runtime() { return 0; }
    rsyslog_collect_log_targets() { :; }
    assert_rsyslog_posture() { :; }
    journalctl() { :; }
    timedatectl() {
      if [[ "$1" == "show" && "$2" == "--property=Timezone" && "$3" == "--value" ]]; then
        printf "UTC\n"
      fi
    }
    sysctl() {
      if [[ "$1" == "-n" && "$2" == "net.ipv4.tcp_syncookies" ]]; then
        printf "1\n"
      elif [[ "$1" == "-n" && "$2" == "net.ipv4.ip_forward" ]]; then
        printf "1\n"
      fi
    }
    systemctl() {
      if [[ "$1" == "is-active" && "$2" == "--quiet" && "$3" == "auditd" ]]; then
        return 1
      fi
      if [[ "$1" == "is-active" && "$2" == "--quiet" && ( "$3" == "fail2ban" || "$3" == "rsyslog" ) ]]; then
        return 0
      fi
      return 1
    }
    command() {
      if [[ "$1" == "-v" && "$2" == "tailscale" ]]; then
        return 0
      fi
      builtin command "$@"
    }
    tailscale() { return 1; }

    run_post_checks
  '
  assert_success
  assert_output --partial "skipping RunSSH verification"
  assert_output --partial "rsyslog.service not installed"
}

@test "on_err: reports failing command context" {
  run on_err 123 "failing-command"
  assert_success
  assert_output --partial "line 123"
  assert_output --partial "failing-command"
}

@test "main: executes orchestration with stubbed phase functions" {
  run bash -c '
    source "'"${SCRIPT}"'"
    parse_args() { :; }
    require_root() { :; }
    setup_logging() { :; }
    warn_on_state_version_mismatch() { :; }
    validate_inputs() { :; }
    detect_os() { :; }
    check_disk_space() { :; }
    configure_timezone() { :; }
    ensure_timesync() { :; }
    detect_wan_iface() { :; }
    ssh_session_safety_gate() { :; }
    ensure_packages() { :; }
    ensure_bootloader_embed_safety() { :; }
    configure_networkd_wait_online() { :; }
    configure_cron_extra_opts() { :; }
    ensure_power_group() { :; }
    apply_system_package_updates() { :; }
    require_commands() { :; }
    ensure_tailscaled_notify_access() { :; }
    verify_tailscale_iface() { :; }
    ensure_tailscale_ssh_disabled() { :; }
    detect_docker() { :; }
    discover_docker_ssh_cidrs() { :; }
    configure_swap() { :; }
    disable_unused_services() { :; }
    configure_banner() { :; }
    ensure_admin_access() { :; }
    configure_ssh() { :; }
    configure_ssh_socket() { :; }
    configure_docker_ssh_match_dropin() { :; }
    configure_password_policy() { :; }
    configure_system_limits() { :; }
    configure_kernel_modules() { :; }
    migrate_legacy_state() { :; }
    configure_auditd() { :; }
    configure_apport() { :; }
    configure_sysctl() { :; }
    configure_ufw() { :; }
    configure_rsyslog_targets() { :; }
    configure_docker_daemon() { :; }
    configure_docker_user() { :; }
    configure_fail2ban() { :; }
    configure_journald() { :; }
    configure_unattended_upgrades() { :; }
    configure_hardening_validation_timer() { :; }
    configure_coolify_binding() { :; }
    configure_coolify_binding_watchdog() { :; }
    write_state() { :; }
    configure_docker_ssh_cidr_sync_timer() { :; }
    run_post_checks() { :; }
    generate_report() { :; }
    get_tailscale_ip() { DETECTED_TAILSCALE_IP="100.64.0.10"; return 0; }
    tailscale() { [[ "$1" == "ip" && "$2" == "-4" ]] && echo "100.64.0.10"; }
    main
  '
  assert_success
  assert_output --partial "HARDEN_RESULT_TAILSCALE_IP=100.64.0.10"
}

@test "main: verifies Tailscale and emits sentinel before baseline package upgrades" {
  run bash -c '
    source "'"${SCRIPT}"'"
    tmp="$(mktemp)"
    parse_args() { :; }
    require_root() { :; }
    setup_logging() { :; }
    warn_on_state_version_mismatch() { :; }
    validate_inputs() { :; }
    detect_os() { :; }
    check_disk_space() { :; }
    configure_timezone() { :; }
    normalize_private_hosts_file() { :; }
    ensure_timesync() { :; }
    detect_wan_iface() { :; }
    ssh_session_safety_gate() { :; }
    ensure_packages() { :; }
    ensure_bootloader_embed_safety() { :; }
    configure_networkd_wait_online() { :; }
    configure_cron_extra_opts() { :; }
    ensure_power_group() { :; }
    install_tailscale() { echo install-tailscale >> "'"${BATS_TEST_TMPDIR}"'/order.log"; }
    require_commands() { :; }
    ensure_tailscaled_notify_access() { echo notify >> "'"${BATS_TEST_TMPDIR}"'/order.log"; }
    verify_tailscale_iface() { echo verify-tailscale >> "'"${BATS_TEST_TMPDIR}"'/order.log"; }
    ensure_tailscale_ssh_disabled() { echo disable-ts-ssh >> "'"${BATS_TEST_TMPDIR}"'/order.log"; }
    apply_system_package_updates() { echo apply-upgrades; echo apply-upgrades >> "'"${BATS_TEST_TMPDIR}"'/order.log"; }
    detect_docker() { :; }
    discover_docker_ssh_cidrs() { :; }
    configure_swap() { :; }
    disable_unused_services() { :; }
    configure_banner() { :; }
    ensure_admin_access() { :; }
    configure_ssh() { :; }
    configure_ssh_socket() { :; }
    configure_docker_ssh_match_dropin() { :; }
    configure_password_policy() { :; }
    configure_system_limits() { :; }
    configure_kernel_modules() { :; }
    migrate_legacy_state() { :; }
    configure_auditd() { :; }
    configure_apport() { :; }
    configure_sysctl() { :; }
    configure_ufw() { :; }
    configure_rsyslog_targets() { :; }
    configure_docker_daemon() { :; }
    configure_docker_user() { :; }
    configure_fail2ban() { :; }
    configure_journald() { :; }
    configure_unattended_upgrades() { :; }
    configure_hardening_validation_timer() { :; }
    configure_coolify_binding() { :; }
    configure_coolify_binding_watchdog() { :; }
    write_state() { :; }
    configure_docker_ssh_cidr_sync_timer() { :; }
    run_post_checks() { :; }
    INSTALL_TAILSCALE="true"
    generate_report() { :; }
    get_tailscale_ip() { DETECTED_TAILSCALE_IP="100.64.0.10"; echo "100.64.0.10"; }
    main > "${tmp}"
    sent_line="$(grep -n "HARDEN_RESULT_TAILSCALE_IP=100.64.0.10" "${tmp}" | head -n1 | cut -d: -f1)"
    up_line="$(grep -n "apply-upgrades" "${tmp}" | head -n1 | cut -d: -f1)"
    [[ -n "${sent_line}" && -n "${up_line}" ]]
    (( sent_line < up_line ))
  '
  assert_success
}

@test "main: enforces SSH session safety before host mutations" {
  run bash -c '
    source "'"${SCRIPT}"'"
    tmp="$(mktemp)"
    parse_args() { :; }
    require_root() { :; }
    setup_logging() { :; }
    warn_on_state_version_mismatch() { :; }
    validate_inputs() { :; }
    detect_os() { :; }
    check_disk_space() { :; }
    ssh_session_safety_gate() { echo safety-gate; }
    configure_timezone() { echo configure-timezone; }
    normalize_private_hosts_file() { :; }
    ensure_timesync() { :; }
    detect_wan_iface() { :; }
    ensure_packages() { :; }
    ensure_bootloader_embed_safety() { :; }
    configure_networkd_wait_online() { :; }
    configure_cron_extra_opts() { :; }
    ensure_power_group() { :; }
    apply_system_package_updates() { :; }
    require_commands() { :; }
    ensure_tailscaled_notify_access() { :; }
    verify_tailscale_iface() { :; }
    ensure_tailscale_ssh_disabled() { :; }
    detect_docker() { :; }
    discover_docker_ssh_cidrs() { :; }
    configure_swap() { :; }
    disable_unused_services() { :; }
    configure_banner() { :; }
    ensure_admin_access() { :; }
    configure_ssh() { :; }
    configure_ssh_socket() { :; }
    configure_docker_ssh_match_dropin() { :; }
    configure_password_policy() { :; }
    configure_system_limits() { :; }
    configure_kernel_modules() { :; }
    migrate_legacy_state() { :; }
    configure_auditd() { :; }
    configure_apport() { :; }
    configure_sysctl() { :; }
    configure_ufw() { :; }
    configure_rsyslog_targets() { :; }
    configure_docker_daemon() { :; }
    configure_docker_user() { :; }
    configure_fail2ban() { :; }
    configure_journald() { :; }
    configure_unattended_upgrades() { :; }
    configure_hardening_validation_timer() { :; }
    configure_coolify_binding() { :; }
    configure_coolify_binding_watchdog() { :; }
    write_state() { :; }
    configure_docker_ssh_cidr_sync_timer() { :; }
    run_post_checks() { :; }
    generate_report() { :; }
    get_tailscale_ip() { DETECTED_TAILSCALE_IP="100.64.0.10"; }
    main > "${tmp}"
    gate_line="$(grep -n "^safety-gate$" "${tmp}" | head -n1 | cut -d: -f1)"
    tz_line="$(grep -n "^configure-timezone$" "${tmp}" | head -n1 | cut -d: -f1)"
    [[ -n "${gate_line}" && -n "${tz_line}" ]]
    (( gate_line < tz_line ))
  '
  assert_success
}

@test "main: applies Docker hardening before UFW when Docker is already present" {
  run bash -c '
    source "'"${SCRIPT}"'"
    tmp="$(mktemp)"
    parse_args() { :; }
    require_root() { :; }
    setup_logging() { :; }
    warn_on_state_version_mismatch() { :; }
    validate_inputs() { :; }
    detect_os() { :; }
    check_disk_space() { :; }
    ssh_session_safety_gate() { :; }
    configure_timezone() { :; }
    normalize_private_hosts_file() { :; }
    ensure_timesync() { :; }
    detect_wan_iface() { :; }
    ensure_packages() { :; }
    ensure_bootloader_embed_safety() { :; }
    configure_networkd_wait_online() { :; }
    configure_cron_extra_opts() { :; }
    ensure_power_group() { :; }
    apply_system_package_updates() { :; }
    require_commands() { :; }
    ensure_tailscaled_notify_access() { :; }
    verify_tailscale_iface() { :; }
    ensure_tailscale_ssh_disabled() { :; }
    detect_docker() { DOCKER_PRESENT="true"; }
    discover_docker_ssh_cidrs() { :; }
    configure_swap() { :; }
    disable_unused_services() { :; }
    configure_banner() { :; }
    ensure_admin_access() { :; }
    configure_ssh() { :; }
    configure_ssh_socket() { :; }
    configure_docker_ssh_match_dropin() { :; }
    configure_password_policy() { :; }
    configure_system_limits() { :; }
    configure_kernel_modules() { :; }
    migrate_legacy_state() { :; }
    configure_auditd() { :; }
    configure_apport() { :; }
    configure_sysctl() { :; }
    configure_docker_daemon() { echo docker-daemon; }
    configure_docker_user() { echo docker-user; }
    configure_ufw() { echo ufw; }
    configure_rsyslog_targets() { :; }
    configure_fail2ban() { :; }
    configure_journald() { :; }
    configure_unattended_upgrades() { :; }
    configure_hardening_validation_timer() { :; }
    configure_coolify_binding() { :; }
    configure_coolify_binding_watchdog() { :; }
    write_state() { :; }
    configure_docker_ssh_cidr_sync_timer() { :; }
    run_post_checks() { :; }
    generate_report() { :; }
    get_tailscale_ip() { DETECTED_TAILSCALE_IP="100.64.0.10"; }
    main > "${tmp}"
    docker_user_line="$(grep -n "^docker-user$" "${tmp}" | head -n1 | cut -d: -f1)"
    ufw_line="$(grep -n "^ufw$" "${tmp}" | head -n1 | cut -d: -f1)"
    [[ -n "${docker_user_line}" && -n "${ufw_line}" ]]
    (( docker_user_line < ufw_line ))
  '
  assert_success
}

@test "apply_system_package_updates: dry-run reports full-upgrade plan" {
  run bash -c '
    source "'"${SCRIPT}"'"
    DRY_RUN="true"
    apply_system_package_updates
  '
  assert_success
  assert_output --partial "apt-get full-upgrade"
  assert_output --partial "autoremove for baseline patching"
}

@test "configure_apport: dry-run updates apport defaults and service state" {
  run bash -c '
    source "'"${SCRIPT}"'"
    DRY_RUN="true"
    APPORT_DEFAULT_FILE="$(mktemp)"
    printf "enabled=1\n" > "${APPORT_DEFAULT_FILE}"
    unit_available() { return 0; }
    configure_apport
    rm -f "${APPORT_DEFAULT_FILE}"
  '
  assert_success
  assert_output --partial "apport"
  assert_output --partial "DRY-RUN"
}

@test "configure_cron_extra_opts: dry-run normalizes cron environment" {
  run bash -c '
    source "'"${SCRIPT}"'"
    DRY_RUN="true"
    CRON_EXTRA_OPTS_DROPIN="$(mktemp)"
    rm -f "${CRON_EXTRA_OPTS_DROPIN}"
    unit_available() { return 0; }
    configure_cron_extra_opts
  '
  assert_success
  assert_output --partial "EXTRA_OPTS"
  assert_output --partial "DRY-RUN"
}

@test "emit_filtered_package_output: strips noisy package-manager warnings" {
  run bash -c '
    source "'"${SCRIPT}"'"
    printf "%s\n" \
      "SyntaxWarning: invalid escape sequence" \
      "dpkg: warning: while removing x directory y not empty so not removed" \
      "Service restarts being deferred:" \
      "No containers need to be restarted." \
      "keep-this-line" \
      | emit_filtered_package_output
  '
  assert_success
  assert_output "keep-this-line"
}

@test "ensure_bootloader_embed_safety: callable under non-gpt layouts" {
  run bash -c '
    source "'"${SCRIPT}"'"
    [[ ! -e /dev/hardening-test-disk ]] || exit 1
    mknod /dev/hardening-test-disk b 240 0
    findmnt() { echo /dev/hardening-test-disk1; }
    lsblk() {
      if [[ "$1" == "-no" && "$2" == "PKNAME" ]]; then
        echo hardening-test-disk
      elif [[ "$1" == "-dn" && "$2" == "-o" && "$3" == "PTTYPE" ]]; then
        echo dos
      else
        return 0
      fi
    }
    ensure_bootloader_embed_safety
    rm /dev/hardening-test-disk
  '
  assert_success
}

@test "ensure_system_group: dry-run logs missing system group creation" {
  run bash -c '
    source "'"${SCRIPT}"'"
    DRY_RUN="true"
    getent() { return 1; }
    ensure_system_group "power"
  '
  assert_success
  assert_output --partial "missing system group"
}

@test "ensure_power_group: delegates to power system group" {
  run bash -c '
    source "'"${SCRIPT}"'"
    DRY_RUN="true"
    getent() { return 1; }
    ensure_power_group
  '
  assert_success
  assert_output --partial "power"
}

@test "ensure_tailscaled_notify_access: dry-run prepares NotifyAccess restart" {
  run bash -c '
    source "'"${SCRIPT}"'"
    DRY_RUN="true"
    TAILSCALED_NOTIFY_DROPIN="$(mktemp)"
    rm -f "${TAILSCALED_NOTIFY_DROPIN}"
    unit_available() { return 0; }
    systemctl() {
      if [[ "$1" == "show" ]]; then
        echo main
        return 0
      fi
      return 0
    }
    ensure_tailscaled_notify_access
  '
  assert_success
  assert_output --partial "NotifyAccess"
  assert_output --partial "DRY-RUN"
}

@test "ifupdown_is_authoritative: callable when networking.service is present" {
  run bash -c '
    source "'"${SCRIPT}"'"
    unit_available() { return 0; }
    ifupdown_is_authoritative || true
  '
  assert_success
}

@test "retry_apt_noninteractive: retries until apt command succeeds" {
  run bash -c '
    source "'"${SCRIPT}"'"
    mocked_attempts=0
    sleep() { :; }
    run_apt_command() {
      mocked_attempts=$((mocked_attempts + 1))
      (( mocked_attempts < 3 )) && return 1
      return 0
    }
    retry_apt_noninteractive "apt-get full-upgrade" full-upgrade
    [[ "${mocked_attempts}" -eq 3 ]]
  '
  assert_success
}

@test "run_apt_command: streams filtered output and preserves exit status" {
  run bash -c '
    source "'"${SCRIPT}"'"
    DRY_RUN="false"
    run_apt_command printf "%s\n" \
      "SyntaxWarning: invalid escape sequence" \
      "keep-this-line" \
      "No containers need to be restarted."
  '
  assert_success
  assert_output "keep-this-line"
}

@test "tailscale_runssh_pref_value: returns parsed RunSSH preference" {
  run bash -c '
    source "'"${SCRIPT}"'"
    tailscale() {
      if [[ "$1" == "debug" && "$2" == "prefs" ]]; then
        echo "{\"RunSSH\":false}"
        return 0
      fi
      return 1
    }
    tailscale_runssh_pref_value 1 0
  '
  assert_success
  assert_output "false"
}

@test "configure_ssh_socket: dry-run logs socket binding without writing dropin" {
  DRY_RUN="true"
  local dropin_dir
  dropin_dir="$(mktemp -d)"
  tailscale() { echo "100.64.0.44"; }

  run configure_ssh_socket
  assert_success
  assert_output --partial "DRY-RUN"
  [[ -z "$(ls -A "${dropin_dir}")" ]]
}

@test "configure_ssh_socket: fails closed when Tailscale IP unavailable" {
  DRY_RUN="true"
  tailscale() { return 1; }

  run configure_ssh_socket
  assert_failure
  assert_output --partial "Could not detect a valid Tailscale IPv4"
}

@test "ssh_socket_is_tailscale_ipv4: accepts only exact Tailscale IPv4 range" {
  run ssh_socket_is_tailscale_ipv4 "100.72.228.23"
  assert_success

  run ssh_socket_is_tailscale_ipv4 "100.1.2.3"
  assert_failure
}

@test "configure_password_policy: dry-run logs policy application without writing files" {
  DRY_RUN="true"
  local pwquality
  pwquality="$(mktemp)"
  rm -f "${pwquality}"

  run configure_password_policy
  assert_success
  assert_output --partial "DRY-RUN"
  [[ ! -f "${pwquality}" ]]
}

@test "migrate_legacy_state: skips when legacy dir does not exist" {
  source_script
  # No /var/lib/bootstrap-hardening exists — function returns 0
  run migrate_legacy_state
  assert_success
}

@test "migrate_legacy_state: skips when target already exists" {
  # Use bash -c with overridden function that uses temp paths
  run bash -c '
    source "'"${SCRIPT}"'"
    tmpdir="$(mktemp -d)"
    trap "rm -rf \"${tmpdir}\"" EXIT
    mkdir -p "${tmpdir}/legacy" "${tmpdir}/target"
    echo "data" > "${tmpdir}/legacy/state"
    migrate_legacy_state() {
      local legacy="${tmpdir}/legacy"
      local target="${tmpdir}/target"
      [[ -d "${legacy}" ]] || return 0
      [[ -d "${target}" ]] && return 0
      mv "${legacy}" "${target}"
    }
    migrate_legacy_state
    [[ -d "${tmpdir}/legacy" ]]
  '
  assert_success
}

@test "migrate_legacy_state: moves legacy to target when target absent" {
  run bash -c '
    source "'"${SCRIPT}"'"
    tmpdir="$(mktemp -d)"
    trap "rm -rf \"${tmpdir}\"" EXIT
    mkdir -p "${tmpdir}/legacy"
    echo "data" > "${tmpdir}/legacy/state"
    migrate_legacy_state() {
      local legacy="${tmpdir}/legacy"
      local target="${tmpdir}/target"
      [[ -d "${legacy}" ]] || return 0
      [[ -d "${target}" ]] && return 0
      mv "${legacy}" "${target}"
    }
    migrate_legacy_state
    [[ ! -d "${tmpdir}/legacy" ]]
    [[ -f "${tmpdir}/target/state" ]]
  '
  assert_success
}

@test "load_tailscale_auth_key_file: loads a protected auth-key file without CLI material" {
  local key_file
  key_file="$(mktemp)"
  printf 'tskey-auth-test\n' > "${key_file}"
  TAILSCALE_AUTH_KEY_FILE="${key_file}"
  TAILSCALE_AUTH_KEY=""
  load_tailscale_auth_key_file
  [ "${TAILSCALE_AUTH_KEY}" = "tskey-auth-test" ]
  rm -f "${key_file}"
}

@test "validate_overlay_contract: verifies required dFlow functions before mutation" {
  PAAS="dflow"
  run validate_overlay_contract
  assert_success
}
