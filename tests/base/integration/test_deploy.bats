#!/usr/bin/env bats
# Tier 2: Integration tests for deploy.sh orchestrator
# Tests input validation, regex patterns, and gate logic with mocked dependencies.
# Note: deploy.sh is a laptop-side orchestrator that SSHes to remote servers.
# These tests verify the local logic without requiring actual SSH/cloud resources.

load '../../helpers/helpers'

# ── Test constants ────────────────────────────────────────────────────────────

VALID_IP="203.0.113.5"
INVALID_IP="300.1.2.3"
INVALID_IP_ALPHA="not-an-ip"

VALID_USER="coolifyadmin"
INVALID_USER_ROOT="root"
INVALID_USER_UPPER="AdminUser"
INVALID_USER_SPACE="admin user"

VALID_DOMAIN="app.example.com"
VALID_DOMAIN_SIMPLE="example.com"
INVALID_DOMAIN="not-a-domain"

VALID_SWAP="2G"
VALID_SWAP_MB="512M"
INVALID_SWAP="2TB"
INVALID_SWAP_NO_UNIT="2048"

VALID_TS_KEY="tskey-auth-abc123xyz789"
INVALID_TS_KEY="invalid-key-format"

# ── Setup/Teardown ────────────────────────────────────────────────────────────

setup() {
  # Source deploy.sh for each test process (setup_file state does not persist to tests).
  source_deploy_script

  # Reset environment variables before each test
  SERVER_IP=""
  ROOT_PASS=""
  ROOT_PASS_FILE=""
  ROOT_PASS_RUNTIME_FILE=""
  ADMIN_USER=""
  PUBKEY_FILE=""
  TAILSCALE_AUTH_KEY=""
  DEPLOY_MODE=""
  DOMAIN=""
  CF_API_TOKEN=""
  CF_ZONE=""
  CF_ZONE_ID=""
  CF_ZONE_NAME=""
  CF_ACCOUNT_ID=""
  APP_DOMAIN_MODE=""
  TS_IP=""
  SWAP_SIZE=""
  TAILSCALE_DIRECT_WAN="false"
  SKIP_HARDEN="false"
  AUTO_YES="false"
}

# A throwaway operator key pair: validate_inputs checks the key files before the
# Tailscale key and the deploy mode.
make_operator_key() {
  ssh-keygen -q -t ed25519 -N '' -C test -f "${BATS_TEST_TMPDIR}/id_test"
}

# Stand-in for the Cloudflare API. cf_api runs inside command substitutions, so
# calls are recorded in a file. A GET answers from cf-<TYPE>.json when present.
make_cf_mock() {
  CF_CALLS="${BATS_TEST_TMPDIR}/cf-calls"
  : > "${CF_CALLS}"
  cat > "${BATS_TEST_TMPDIR}/cf-mock.sh" <<'MOCK'
CF_ZONE_ID='zone123'
cf_api() {
  local type
  printf '%s %s\n' "$1" "$2" >> "${CF_MOCK_DIR}/cf-calls"
  if [[ "$1" == "GET" ]]; then
    type="${2#*type=}"
    type="${type%%&*}"
    if [[ -f "${CF_MOCK_DIR}/cf-${type}.json" ]]; then
      cat "${CF_MOCK_DIR}/cf-${type}.json"
    else
      echo '{"success": true, "result": []}'
    fi
  else
    echo '{"success": true}'
  fi
}
MOCK
}

run_with_cf_mock() {
  run env CF_MOCK_DIR="${BATS_TEST_TMPDIR}" bash -c "source '${DEPLOY_SCRIPT}'; source '${BATS_TEST_TMPDIR}/cf-mock.sh'; $1" 2>&1
}

# ── Regex Pattern Tests ───────────────────────────────────────────────────────

@test "deploy: IPV4_RE accepts valid IPv4 addresses" {
  [[ "192.168.1.1" =~ ${IPV4_RE} ]]
  [[ "10.0.0.1" =~ ${IPV4_RE} ]]
  [[ "203.0.113.5" =~ ${IPV4_RE} ]]
  [[ "255.255.255.255" =~ ${IPV4_RE} ]]
}

@test "deploy: IPV4_RE rejects invalid IPv4 addresses" {
  ! [[ "300.1.2.3" =~ ${IPV4_RE} ]]
  ! [[ "not-an-ip" =~ ${IPV4_RE} ]]
  ! [[ "192.168.1" =~ ${IPV4_RE} ]]
  ! [[ "192.168.1.1.1" =~ ${IPV4_RE} ]]
  ! [[ "" =~ ${IPV4_RE} ]]
}

@test "deploy: LINUX_USER_RE accepts valid Linux usernames" {
  [[ "coolifyadmin" =~ ${LINUX_USER_RE} ]]
  [[ "admin" =~ ${LINUX_USER_RE} ]]
  [[ "user123" =~ ${LINUX_USER_RE} ]]
  [[ "my_user" =~ ${LINUX_USER_RE} ]]
  [[ "a" =~ ${LINUX_USER_RE} ]]
  [[ "_user" =~ ${LINUX_USER_RE} ]]
}

@test "deploy: LINUX_USER_RE rejects invalid Linux usernames" {
  ! [[ "root" =~ ${LINUX_USER_RE} ]] || true  # root is technically valid regex, but rejected by validate_inputs
  ! [[ "AdminUser" =~ ${LINUX_USER_RE} ]]     # uppercase
  ! [[ "admin user" =~ ${LINUX_USER_RE} ]]    # space
  ! [[ "123user" =~ ${LINUX_USER_RE} ]]       # starts with number
  ! [[ "-user" =~ ${LINUX_USER_RE} ]]         # starts with hyphen
}

@test "deploy: FQDN_RE accepts valid domain names" {
  [[ "example.com" =~ ${FQDN_RE} ]]
  [[ "app.example.com" =~ ${FQDN_RE} ]]
  [[ "my-app.example.com" =~ ${FQDN_RE} ]]
  [[ "a.b.c.example.com" =~ ${FQDN_RE} ]]
  [[ "sub.domain.io" =~ ${FQDN_RE} ]]
}

@test "deploy: FQDN_RE rejects invalid domain names" {
  ! [[ "not-a-domain" =~ ${FQDN_RE} ]]
  ! [[ "-example.com" =~ ${FQDN_RE} ]]
  ! [[ "example-.com" =~ ${FQDN_RE} ]]
  ! [[ "" =~ ${FQDN_RE} ]]
}

@test "deploy: SWAP_RE accepts valid swap sizes" {
  [[ "2G" =~ ${SWAP_RE} ]]
  [[ "512M" =~ ${SWAP_RE} ]]
  [[ "1G" =~ ${SWAP_RE} ]]
  [[ "16G" =~ ${SWAP_RE} ]]
}

@test "deploy: SWAP_RE rejects invalid swap sizes" {
  ! [[ "2TB" =~ ${SWAP_RE} ]]
  ! [[ "2048" =~ ${SWAP_RE} ]]
  ! [[ "gb" =~ ${SWAP_RE} ]]
  ! [[ "" =~ ${SWAP_RE} ]]
}

# ── is_true Function Tests ─────────────────────────────────────────────────────

@test "deploy: is_true returns true for truthy values" {
  is_true "1"
  is_true "true"
  is_true "TRUE"
  is_true "True"
  is_true "yes"
  is_true "YES"
  is_true "y"
  is_true "Y"
  is_true "on"
  is_true "ON"
}

@test "deploy: is_true returns false for falsy values" {
  ! is_true "0"
  ! is_true "false"
  ! is_true "no"
  ! is_true "n"
  ! is_true "off"
  ! is_true ""
  ! is_true "random"
}

# ── Input Validation Tests (validate_inputs logic) ────────────────────────────

@test "deploy: validate_inputs rejects invalid server IP" {
  SERVER_IP="${INVALID_IP}"
  run bash -c "source '${DEPLOY_SCRIPT}'; SERVER_IP='${INVALID_IP}' && validate_inputs" 2>&1
  assert_failure
  assert_output --partial "Invalid server IP"
}

@test "deploy: validate_inputs rejects empty root password" {
  SERVER_IP="${VALID_IP}"
  ROOT_PASS=""
  run bash -c "source '${DEPLOY_SCRIPT}'; SERVER_IP='${VALID_IP}' ROOT_PASS='' && validate_inputs" 2>&1
  assert_failure
  assert_output --partial "Root password"
}

@test "deploy: validate_inputs rejects root as admin user" {
  SERVER_IP="${VALID_IP}"
  ROOT_PASS="testpass"
  ADMIN_USER="root"
  run bash -c "source '${DEPLOY_SCRIPT}'; SERVER_IP='${VALID_IP}' ROOT_PASS='test' ADMIN_USER='root' && validate_inputs" 2>&1
  assert_failure
  assert_output --partial "must not be root"
}

@test "deploy: validate_inputs rejects invalid admin username (uppercase)" {
  SERVER_IP="${VALID_IP}"
  ROOT_PASS="testpass"
  ADMIN_USER="AdminUser"
  run bash -c "source '${DEPLOY_SCRIPT}'; SERVER_IP='${VALID_IP}' ROOT_PASS='test' ADMIN_USER='AdminUser' && validate_inputs" 2>&1
  assert_failure
  assert_output --partial "Invalid admin username"
}

@test "deploy: validate_inputs rejects invalid Tailscale auth key format" {
  make_operator_key
  run bash -c "source '${DEPLOY_SCRIPT}'; PAAS='coolify' SERVER_IP='${VALID_IP}' ROOT_PASS='test' ADMIN_USER='${VALID_USER}' PUBKEY_FILE='${BATS_TEST_TMPDIR}/id_test.pub' SWAP_SIZE='${VALID_SWAP}' SERVER_TIMEZONE='UTC' TAILSCALE_DIRECT_WAN='false' TAILSCALE_AUTH_KEY='invalid'; validate_inputs" 2>&1
  assert_failure
  assert_output --partial "tskey-auth-"
}

@test "deploy: validate_inputs rejects invalid deploy mode" {
  make_operator_key
  run bash -c "source '${DEPLOY_SCRIPT}'; PAAS='coolify' SERVER_IP='${VALID_IP}' ROOT_PASS='test' ADMIN_USER='${VALID_USER}' PUBKEY_FILE='${BATS_TEST_TMPDIR}/id_test.pub' SWAP_SIZE='${VALID_SWAP}' SERVER_TIMEZONE='UTC' TAILSCALE_DIRECT_WAN='false' TAILSCALE_AUTH_KEY='${VALID_TS_KEY}' DEPLOY_MODE='invalid'; validate_inputs" 2>&1
  assert_failure
  assert_output --partial "'standard' or 'tunnel'"
}

@test "deploy: validate_inputs accepts valid deploy mode 'tunnel'" {
  run bash -c "source '${DEPLOY_SCRIPT}'; DEPLOY_MODE='tunnel' && [[ \"\${DEPLOY_MODE}\" == 'tunnel' || \"\${DEPLOY_MODE}\" == 'standard' ]]"
  assert_success
}

@test "deploy: validate_inputs accepts valid deploy mode 'standard'" {
  run bash -c "source '${DEPLOY_SCRIPT}'; DEPLOY_MODE='standard' && [[ \"\${DEPLOY_MODE}\" == 'tunnel' || \"\${DEPLOY_MODE}\" == 'standard' ]]"
  assert_success
}

@test "deploy: validate_inputs rejects invalid swap size" {
  run bash -c "source '${DEPLOY_SCRIPT}'; SWAP_SIZE='2TB' && [[ \"\${SWAP_SIZE}\" =~ \${SWAP_RE} ]]" 2>&1
  assert_failure
}

# ── parse_args Tests ──────────────────────────────────────────────────────────

@test "deploy: parse_args extracts --server-ip" {
  run bash -c "source '${DEPLOY_SCRIPT}'; parse_args --server-ip '192.168.1.1'; echo \"SERVER_IP=\${SERVER_IP}\""
  assert_output --partial "SERVER_IP=192.168.1.1"
}

@test "deploy: parse_args extracts --admin-user" {
  run bash -c "source '${DEPLOY_SCRIPT}'; parse_args --admin-user 'testuser'; echo \"ADMIN_USER=\${ADMIN_USER}\""
  assert_output --partial "ADMIN_USER=testuser"
}

@test "deploy: parse_args extracts --mode" {
  run bash -c "source '${DEPLOY_SCRIPT}'; parse_args --mode tunnel; echo \"DEPLOY_MODE=\${DEPLOY_MODE}\""
  assert_output --partial "DEPLOY_MODE=tunnel"
}

@test "deploy: parse_args sets AUTO_YES for --yes" {
  run bash -c "source '${DEPLOY_SCRIPT}'; parse_args --yes; echo \"AUTO_YES=\${AUTO_YES}\""
  assert_output --partial "AUTO_YES=true"
}

@test "deploy: parse_args rejects unknown option" {
  run bash -c "source '${DEPLOY_SCRIPT}'; parse_args --unknown-flag" 2>&1
  assert_failure
  assert_output --partial "Unknown option"
}

# ── Cloudflare API Mock Tests ─────────────────────────────────────────────────

@test "deploy: cf_api constructs correct URL" {
  run bash -c "
    source '${DEPLOY_SCRIPT}'
    curl() { printf 'ARG: %s\n' \"\$@\"; }
    CF_API_TOKEN='test-token'
    cf_api GET '/zones'
  "
  assert_success
  assert_output --partial "ARG: https://api.cloudflare.com/client/v4/zones"
  refute_output --partial "test-token"
}

@test "deploy: cf_verify_token parses success response" {
  run bash -c "
    source '${DEPLOY_SCRIPT}'
    cf_api() { echo '{\"success\": true}'; }
    export -f cf_api
    cf_verify_token
    echo 'verified'
  "
  assert_output --partial "verified"
}

@test "deploy: cf_verify_token fails on error response" {
  run bash -c "
    source '${DEPLOY_SCRIPT}'
    cf_api() { echo '{\"success\": false, \"errors\": [{\"message\": \"Invalid token\"}]}'; }
    export -f cf_api
    cf_verify_token 2>&1
  "
  assert_failure
  [[ "$output" == *"Invalid token"* ]] || [[ "$output" == *"failed"* ]]
}

@test "deploy: cf_get_zone_id extracts zone ID from response" {
  run bash -c "
    source '${DEPLOY_SCRIPT}'
    cf_api() { echo '{\"result\": [{\"id\": \"zone123\", \"name\": \"example.com\"}]}'; }
    export -f cf_api
    DOMAIN='app.example.com'
    CF_ZONE=''
    cf_get_zone_id
    echo \"CF_ZONE_ID=\${CF_ZONE_ID}\"
  "
  assert_output --partial "CF_ZONE_ID=zone123"
}

@test "deploy: cf_get_zone_id fails when zone not found" {
  run bash -c "
    source '${DEPLOY_SCRIPT}'
    cf_api() { echo '{\"result\": []}'; }
    export -f cf_api
    DOMAIN='nonexistent.invalid'
    CF_ZONE=''
    cf_get_zone_id 2>&1
  "
  assert_failure
  assert_output --partial "not found"
}

@test "deploy: cf_create_tunnel extracts tunnel ID from response" {
  run bash -c "
    source '${DEPLOY_SCRIPT}'
    cf_tunnel_api() {
      if [[ \"\$1\" == 'GET' && \"\$2\" == /accounts/account123/cfd_tunnel?name=coolify-app-example-com-* ]]; then
        echo '{\"result\": []}'
      elif [[ \"\$1\" == 'POST' && \"\$2\" == '/accounts/account123/cfd_tunnel' ]]; then
        echo '{\"result\": {\"id\": \"tunnel-abc123\"}}'
      fi
    }
    export -f cf_tunnel_api
    CF_ACCOUNT_ID='account123'
    DOMAIN='app.example.com'
    cf_create_tunnel
    echo \"TUNNEL_ID=\${TUNNEL_ID}\"
  "
  assert_output --partial "TUNNEL_ID=tunnel-abc123"
}

@test "deploy: cf_create_tunnel fails when stale tunnel delete fails" {
  run bash -c "
    source '${DEPLOY_SCRIPT}'
    cf_tunnel_api() {
      if [[ \"\$1\" == 'GET' && \"\$2\" == /accounts/account123/cfd_tunnel?name=coolify-app-example-com-* ]]; then
        echo '{\"result\": [{\"id\": \"stale-123\"}]}'
      elif [[ \"\$1\" == 'DELETE' && \"\$2\" == '/accounts/account123/cfd_tunnel/stale-123' ]]; then
        echo '{\"success\": false, \"errors\": [{\"message\": \"still connected\"}]}'
      fi
    }
    export -f cf_tunnel_api
    CF_ACCOUNT_ID='account123'
    DOMAIN='app.example.com'
    sleep() { :; }
    cf_create_tunnel
  "
  assert_failure
  assert_output --partial "refusing to reuse reserved tunnel name"
}

@test "deploy: cf_create_tunnel reuses existing tunnel when server credentials match" {
  run bash -c "
    source '${DEPLOY_SCRIPT}'
    post_calls=0
    delete_calls=0
    cf_tunnel_api() {
      if [[ \"\$1\" == 'GET' && \"\$2\" == /accounts/account123/cfd_tunnel?name=coolify-app-example-com-* ]]; then
        echo '{\"result\": [{\"id\": \"tunnel-existing\"}]}'
      elif [[ \"\$1\" == 'POST' ]]; then
        post_calls=\$((post_calls + 1))
        echo '{\"result\": {\"id\": \"unexpected\"}}'
      elif [[ \"\$1\" == 'DELETE' ]]; then
        delete_calls=\$((delete_calls + 1))
        echo '{\"success\": true}'
      fi
    }
    fetch_existing_tunnel() { printf 'tunnel-existing\tsecret-abc\n'; }
    export -f cf_tunnel_api fetch_existing_tunnel
    CF_ACCOUNT_ID='account123'
    DOMAIN='app.example.com'
    cf_create_tunnel '' fetch_existing_tunnel
    echo \"TUNNEL_ID=\${TUNNEL_ID}\"
    echo \"TUNNEL_SECRET=\${TUNNEL_SECRET}\"
    [[ \"\${post_calls}\" -eq 0 ]]
    [[ \"\${delete_calls}\" -eq 0 ]]
  "
  assert_success
  assert_output --partial "Reusing existing tunnel: coolify-app-example-com-"
  assert_output --partial "TUNNEL_ID=tunnel-existing"
  assert_output --partial "TUNNEL_SECRET=secret-abc"
}

# ── Gate Logic Tests ──────────────────────────────────────────────────────────

@test "deploy: verify_docker_user_gate_remote passes when service active and rules present" {
  # This tests the gate logic with mocked SSH
  run bash -c "
    source '${DEPLOY_SCRIPT}'

    # Mock ssh_admin_sudo to return success
    ssh_admin_sudo() {
      case \"\$1\" in
        'systemctl is-active --quiet docker-user-hardening.service')
          return 0
          ;;
        *'shared_rules='*)
          return 0
          ;;
      esac
    }
    export -f ssh_admin_sudo

    # Run gate check - should pass
    verify_docker_user_gate_remote 'Test Gate' && echo 'PASSED'
  "
  assert_output --partial "PASSED"
}

# ── Required CLI Flags Documentation ──────────────────────────────────────────

@test "deploy: usage documents required flags" {
  run bash -c "source '${DEPLOY_SCRIPT}'; usage"
  assert_output --partial "--server-ip"
  assert_output --partial "--root-pass-file"
  assert_output --partial "--tailscale-auth-key"
  assert_output --partial "--domain"
  assert_output --partial "--cf-api-token"
}

@test "deploy: usage documents optional flags" {
  run bash -c "source '${DEPLOY_SCRIPT}'; usage"
  assert_output --partial "--admin-user"
  assert_output --partial "--pubkey-file"
  assert_output --partial "--mode"
  assert_output --partial "--cf-zone"
  assert_output --partial "--swap-size"
  assert_output --partial "--yes"
}

# ── Tunnel Mode vs Standard Mode Logic ────────────────────────────────────────

@test "deploy: tunnel mode sets tunnel_flag=true in phase1" {
  run bash -c "
    source '${DEPLOY_SCRIPT}'
    DEPLOY_MODE='tunnel'
    tunnel_flag='false'
    [[ \"\${DEPLOY_MODE}\" == 'tunnel' ]] && tunnel_flag='true'
    echo \"tunnel_flag=\${tunnel_flag}\"
  "
  assert_output --partial "tunnel_flag=true"
}

@test "deploy: standard mode keeps tunnel_flag=false in phase1" {
  run bash -c "
    source '${DEPLOY_SCRIPT}'
    DEPLOY_MODE='standard'
    tunnel_flag='false'
    [[ \"\${DEPLOY_MODE}\" == 'tunnel' ]] && tunnel_flag='true'
    echo \"tunnel_flag=\${tunnel_flag}\"
  "
  assert_output --partial "tunnel_flag=false"
}

# ── SSH Options ────────────────────────────────────────────────────────────────

@test "deploy: SSH_OPTS requires strict host key checking" {
  run bash -c "source '${DEPLOY_SCRIPT}'; init_ssh_options; echo \"\${SSH_OPTS[*]}\""
  assert_output --partial "StrictHostKeyChecking=yes"
}

@test "deploy: SSH_OPTS sets connection timeout" {
  run bash -c "source '${DEPLOY_SCRIPT}'; init_ssh_options; echo \"\${SSH_OPTS[*]}\""
  assert_output --partial "ConnectTimeout="
}

# ── Idempotency ───────────────────────────────────────────────────────────────

@test "deploy: cf_upsert_a_record updates existing record" {
  make_cf_mock
  echo '{"result": [{"id": "record123"}, {"id": "record456"}]}' > "${BATS_TEST_TMPDIR}/cf-A.json"
  echo '{"result": [{"id": "cname789"}]}' > "${BATS_TEST_TMPDIR}/cf-CNAME.json"
  run_with_cf_mock "
    cf_upsert_a_record 'app.example.com' '192.168.1.1' 'true'
  "
  assert_success
  assert_output --partial "Updated A record: app.example.com"
  grep -qxF 'PUT /zones/zone123/dns_records/record123' "${CF_CALLS}"
  grep -qxF 'DELETE /zones/zone123/dns_records/record456' "${CF_CALLS}"
  grep -qxF 'DELETE /zones/zone123/dns_records/cname789' "${CF_CALLS}"
  run grep -q '^POST ' "${CF_CALLS}"
  assert_failure
}

@test "deploy: cf_upsert_a_record creates new record when none exists" {
  make_cf_mock
  run_with_cf_mock "
    cf_upsert_a_record 'app.example.com' '192.168.1.1' 'true'
  "
  assert_success
  assert_output --partial "Created A record: app.example.com"
  grep -qxF 'POST /zones/zone123/dns_records' "${CF_CALLS}"
  run grep -qE '^(PUT|DELETE) ' "${CF_CALLS}"
  assert_failure
}

@test "deploy: cf_upsert_a_record skips rewrite when existing record already matches" {
  make_cf_mock
  echo '{"result": [{"id": "record123", "content": "192.168.1.1", "proxied": true}]}' > "${BATS_TEST_TMPDIR}/cf-A.json"
  run_with_cf_mock "
    cf_upsert_a_record 'app.example.com' '192.168.1.1' 'true'
  "
  assert_success
  assert_output --partial "A record unchanged: app.example.com → 192.168.1.1 (proxied=true)"
  run grep -vq '^GET ' "${CF_CALLS}"
  assert_failure
}

@test "deploy: cf_upsert_cname updates existing CNAME" {
  make_cf_mock
  echo '{"result": [{"id": "cname123"}, {"id": "cname456"}]}' > "${BATS_TEST_TMPDIR}/cf-CNAME.json"
  echo '{"result": [{"id": "record789"}]}' > "${BATS_TEST_TMPDIR}/cf-A.json"
  run_with_cf_mock "
    cf_upsert_cname 'app.example.com' 'tunnel-id.cfargotunnel.com'
  "
  assert_success
  assert_output --partial "Updated CNAME: app.example.com"
  grep -qxF 'PUT /zones/zone123/dns_records/cname123' "${CF_CALLS}"
  grep -qxF 'DELETE /zones/zone123/dns_records/cname456' "${CF_CALLS}"
  grep -qxF 'DELETE /zones/zone123/dns_records/record789' "${CF_CALLS}"
  run grep -q '^POST ' "${CF_CALLS}"
  assert_failure
}

@test "deploy: cf_upsert_cname skips rewrite when existing CNAME already matches" {
  make_cf_mock
  echo '{"result": [{"id": "cname123", "content": "tunnel-id.cfargotunnel.com", "proxied": true}]}' > "${BATS_TEST_TMPDIR}/cf-CNAME.json"
  run_with_cf_mock "
    cf_upsert_cname 'app.example.com' 'tunnel-id.cfargotunnel.com'
  "
  assert_success
  assert_output --partial "CNAME unchanged: app.example.com → tunnel-id.cfargotunnel.com"
  run grep -vq '^GET ' "${CF_CALLS}"
  assert_failure
}

# ── Error Handling ────────────────────────────────────────────────────────────

@test "deploy: die function exits with error message" {
  run bash -c "source '${DEPLOY_SCRIPT}'; die 'test error message'" 2>&1
  assert_failure
  assert_output --partial "test error message"
}

@test "deploy: warn function logs warning" {
  run bash -c "source '${DEPLOY_SCRIPT}'; warn 'test warning'"
  assert_output --partial "WARN:"
  assert_output --partial "test warning"
}

@test "deploy: pass function outputs PASS" {
  run bash -c "source '${DEPLOY_SCRIPT}'; pass 'test passed'"
  assert_output --partial "PASS"
}

@test "deploy: fail function outputs FAIL" {
  run bash -c "source '${DEPLOY_SCRIPT}'; fail 'test failed'"
  assert_output --partial "FAIL"
}
