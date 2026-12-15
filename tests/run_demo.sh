#!/usr/bin/env bash
# One disposable local PKI, two TLS groups, no physical TPM.
set +x
set -euo pipefail
umask 077

usage() {
    cat <<'HELP'
Usage: tests/run_demo.sh [--tests] [--no-curl]
  --tests    Run the full isolated CTest suite before the live demo.
  --no-curl  Skip the live curl comparison (CTest has its own curl check).
Each run replaces generated identities and TPM state under build/run-demo/state.
Verbose output and OpenSSL public details are saved in logs/<UTC timestamp>.log.
Requires Bash, CMake, Make, a C compiler, flock, OpenSSL and loopback access.
HELP
}

tests=0
curl_demo=1
for arg in "$@"; do
    case "$arg" in
        --tests) tests=1 ;;
        --no-curl) curl_demo=0 ;;
        -h|--help) usage; exit 0 ;;
        *) usage >&2; exit 2 ;;
    esac
done

die() { printf 'Demo failed: %s\n' "$*" >&2; exit 1; }
step() { printf '\n[%s] %s\n' "$(date -u +%FT%TZ)" "$*"; }
show_certificate() {
    local label=$1 file=$2
    step "$label certificate"
    openssl x509 -in "$file" -noout -text
    step "$label public key"
    openssl x509 -in "$file" -noout -pubkey | openssl pkey -pubin -noout -text
}
cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.."
root=$(pwd -P)
[[ ! -L "$root/logs" ]] || die 'Refusing symlink logs'
mkdir -p "$root/logs"
log="$root/logs/$(date -u +%Y%m%dT%H%M%S.%NZ).log"
(set -C; : >"$log") || die "Cannot create $log"
exec 3>&1 4>&2
exec > >(tee -a "$log") 2>&1
logger_pid=$!
printf 'Demo log: %s\n' "$log"
build="$root/build/run-demo"
state="$build/state"
bin="$build/src"
ca="$state/pki-root/root-ca.crt.pem"
device_dir="$state/enrollment-client"
for tool in cmake openssl flock; do
    command -v "$tool" >/dev/null || die "Missing $tool"
done
if ((tests)); then command -v ctest >/dev/null || die 'Missing ctest'; fi
for dir in "$root/build" "$build" "$state" "$state/fwtpm"; do
    [[ ! -L "$dir" ]] || die "Refusing symlink $dir"
done
mkdir -p "$build"
exec 9<"$build"
flock -n 9 || die 'Another demo is running'
unset PQC_CRYPTO_TRACE
unset PQC_PARENT_AUTH PQC_ROOT_AUTH PQC_DEVICE_AUTH PQC_LISTENER_AUTH
unset PQC_DEMO_PASSWORD PQC_DEMO_USER
unset parent root_auth listener device password
export PQC_HTTPS_PORT=18444
server_pid=
env_pid=
server_log="$build/server.log"

stop_server() {
    if [[ -n $server_pid ]]; then
        kill -TERM "$server_pid" 2>/dev/null || :
        wait "$server_pid" 2>/dev/null || :
        cat "$server_log"
        server_pid=
    fi
}
cleanup() {
    local result=$?
    trap - EXIT INT TERM HUP
    set +e
    stop_server
    if [[ -n $env_pid ]]; then
        kill -TERM "$env_pid" 2>/dev/null || :
        wait "$env_pid" || result=1
        step 'fwTPM supervisor output'
        cat "$build/simulator.log"
    fi
    step "Demo exit status $result"
    printf 'Demo log: %s\n' "$log"
    exec 1>&3 2>&4 3>&- 4>&-
    wait "$logger_pid" || result=1
    exit "$result"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
trap 'exit 129' HUP

wait_ready() {
    local pid=$1 log=$2 message=$3 i
    for ((i=0; i<300; i++)); do
        if grep -Fq "$message" "$log"; then return 0; fi
        kill -0 "$pid" 2>/dev/null || break
        sleep 0.05
    done
    die "Did not receive '$message'"
}
finish_server() {
    local rc=0
    wait "$server_pid" || rc=$?
    server_pid=
    cat "$server_log"
    return "$rc"
}
start_https() {
    : >"$server_log"
    PQC_PARENT_AUTH=$parent PQC_DEVICE_AUTH=$device \
        "$bin/https-server" --key-exchange "$1" >"$server_log" &
    server_pid=$!
    wait_ready "$server_pid" "$server_log" 'Listening on loopback'
}

# Trace only the tool and subcommand. stdout may be a pipe or a secret.
trace_tool() {
    local family=$1 operation=$2 rc=0
    shift 2
    printf '[%s shell=%s] REQUEST %s\n' "$family" "$BASHPID" "$operation" >&2
    if [[ $1 == curl ]]; then curl_command "${@:2}" || rc=$?; else command "$@" || rc=$?; fi
    printf '[%s shell=%s] RESPONSE %s exit=%d\n' "$family" "$BASHPID" "$operation" "$rc" >&2
    return "$rc"
}
openssl() { trace_tool 'OpenSSL CLI' "openssl $1" openssl "$@"; }
curl_command() {
    local rc=0
    curl "$@" 2>"$build/curl.stderr" || rc=$?
    cat "$build/curl.stderr" >&2
    return "$rc"
}
run_curl() { trace_tool "curl CLI" curl curl "$@"; }

step '1/6  Prepare demo applications'
openssl version
for path in external/wolfTPM/CMakeLists.txt external/wolfssl/CMakeLists.txt external/nanopb/src/pb_common.c; do
    [[ -f $path ]] || die 'Initialize missing pins with git submodule update --init --depth 1'
done
# Keep build chatter out of the transcript. Surface diagnostics only on failure.
quiet_build() {
    local output
    if ! output=$("$@" 2>&1); then
        printf '%s\n' "$output" | tail -40 >&2
        die 'Build failed'
    fi
}
quiet_build cmake -S "$root" -B "$build" -DCMAKE_BUILD_TYPE=Debug \
    -DPOC_ARTIFACT_DIR="$state" -DPOC_FWTPM_DIR="$state/fwtpm" \
    -DPOC_WITH_TPM=ON -DPOC_BUILD_TESTS=ON
quiet_build cmake --build "$build" --parallel 6
if ((tests)); then
    ctest --test-dir "$build" --output-on-failure --no-tests=error -L '^M'
fi

export PQC_CRYPTO_TRACE=1
printf 'Tracing application API calls and native TPM headers (no payloads).\n'
step '2/6  Start a fresh project-owned fwTPM'
"$bin/pqc-env" --clean-artifacts
: >"$build/simulator.log"
# Send the probe's stderr to the live transcript, leaving readiness on stdout.
coproc SUPERVISOR { exec "$bin/pqc-env" --reset-fwtpm >"$build/simulator.log"; }
env_pid=$SUPERVISOR_PID
wait_ready "$env_pid" "$build/simulator.log" 'fwTPM ready'
printf 'State directory: %s\n' "$state"
parent=$(openssl rand -hex 32)
root_auth=$(openssl rand -hex 32)
listener=$(openssl rand -hex 32)
device=$(openssl rand -hex 32)
password=$(openssl rand -hex 24)

step '3/6  Create the ML-DSA-44 root and enrollment listener'
PQC_PARENT_AUTH=$parent PQC_ROOT_AUTH=$root_auth "$bin/pki-root"
PQC_PARENT_AUTH=$parent PQC_ROOT_AUTH=$root_auth PQC_LISTENER_AUTH=$listener \
    "$bin/pki-root" --listener
openssl verify -check_ss_sig -CAfile "$ca" "$ca"
openssl verify -CAfile "$ca" -verify_hostname enrollment.test \
    "$state/enrollment-server/listener.crt.pem"

show_certificate 'Root CA' "$ca"
show_certificate 'Enrollment listener' "$state/enrollment-server/listener.crt.pem"

step '4/6  Generate the TPM device CSR and enroll over nanopb/TLS'
PQC_PARENT_AUTH=$parent PQC_DEVICE_AUTH=$device "$bin/enrollment-client" --csr-only
step 'Device certificate signing request'
openssl req -inform DER -in "$device_dir/device.csr.der" -noout -text -verify
step 'CSR public key'
openssl req -inform DER -in "$device_dir/device.csr.der" -noout -pubkey |
    openssl pkey -pubin -noout -text
: >"$server_log"
PQC_PARENT_AUTH=$parent PQC_ROOT_AUTH=$root_auth PQC_LISTENER_AUTH=$listener \
    PQC_DEMO_PASSWORD=$password "$bin/enrollment-server" >"$server_log" &
server_pid=$!
wait_ready "$server_pid" "$server_log" 'Listening on loopback'
PQC_PARENT_AUTH=$parent PQC_DEVICE_AUTH=$device PQC_DEMO_PASSWORD=$password \
    "$bin/enrollment-client" || die 'Enrollment failed'
finish_server
unset root_auth listener password
leaf="$device_dir/device.crt.pem"
openssl verify -CAfile "$ca" -purpose sslserver -verify_ip 127.0.0.1 "$leaf"
show_certificate 'Enrolled device' "$leaf"

step '5/6  Verify HTTPS with the wolfSSL reference client'
for mode in ml-kem-512 ecdhe; do
    printf '\nKey exchange: %s\n' "$mode"
    start_https "$mode"
    "$bin/https-client" --key-exchange "$mode" ||
        die "HTTPS failed for $mode"
    finish_server
done

step '6/6  Compare installed curl against the same servers'
curl_result=skipped
if ((curl_demo)) && command -v curl >/dev/null; then
    run_curl -q -V
    curl_result=passed
    for mode in ml-kem-512 ecdhe; do
        curves=()
        if [[ $mode == ml-kem-512 ]]; then curves=(--curves MLKEM512); fi
        start_https "$mode"
        if run_curl -q -vfsS --noproxy '*' --max-time 10 --cacert "$ca" \
            --connect-to "127.0.0.1:443:127.0.0.1:$PQC_HTTPS_PORT" \
            "${curves[@]}" https://127.0.0.1/index.html -o "$build/curl.html"; then
            finish_server
            cmp www/index.html "$build/curl.html" || die 'Unexpected curl response'
            printf 'curl %s passed\n' "$mode"
        else
            rc=$?
            stop_server
            printf 'curl %s failed (exit %d)\n' "$mode" "$rc" >&2
            curl_result='one or more failures'
        fi
    done
fi
printf '\nPASS: TPM-backed enrollment and both reference HTTPS modes. curl: %s\n' "$curl_result"
printf 'Public certificates and protected blobs: %s\n' "$state"
printf 'The simulator will stop and this run’s authorization secrets will be discarded.\n'
