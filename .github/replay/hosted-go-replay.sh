#!/usr/bin/env bash
# Usage on a GitHub-hosted Linux runner:
#   bash hosted-go-replay.sh CANDIDATE_ROOT DEC01_REPLAY_ROOT TCP_BEFORE_ROOT
# Supply three complete, frozen modules with the final tests and their helpers.
# Output: package/test and phase.verdict. Exit 0 requires every expected result.
set +vx
set -euo pipefail
umask 077
exec 2>/dev/null

setup_error() {
  printf 'hosted-go-replay %s\n' "$1"
  exit 2
}

[[ ${GITHUB_ACTIONS:-} == true && ${RUNNER_ENVIRONMENT:-} == github-hosted &&
   ${RUNNER_OS:-} == Linux && $OSTYPE == linux* ]] || setup_error HOSTED_LINUX_REQUIRED
[[ $# == 3 && -n ${RUNNER_TEMP:-} ]] || setup_error INPUT_REQUIRED
for tool in go jq rsync realpath mktemp find sort xargs sha256sum grep; do
  command -v "$tool" >/dev/null || setup_error TOOL_UNAVAILABLE
done

inside() { [[ $1 == "$2" || $1 == "$2/"* ]]; }
runner_tmp=$(realpath -e -- "$RUNNER_TEMP") || setup_error RUNNER_TEMP_UNAVAILABLE
[[ -d $runner_tmp && -w $runner_tmp ]] || setup_error RUNNER_TEMP_UNAVAILABLE
roots=()
for arg in "$@"; do
  root=$(realpath -e -- "$arg") || setup_error SOURCE_UNAVAILABLE
  [[ $root != / && -d $root && -f $root/go.mod ]] || setup_error MODULE_ROOT_REQUIRED
  if inside "$runner_tmp" "$root"; then setup_error TEMP_INSIDE_SOURCE; fi
  for previous in "${roots[@]}"; do
    if [[ $root -ef $previous ]] || inside "$root" "$previous" || inside "$previous" "$root"; then
      setup_error OVERLAPPING_SOURCES
    fi
  done
  roots+=("$root")
done

work=$(mktemp -d -- "$runner_tmp/go-replay.XXXXXXXX") || setup_error TEMP_UNAVAILABLE
trap 'rm -rf -- "$work" || setup_error CLEANUP_FAILED' EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
cd -- "$work" || setup_error TEMP_UNAVAILABLE
phases=(candidate 12-01 tcp-before)
manifest_digests=(
  159a010c2ebcd1886cee91dcb1b569b563eaeb7a42ab37bd11df7f7192fd1af1
  8b6687ad42e72de153e6166d5a5a0424e399562026839727aa5a9372093d78cd
  9b2fe0458b20dab2452c94734bcf2f7b66ad41ecd92ccecf83308288327028fc
)
for i in "${!phases[@]}"; do
  tree="$work/${phases[i]}"
  mkdir -- "$tree" || setup_error COPY_FAILED
  rsync -rlt --chmod=Du+rwx --exclude='.git' -- "${roots[i]}/" "$tree/" >/dev/null || setup_error COPY_FAILED
  # The freeze contains only regular files. Hash exactly the bytes Go will read.
  special=$(find "$tree" ! -type d ! -type f -printf x -quit) || setup_error SOURCE_READ_FAILED
  [[ -z $special ]] || setup_error "${phases[i]}.UNEXPECTED_SOURCE_TYPE"
  manifest=$(cd -- "$tree" && find . -type f -printf '%P\0' | LC_ALL=C sort -z |
    xargs -0 -r sha256sum -- | sha256sum) || setup_error SOURCE_READ_FAILED
  [[ ${manifest%% *} == "${manifest_digests[i]}" ]] || setup_error "${phases[i]}.SOURCE_DIGEST_MISMATCH"
done

export GOENV=off GOWORK=off GOFLAGS='' CGO_ENABLED=1
unset GOOS GOARCH GORACE GOCACHEPROG
export GOCACHE="$work/cache" GOTMPDIR="$work/tmp" TMPDIR="$work/tmp"
mkdir -- "$GOCACHE" "$GOTMPDIR" || setup_error TEMP_UNAVAILABLE
# Reuse the runner's dependency cache. Build products and test logs stay in work.
modcache=$(GOTOOLCHAIN=local go env GOMODCACHE) || setup_error GO_ENV_UNAVAILABLE
[[ $modcache == /* ]] || setup_error GO_ENV_UNAVAILABLE
modcache=$(realpath -m -- "$modcache") || setup_error GO_ENV_UNAVAILABLE
for root in "${roots[@]}"; do
  if inside "$modcache" "$root" || inside "$root" "$modcache"; then setup_error CACHE_OVERLAPS_SOURCE; fi
done
export GOMODCACHE="$modcache"

failed=0
run_leaf() {
  local phase=$1 pkg=$2 leaf=$3 want=$4 needle=$5
  local selector rc=0 result
  local -a parts
  IFS=/ read -r -a parts <<<"$leaf"
  printf -v selector '^%s$/' "${parts[@]}"
  (cd -- "$work/$phase" && exec go test -race -json -count=1 -mod=readonly \
    -buildvcs=false -tags=with_gvisor -timeout=90s -run "${selector%/}" "./$pkg"
  ) </dev/null >"$work/events" 2>"$work/stderr" || rc=$?

  if grep -Eq 'WARNING: DATA RACE|race detected during execution of test|panic:|fatal error:' "$work/stderr"; then
    result=ABNORMAL_EXIT
  else
    result=$(jq -ers --arg p "goproxy/$pkg" --arg t "$leaf" --arg w "$want" \
      --arg s "$needle" --argjson rc "$rc" '
      def terminal: . == "pass" or . == "fail" or . == "skip";
      def ancestor: . as $n | $n == $t or ($t | startswith($n + "/"));
      def diagnostic:
        select(.Action == "output") | .Test as $name |
        (.Output // "") | split("\n")[] |
        capture("^\\s*(?<file>[^:]+\\.go):[0-9]+:\\s+(?<message>.*)$") | . + {name:$name};
      def expected: .name == $t and (.file | endswith("_test.go")) and (.message | contains($s));
      [ .[] | select(.Package == $p) ] as $events |
      [ $events[] | select(.Test == $t) ] as $leaf |
      [ $leaf[].Action | select(. == "run" or terminal) ] as $seq |
      [ $events[] | select(.Test == null) | .Action | select(terminal) ] as $pkg |
      if any(.[]; .Action == "build-fail" or (.FailedBuild // "") != "" or
        ((.Output // "") | test("\\[(build|setup) failed\\]"))) then "BUILD_OR_SETUP_FAILED"
      elif any(.[]; (.Output // "") | test("WARNING: DATA RACE|race detected during execution of test|panic:|fatal error:")) then "ABNORMAL_EXIT"
      elif any($events[]; .Action == "skip") then "SKIPPED"
      elif $seq == [] and $pkg == ["pass"] and $rc == 0 then "NO_CASE"
      elif $seq == ["run","pass"] and $pkg == ["pass"] and $rc == 0 then
        if $w == "pass" then "PASS" else "OLD_PASSED" end
      elif $rc != 1 or $seq != ["run","fail"] or $pkg != ["fail"] then "UNPROVEN"
      elif any($events[]; .Action == "fail" and .Test != null and (.Test | ancestor | not)) then "OTHER_TEST_FAILED"
      elif $w == "pass" then "UNEXPECTED_FAIL"
      elif any($leaf[] | diagnostic; expected) then
        if all($events[] | diagnostic; expected)
        then "EXPECTED_RED" else "ADDITIONAL_DIAGNOSTIC" end
      else "WRONG_DIAGNOSTIC" end
    ' "$work/events") || result=UNREADABLE_EVENTS
  fi
  printf 'goproxy/%s/%s %s.%s\n' "$pkg" "$leaf" "$phase" "$result"
  if [[ $result != PASS && $result != EXPECTED_RED ]]; then failed=1; fi
}

# One invocation per leaf keeps package exit codes meaningful on both sides.
while IFS='|' read -r old file leaf needle; do
  pkg=${file%/*}
  want=fail
  if [[ -z $needle ]]; then want=pass; fi
  run_leaf "$old" "$pkg" "$leaf" "$want" "$needle"
  run_leaf candidate "$pkg" "$leaf" pass ''
done <<'CASES'
12-01|transport/wire_interop_test.go|TestV152TransportWithIndependentPeer/tcps-default/dial|unknown transport type: tcps
12-01|transport/wire_interop_test.go|TestV152TransportWithIndependentPeer/tcps-default/listen|unknown listener transport type: tcps
12-01|services/http/direct_dns_test.go|TestDirectTCPDNSFallback/custom-a-silent-aaaa|origin requests=0 HTTP 502
12-01|utils/dnsresolver_test.go|TestDNSResolverConcurrentRefreshReplacesCachedEmptyAnswer|in-flight refresh returned "", resolve overlap.cache.test: no address records; want 192.0.2.17:443 from its A reply
12-01|services/sps/parent_heartbeat_test.go|TestOrdinaryParentHeartbeatRoute/http-jumper| CONNECTs before any client request
12-01|services/sps/parent_test.go|TestSPSJumperEffectiveParentCarrier/tcp-override-through-jumper|--jumper does not support parent transport "kcp"
12-01|services/sps/user_file_ip_connection_limit_e2e_test.go|TestUserFileConnectionLimitPrecedesIPLimit/http/global_max_conns_one/user_file|http for "shared-b" ended without authentication
12-01|services/sps/udp_associate_quota_test.go|TestEstablishedUDPControlCountsTowardLaterTCPConnectionLimit/socks/userconns|userconns=1 admitted a TCP echo while the UDP control was open
12-01|services/sps/udp_associate_quota_test.go|TestEstablishedUDPControlCountsTowardLaterTCPConnectionLimit/sps/ipconns|ipconns=1 admitted a TCP echo while the UDP control was open
12-01|utils/connrate_test.go|TestKeyedConnRateLimiter|attempt 3 at limit 2 = true, want false
12-01|cmd/proxy_auth_quota_e2e_test.go|TestProxyAuthQuotaCLI/anonymous/socks/ipqps|SOCKS methods 00ff00, want 00ffff
tcp-before|cmd/tcp_shorthand_e2e_test.go|TestTCPShorthandWireCLI/local-short|origin request bytes differ from the expected wire payload
tcp-before|cmd/tcp_shorthand_e2e_test.go|TestTCPShorthandWireCLI/parent-short|origin request bytes differ from the expected wire payload
tcp-before|cmd/tcp_shorthand_e2e_test.go|TestTCPShorthandWireCLI/long-stream-keys|
CASES
exit "$failed"
