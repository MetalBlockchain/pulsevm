#!/usr/bin/env bash
# Shared pieces of the scale and fault CI jobs (scripts/ci/scale-*.sh).
#
# The judging is kept apart from the cluster so it can be checked without one:
# a job records a TRACE while it measures, one line per sample,
#
#     <unix ms> <head of peer 1> <head of peer 2> ...
#
# and every verdict is computed from that file by the functions below. A head
# that could not be read is recorded as 0. `scale_self_test` feeds them canned
# traces, including ones that must fail.
#
# Sourced, not run. Needs bash 4+, awk, and (for the cluster helpers) curl, jq.

# ---- judging (pure: no cluster, no network) -------------------------------

# Per closed window of $1 ms, the fewest blocks any peer made in it, one per
# line. A window closes at the first sample at least $1 ms after it opened; the
# tail that never closes is not judged. A peer that reads 0 at a window's end
# makes the window's count negative, so an unreadable peer can never pass one.
scale_windows_from_trace() { # window_ms trace_file
  awk -v w="$1" '
    NF < 2 { next }
    !started { t0 = $1; for (i = 2; i <= NF; i++) h0[i] = $i; n = NF; started = 1; next }
    NF != n { print "trace: sample with " NF - 1 " peers, expected " n - 1 > "/dev/stderr"; bad = 1; exit }
    $1 - t0 >= w {
      fewest = ""
      for (i = 2; i <= NF; i++) {
        d = ($i > 0 ? $i - h0[i] : -1)
        if (fewest == "" || d < fewest) fewest = d
      }
      print fewest
      t0 = $1
      for (i = 2; i <= NF; i++) h0[i] = $i
    }
    END { if (bad) exit 1 }
  ' "$2"
}

# The longest stretch, in ms, in which ONE peer's head did not move, taken over
# every peer (the worst peer), including the stretch still open at the last
# sample. Sampling adds at most one sample interval of error.
scale_worst_peer_gap_ms() { # trace_file
  awk '
    NF < 2 { next }
    !started { for (i = 2; i <= NF; i++) { last_t[i] = $1; last_h[i] = $i } n = NF; started = 1; tend = $1; next }
    {
      tend = $1
      for (i = 2; i <= NF; i++) {
        if ($i > 0 && $i > last_h[i]) {
          g = $1 - last_t[i]; if (g > best) best = g
          last_t[i] = $1; last_h[i] = $i
        }
      }
    }
    END {
      for (i = 2; i <= n; i++) { g = tend - last_t[i]; if (g > best) best = g }
      print best + 0
    }
  ' "$1"
}

# The longest stretch, in ms, in which no peer at all moved (the chain-level
# stall, as opposed to one slow peer).
scale_chain_gap_ms() { # trace_file
  awk '
    NF < 2 { next }
    {
      top = 0
      for (i = 2; i <= NF; i++) if ($i > top) top = $i
      if (!started) { last_t = $1; last_top = top; started = 1; tend = $1; next }
      tend = $1
      if (top > last_top) { g = $1 - last_t; if (g > best) best = g; last_t = $1; last_top = top }
    }
    END { g = tend - last_t; if (g > best) best = g; print best + 0 }
  ' "$1"
}

# "judged empty fewest" over a list of per-window counts.
scale_count_windows() { # min_blocks count...
  local min="$1" judged=0 empty=0 fewest="" c
  shift
  for c in "$@"; do
    judged=$((judged + 1))
    [[ "$c" -lt "$min" ]] && empty=$((empty + 1))
    if [[ -z "$fewest" || "$c" -lt "$fewest" ]]; then fewest="$c"; fi
  done
  echo "$judged $empty ${fewest:-n/a}"
}

# The verdict on one catch-up, printed as reasons; returns 1 on failure.
#
#   kind      statesync | replay
#   mode      validator | nonvalidator
#   judged    windows that closed during the catch-up
#   empty     of those, how many had fewer than the minimum blocks
#   gap_ms    worst-peer gap during the catch-up
#   catchup_ms   how long the catch-up took (victim launch to caught up)
#   max_gap_s    SYNC_STALL_MAX_SECS; for a validator replay, empty means "the
#                documented envelope": the whole catch-up plus slack_s
#   slack_s      SCALE_RECOVERY_SECS
#   recovered    1 if the peers made a block within slack_s after the catch-up
#   allow_short  1 to accept a catch-up that closed no window (proves nothing)
#
# The two modes prove different things and are judged differently:
#  - nonvalidator: a node with no stake is never polled, so its catch-up must
#    cost the validators NOTHING: zero empty windows, and the gap bound.
#  - validator: a syncing or bootstrapping validator drops MetalGo's polls and
#    the others stall; that is documented MetalGo behaviour this repo cannot
#    remove. Empty windows are reported, not failed. What fails is a stall
#    outside the documented envelope (longer than the bound) or a chain that
#    does not come back once the node has caught up.
scale_verdict() {
  local kind="$1" mode="$2" judged="$3" empty="$4" gap_ms="$5" catchup_ms="$6"
  local max_gap_s="$7" slack_s="$8" recovered="$9" allow_short="${10}"
  local ok=0 bound_ms bound_why
  case "$kind" in statesync|replay) ;; *) echo "verdict: unknown kind '$kind'"; return 1 ;; esac
  # `removed` is the real operator procedure (RemoveSubnetValidatorTx, then
  # catch up holding no stake): judged exactly like `nonvalidator` (zero
  # empty windows, Paul E03b: two syncs and a 233 s replay, 0 empty), but
  # named separately so a table never confuses it with the emulation.
  case "$mode" in validator|nonvalidator|removed) ;; *) echo "verdict: unknown mode '$mode'"; return 1 ;; esac

  if [[ "$judged" -lt 1 ]]; then
    echo "verdict: the catch-up closed NO window, so nothing was judged"
    if [[ "$allow_short" == 1 ]]; then
      echo "verdict: accepted only because short catch-ups are allowed; this run proves nothing"
    else
      ok=1
    fi
  fi

  if [[ "$kind" == replay && "$mode" == validator && -z "$max_gap_s" ]]; then
    bound_ms=$((catchup_ms + slack_s * 1000))
    bound_why="the whole replay (${catchup_ms} ms) plus ${slack_s} s: the rehearsal measured a stall for the full length of each replay"
  else
    bound_ms=$(( ${max_gap_s:-30} * 1000 ))
    bound_why="SYNC_STALL_MAX_SECS=${max_gap_s:-30}"
  fi
  if [[ "$gap_ms" -gt "$bound_ms" ]]; then
    echo "verdict: FAIL a peer made no block for ${gap_ms} ms, over the bound of ${bound_ms} ms ($bound_why)"
    ok=1
  else
    echo "verdict: longest peer gap ${gap_ms} ms, within ${bound_ms} ms ($bound_why)"
  fi

  if [[ "$mode" == nonvalidator || "$mode" == removed ]]; then
    if [[ "$empty" -gt 0 ]]; then
      echo "verdict: FAIL $empty of $judged window(s) empty while a stake-less node ($mode) caught up; a node with no stake is never polled, so this must be zero"
      ok=1
    else
      echo "verdict: no empty window in $judged while a stake-less node ($mode) caught up"
    fi
  else
    if [[ "$empty" -gt 0 ]]; then
      echo "verdict: NOTE $empty of $judged window(s) empty while a validator caught up: the documented MetalGo validator stall, measured, not fixed"
    else
      echo "verdict: no empty window in $judged while a validator caught up (the stall did not show at this size)"
    fi
  fi

  if [[ "$recovered" != 1 ]]; then
    echo "verdict: FAIL the peers made no block in the ${slack_s} s after the node caught up: the stall did not end with the catch-up"
    ok=1
  fi
  return "$ok"
}

# The state a window needs at the measured rate, in MB.
scale_needed_mb() { # moved_bytes catchup_ms window_s
  awk -v b="$1" -v ms="$2" -v w="$3" 'BEGIN { if (ms < 1) ms = 1; printf "%d", (b / 1048576) * (w * 1000 / ms) }'
}

# ---- cluster helpers --------------------------------------------------------

scale_now_ms() {
  # GNU date has %N; macOS date does not. python3 is on every runner we use.
  local t
  t="$(date +%s%3N 2>/dev/null)"
  if [[ "$t" =~ ^[0-9]+$ ]]; then echo "$t"; else python3 -c 'import time; print(int(time.time()*1000))'; fi
}

scale_rpc() { # url body
  curl --fail --silent --max-time 10 -X POST "$1" -H 'content-type: application/json' -d "$2"
}

scale_head_of() { # rpc url -> head or 0
  scale_rpc "$1" '{"jsonrpc":"2.0","id":1,"method":"pulsevm.getInfo","params":{}}' 2>/dev/null \
    | jq -er '.result.head_block_num' 2>/dev/null || echo 0
}

# Directories of every running node, one per line, as "<name> <dir>", found
# from the MetalGo processes' own command lines (independent of where the
# runner put its root data dir).
scale_running_nodes() {
  ps -eo args | grep -oE '[^ =]*/[A-Za-z0-9_-]+/configs' | grep -v grep \
    | sed -E 's#/configs$##' | sort -u | while IFS= read -r dir; do
      echo "$(basename "$dir") $dir"
    done
}

scale_node_pid() { # name
  ps -eo pid,args | grep "[m]etalgo.*/$1/configs" | head -1 | awk '{print $1}'
}

scale_node_cmd() { # name
  ps -eo pid,args | grep "[m]etalgo.*/$1/configs" | head -1 | sed -E 's/^ *[0-9]+ //'
}

scale_http_port() { # node dir
  jq -er '.["http-port"]' "$1/configs/config.json" 2>/dev/null \
    || jq -er '.["http-port"]' "$1/configs/flags.json" 2>/dev/null
}

# The PulseVM chain: prints "<blockchain id> <subnet id>" as the P-chain reports
# them on the node at port $1, picking the chain that answers pulsevm.getInfo.
scale_chain_ids() { # http port
  local port="$1" rows id subnet
  rows="$(scale_rpc "http://127.0.0.1:$port/ext/P" '{"jsonrpc":"2.0","id":1,"method":"platform.getBlockchains","params":{}}' \
    | jq -r '.result.blockchains[]? | "\(.id) \(.subnetID)"' 2>/dev/null)" || return 1
  while read -r id subnet; do
    [[ -n "$id" ]] || continue
    if [[ "$(scale_head_of "http://127.0.0.1:$port/ext/bc/$id/rpc")" -gt 0 ]]; then
      echo "$id $subnet"
      return 0
    fi
  done <<<"$rows"
  return 1
}

# How many times $2 appears in all of the node's logs.
scale_log_count() { # node dir, text
  local total=0 n f
  while IFS= read -r f; do
    n="$(grep -c -- "$2" "$f" 2>/dev/null || true)"
    total=$((total + ${n:-0}))
  done < <(find "$1" -name '*.log' 2>/dev/null)
  echo "$total"
}

# ---- self-test --------------------------------------------------------------

# The per-window counts are word-split on purpose: one argument per window.
# shellcheck disable=SC2046
scale_self_test() {
  local failures=0 dir
  dir="$(mktemp -d "${TMPDIR:-/tmp}/scale-self-test.XXXXXX")"
  # shellcheck disable=SC2064
  trap "rm -rf -- '$dir'" RETURN
  same() { # what, got, want
    if [[ "$2" == "$3" ]]; then echo "self-test ok: $1"; else echo "self-test FAIL: $1 (got '$2', want '$3')" >&2; failures=$((failures + 1)); fi
  }
  verdict() { # what, want exit, args...
    local what="$1" want="$2" got=0 out
    shift 2
    out="$(scale_verdict "$@")" || got=1
    if [[ "$got" == "$want" ]]; then echo "self-test ok: $what"; else
      echo "self-test FAIL: $what (wanted exit $want, got $got)" >&2; printf '%s\n' "$out" >&2; failures=$((failures + 1)); fi
  }

  # A healthy three-peer chain at about two blocks a second, sampled every 500 ms
  # for 12 s: every 3 s window has blocks on every peer.
  awk 'BEGIN { for (t = 0; t <= 12000; t += 500) printf "%d %d %d %d\n", 1000000 + t, 100 + t/500, 100 + t/500, 99 + t/500 }' >"$dir/healthy"
  same "healthy trace closes four 3 s windows" "$(scale_windows_from_trace 3000 "$dir/healthy" | wc -l | tr -d ' ')" 4
  same "healthy windows are never empty" "$(scale_count_windows 1 $(scale_windows_from_trace 3000 "$dir/healthy"))" "4 0 6"
  same "healthy worst-peer gap is one sample" "$(scale_worst_peer_gap_ms "$dir/healthy")" 500

  # The rehearsal's validator stall, at CI scale: the peers make their last
  # block at 1.5 s and the next at 9.5 s of a 12 s sync. That covers the two
  # middle 3 s windows completely. (Ending it at 9.0 s would put the first new
  # block on a window boundary and leave only one window empty: how many windows
  # a stall empties depends on where it falls, which is why the gap is reported
  # as well.)
  awk 'BEGIN { h = 100; for (t = 0; t <= 12000; t += 500) { if (t < 2000 || t >= 9500) h++; printf "%d %d %d %d\n", 2000000 + t, h, h, h } }' >"$dir/stall8"
  same "an 8 s stall gives two empty 3 s windows" "$(scale_count_windows 1 $(scale_windows_from_trace 3000 "$dir/stall8"))" "4 2 0"
  same "the 8 s stall is measured as such" "$(scale_worst_peer_gap_ms "$dir/stall8")" 8000
  same "the chain-level gap agrees" "$(scale_chain_gap_ms "$dir/stall8")" 8000

  # One peer stuck while the others move: the window must count that peer.
  awk 'BEGIN { for (t = 0; t <= 6000; t += 500) printf "%d %d %d\n", 3000000 + t, 100 + t/500, 100 }' >"$dir/onestuck"
  same "one stuck peer empties every window" "$(scale_count_windows 1 $(scale_windows_from_trace 3000 "$dir/onestuck"))" "2 2 0"
  same "one stuck peer is the worst-peer gap" "$(scale_worst_peer_gap_ms "$dir/onestuck")" 6000
  same "but the chain itself did not stop" "$(scale_chain_gap_ms "$dir/onestuck")" 500

  # An unreadable head (0) must never pass a window.
  printf '%s\n' "4000000 100 100" "4001000 101 101" "4002000 102 102" "4003000 103 0" >"$dir/unreadable"
  same "an unreadable peer makes the window negative" "$(scale_windows_from_trace 3000 "$dir/unreadable")" -1

  # A sync shorter than the window closes nothing.
  printf '%s\n' "5000000 10 10" "5001000 12 12" "5002000 14 14" >"$dir/short"
  same "a 2 s catch-up closes no 3 s window" "$(scale_windows_from_trace 3000 "$dir/short" | wc -l | tr -d ' ')" 0

  # A sample with the wrong number of peers is refused, not judged.
  printf '%s\n' "6000000 1 1" "6001000 2" >"$dir/ragged"
  if scale_windows_from_trace 500 "$dir/ragged" >/dev/null 2>&1; then
    echo "self-test FAIL: a ragged trace was accepted" >&2; failures=$((failures + 1))
  else echo "self-test ok: a ragged trace is refused"; fi

  #                                                kind      mode         judged empty gap   catchup max slack rec short
  verdict "non-validator sync with no empty window passes"     0 statesync nonvalidator 4 0  500   12000 30 30 1 0
  verdict "non-validator sync with ONE empty window fails"     1 statesync nonvalidator 4 1  3500  12000 30 30 1 0
  verdict "validator sync stall inside 30 s passes, reported"  0 statesync validator    4 2  7500  12000 30 30 1 0
  verdict "validator sync stall over 30 s fails"               1 statesync validator    9 8  31000 40000 30 30 1 0
  verdict "zero windows judged fails"                          1 statesync validator    0 0  0     2000  30 30 1 0
  verdict "zero windows judged passes only when allowed"       0 statesync validator    0 0  0     2000  30 30 1 1
  verdict "a chain that stays stalled after catch-up fails"    1 statesync validator    4 1  5000  12000 30 30 0 0
  verdict "validator replay stalled for its whole 77 s passes" 0 replay    validator    7 7  77000 77000 "" 30 1 0
  verdict "validator replay stall far past the replay fails"   1 replay    validator    7 7  140000 77000 "" 30 1 0
  verdict "validator replay with an explicit 30 s cap fails"   1 replay    validator    7 7  77000 77000 30 30 1 0
  verdict "non-validator replay with no empty window passes"   0 replay    nonvalidator 23 0 600  233000 30 30 1 0
  verdict "non-validator replay with an empty window fails"    1 replay    nonvalidator 23 1 4000 233000 30 30 1 0
  verdict "removed sync with no empty window passes (E03b)"    0 statesync removed      4 0  500   12000 30 30 1 0
  verdict "removed sync with ONE empty window fails (E03b)"    1 statesync removed      4 1  3500  12000 30 30 1 0
  verdict "removed ~4100-block replay, 0 empty, passes (E04)"  0 replay    removed      40 0 600  271000 30 30 1 0
  verdict "dual-restart peer gap of 31 s fails E01's 30 s bound" 1 statesync validator  4 2 31000 12000 30 30 1 0
  verdict "an unknown mode is refused"                         1 replay    observer     3 0  0     9000  30 30 1 0

  same "state a 10 s window needs at the rehearsal's rate (2 GB in 37 s)" "$(scale_needed_mb 2147483648 37000 10)" 553
  same "and a 3 s window" "$(scale_needed_mb 2147483648 37000 3)" 166

  [[ "$failures" == 0 ]] || { echo "scale self-test: $failures failure(s)" >&2; return 1; }
  echo "scale self-test passed"
}
