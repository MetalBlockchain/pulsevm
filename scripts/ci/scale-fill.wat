;; Grows contract state cheaply, for the scale and fault CI jobs.
;;
;; A state sync only outlasts a stall-check window when there is a lot of state
;; to move (the rehearsal moved about 2 GB in 37 s). Sending that state as action
;; data would put every byte in the block log as well and cap each transaction at
;; the 512 KB net limit. This contract makes the bytes itself: a 20-byte action
;; writes ROWS rows of ROW_BYTES pseudo-random bytes each, so the state grows and
;; the block log does not. The bytes come from xorshift64 seeded by the row key,
;; so they do not compress and every node writes exactly the same rows.
;;
;; Action data, little endian, 20 bytes:
;;   u64 base       first primary key; row r is stored under base + r
;;   u32 rows       how many rows to write
;;   u32 row_bytes  bytes per row, 8 to 65536, rounded down to a multiple of 8
;;   u32 spin       extra passes over each row before it is stored (pure CPU,
;;                  used by the replay job to make blocks slow to apply)
;;
;; A key that already holds a row is updated in place, so the replay job can
;; rewrite the same few keys over and over without the state growing.
;; Rows live in code=receiver, scope 1, table 3, paid by the receiver.
(module
  (import "env" "action_data_size" (func $size (result i32)))
  (import "env" "read_action_data" (func $read (param i32 i32) (result i32)))
  (import "env" "db_find_i64" (func $find (param i64 i64 i64 i64) (result i32)))
  (import "env" "db_store_i64"
    (func $store (param i64 i64 i64 i64 i32 i32) (result i32)))
  (import "env" "db_update_i64" (func $update (param i32 i64 i32 i32)))
  ;; Page 0 holds the action data, page 1 the row being built.
  (memory (export "memory") 2)
  (func (export "apply") (param $receiver i64) (param $code i64) (param $action i64)
    (local $base i64) (local $rows i32) (local $bytes i32) (local $spin i32)
    (local $r i32) (local $pass i32) (local $off i32) (local $x i64)
    (local $key i64) (local $itr i32)
    ;; Ignore notifications: only an action sent to this contract writes.
    (if (i64.ne (local.get $code) (local.get $receiver)) (then (return)))
    (if (i32.ne (call $size) (i32.const 20)) (then (unreachable)))
    (drop (call $read (i32.const 0) (i32.const 20)))
    (local.set $base (i64.load (i32.const 0)))
    (local.set $rows (i32.load (i32.const 8)))
    (local.set $bytes (i32.and (i32.load (i32.const 12)) (i32.const -8)))
    (local.set $spin (i32.load (i32.const 16)))
    (if (i32.lt_u (local.get $bytes) (i32.const 8)) (then (unreachable)))
    (if (i32.gt_u (local.get $bytes) (i32.const 65536)) (then (unreachable)))
    (local.set $r (i32.const 0))
    (block $rows_done
      (loop $each_row
        (br_if $rows_done (i32.ge_u (local.get $r) (local.get $rows)))
        (local.set $key (i64.add (local.get $base) (i64.extend_i32_u (local.get $r))))
        ;; Never zero, or xorshift would stay at zero.
        (local.set $x
          (i64.or (i64.mul (i64.add (local.get $key) (i64.const 1))
                           (i64.const 0x9E3779B97F4A7C15))
                  (i64.const 1)))
        (local.set $pass (i32.const 0))
        (block $passes_done
          (loop $each_pass
            (br_if $passes_done (i32.gt_u (local.get $pass) (local.get $spin)))
            (local.set $off (i32.const 0))
            (block $fill_done
              (loop $each_word
                (br_if $fill_done (i32.ge_u (local.get $off) (local.get $bytes)))
                (local.set $x (i64.xor (local.get $x) (i64.shl (local.get $x) (i64.const 13))))
                (local.set $x (i64.xor (local.get $x) (i64.shr_u (local.get $x) (i64.const 7))))
                (local.set $x (i64.xor (local.get $x) (i64.shl (local.get $x) (i64.const 17))))
                (i64.store (i32.add (i32.const 65536) (local.get $off)) (local.get $x))
                (local.set $off (i32.add (local.get $off) (i32.const 8)))
                (br $each_word)))
            (local.set $pass (i32.add (local.get $pass) (i32.const 1)))
            (br $each_pass)))
        (local.set $itr
          (call $find (local.get $receiver) (i64.const 1) (i64.const 3) (local.get $key)))
        (if (i32.lt_s (local.get $itr) (i32.const 0))
          (then
            (drop (call $store (i64.const 1) (i64.const 3) (local.get $receiver)
              (local.get $key) (i32.const 65536) (local.get $bytes))))
          (else
            (call $update (local.get $itr) (local.get $receiver)
              (i32.const 65536) (local.get $bytes))))
        (local.set $r (i32.add (local.get $r) (i32.const 1)))
        (br $each_row)))))
