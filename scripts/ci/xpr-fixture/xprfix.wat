;; XPR-shaped synthetic fixture contract (PKG-1). Written for this repository:
;; no third-party code. It reproduces the ROW SHAPES the real XPR system, token
;; and test contracts leave in chainbase. It does not reproduce their logic.
;;
;; One module, deployed on eosio (system shapes), eosio.token (token shapes) and
;; xprfixtest (multi-index shapes). Every action is dispatched by name and only
;; runs when code == receiver. Notifications are ignored, so plain accounts that
;; receive a transfer notification get a receipt and nothing else.
;;
;; Actions (little-endian, fixed layout; names as u64):
;;   regprod   owner u64, votes f64, public_key (K1), url (<=127 bytes)
;;             -> eosio/eosio/producers row in the exact Leap 5.0.3 producer_info
;;                layout the importer decodes (owner, total_votes, K1 key,
;;                is_active=1, url, unpaid_blocks=0, last_claim_time=0,
;;                location=0) plus a float64 secondary index row keyed like
;;                eosio.system's by_votes (-total_votes) -> contract_index_double
;;   setvotes  owner u64, votes f64       rewrite total_votes and its index row
;;   vote      voter u64, producer u64, weight f64   require_auth(voter); voters row
;;   setalimits account u64, ram i64, net i64, cpu i64   set_resource_limits (privileged)
;;   setparams <packed chain_config v0>   set_blockchain_parameters_packed (privileged)
;;   defer     sender_id u64, trx bytes (varuint len + packed transaction)
;;             send_deferred, payer = receiver
;;             -> a generated_transaction row while the delay runs
;;   mark      (no data)  counter row marks/0 += 1, so a deferred run is countable
;;   idxstore  id u64, d f64, ld f128[16]  primary row + double + long-double index
;;   issue     to u64, amount i64          balance += amount
;;   transfer  from u64, to u64, amount i64 [, memo ignored]
;;             require_auth(from), notify from and to, "overdrawn balance" on underflow
;;   activate  feature_digest (32 bytes)  preactivate_feature (privileged)
;;   note      (anything)  no-op, used for the burst into block H
;;
;; No float instructions are used: f64/f128 values are moved as bytes and the
;; by_votes sign is flipped with an integer xor, so execution is identical on
;; every runtime.
(module
  (import "env" "action_data_size" (func $data_size (result i32)))
  (import "env" "read_action_data" (func $read_data (param i32 i32) (result i32)))
  (import "env" "require_auth" (func $require_auth (param i64)))
  (import "env" "require_recipient" (func $require_recipient (param i64)))
  (import "env" "eosio_assert" (func $assert (param i32 i32)))
  (import "env" "db_store_i64" (func $store (param i64 i64 i64 i64 i32 i32) (result i32)))
  (import "env" "db_find_i64" (func $find (param i64 i64 i64 i64) (result i32)))
  (import "env" "db_get_i64" (func $get (param i32 i32 i32) (result i32)))
  (import "env" "db_update_i64" (func $update (param i32 i64 i32 i32)))
  (import "env" "db_idx_double_store" (func $dbl_store (param i64 i64 i64 i64 i32) (result i32)))
  (import "env" "db_idx_double_find_primary"
    (func $dbl_find_primary (param i64 i64 i64 i32 i64) (result i32)))
  (import "env" "db_idx_double_update" (func $dbl_update (param i32 i64 i32)))
  (import "env" "db_idx_long_double_store" (func $ld_store (param i64 i64 i64 i64 i32) (result i32)))
  (import "env" "set_resource_limits" (func $set_limits (param i64 i64 i64 i64)))
  (import "env" "set_blockchain_parameters_packed" (func $set_params (param i32 i32)))
  (import "env" "send_deferred" (func $send_deferred (param i32 i64 i32 i32 i32)))
  (import "env" "preactivate_feature" (func $preactivate (param i32)))

  ;; Layout of page 0:
  ;;   16..     assertion messages
  ;;   256..    row being built or read (<= 240 bytes)
  ;;   512..    secondary key scratch (16 bytes)
  ;;   600..    uint128 sender id
  ;;   640..    8-byte counter / balance row
  ;;   1024..   action data (<= 60 KiB)
  (memory (export "memory") 1)
  (data (i32.const 16) "overdrawn balance\00")
  (data (i32.const 48) "producer row missing\00")
  (data (i32.const 80) "action data too large\00")
  (data (i32.const 112) "bad action data\00")

  ;; Byte copy (no bulk-memory: Leap 5 accepts MVP wasm only).
  (func $copy (param $dst i32) (param $src i32) (param $n i32)
    (local $i i32)
    (block $done (loop $next
      (br_if $done (i32.ge_u (local.get $i) (local.get $n)))
      (i32.store8 (i32.add (local.get $dst) (local.get $i))
        (i32.load8_u (i32.add (local.get $src) (local.get $i))))
      (local.set $i (i32.add (local.get $i) (i32.const 1)))
      (br $next))))

  (func $need (param $want i32) (param $size i32)
    (call $assert (i32.ge_u (local.get $size) (local.get $want)) (i32.const 112)))

  ;; eosio.token::accounts row: an asset (amount + the canonical 4,XPR symbol).
  (func $add_balance (param $self i64) (param $owner i64) (param $delta i64)
    (local $itr i32)
    (local.set $itr (call $find (local.get $self) (local.get $owner)
      (i64.const 3607749779137757184) (i64.const 0)))
    (if (i32.lt_s (local.get $itr) (i32.const 0))
      (then
        (call $assert (i64.ge_s (local.get $delta) (i64.const 0)) (i32.const 16))
        (i64.store (i32.const 640) (local.get $delta))
        (i64.store (i32.const 648) (i64.const 1380997124)) ;; precision 4, XPR
        (drop (call $store (local.get $owner) (i64.const 3607749779137757184)
          (local.get $self) (i64.const 0) (i32.const 640) (i32.const 16))))
      (else
        (drop (call $get (local.get $itr) (i32.const 640) (i32.const 16)))
        (i64.store (i32.const 640) (i64.add (i64.load (i32.const 640)) (local.get $delta)))
        (call $assert (i64.ge_s (i64.load (i32.const 640)) (i64.const 0)) (i32.const 16))
        (call $update (local.get $itr) (local.get $self) (i32.const 640) (i32.const 16)))))

  (func (export "apply") (param $receiver i64) (param $code i64) (param $action i64)
    (local $size i32) (local $len i32) (local $itr i32) (local $url i32) (local $i i32)
    (if (i64.ne (local.get $code) (local.get $receiver)) (then (return)))
    ;; The harness has no real system contract. Keep its synthetic producer
    ;; schedule ticking without parsing Leap's onblock payload as fixture data.
    (if (i64.eq (local.get $action) (i64.const -6571004597979054080)) (then (return)))
    (local.set $size (call $data_size))
    (call $assert (i32.le_u (local.get $size) (i32.const 61440)) (i32.const 80))
    (if (i32.gt_u (local.get $size) (i32.const 0))
      (then (drop (call $read_data (i32.const 1024) (local.get $size)))))

    ;; regprod
    (if (i64.eq (local.get $action) (i64.const -5000864957475061760))
      (then
        (call $need (i32.const 51) (local.get $size))
        ;; The ABI public_key starts with a one-byte key-type tag. Require K1,
        ;; copy the following 33 compressed-key bytes, then read the one-byte
        ;; string length (valid here because URLs are capped below 128 bytes).
        (call $assert (i32.eqz (i32.load8_u (i32.const 1040))) (i32.const 112))
        (local.set $url (i32.load8_u (i32.const 1074)))
        (call $assert (i32.lt_u (local.get $url) (i32.const 128)) (i32.const 112))
        (call $need (i32.add (i32.const 51) (local.get $url)) (local.get $size))
        (i64.store (i32.const 256) (i64.load (i32.const 1024)))          ;; owner
        (i64.store (i32.const 264) (i64.load (i32.const 1032)))          ;; total_votes
        (i32.store8 (i32.const 272) (i32.const 0))                       ;; key type K1
        (call $copy (i32.const 273) (i32.const 1041) (i32.const 33))    ;; key
        (i32.store8 (i32.const 306) (i32.const 1))                       ;; is_active
        (i32.store8 (i32.const 307) (local.get $url))                    ;; url length
        (call $copy (i32.const 308) (i32.const 1075) (local.get $url))  ;; url
        (local.set $len (i32.add (i32.const 308) (local.get $url)))
        ;; unpaid_blocks u32, last_claim_time i64, location u16: all zero
        (local.set $i (i32.const 0))
        (block $z (loop $zl
          (br_if $z (i32.ge_u (local.get $i) (i32.const 14)))
          (i32.store8 (i32.add (local.get $len) (local.get $i)) (i32.const 0))
          (local.set $i (i32.add (local.get $i) (i32.const 1)))
          (br $zl)))
        (local.set $len (i32.sub (i32.add (local.get $len) (i32.const 14)) (i32.const 256)))
        (local.set $itr (call $find (local.get $receiver) (local.get $receiver)
          (i64.const -5915305344019464192) (i64.load (i32.const 1024))))
        (if (i32.lt_s (local.get $itr) (i32.const 0))
          (then
            (drop (call $store (local.get $receiver) (i64.const -5915305344019464192)
              (local.get $receiver) (i64.load (i32.const 1024)) (i32.const 256) (local.get $len))))
          (else
            (call $update (local.get $itr) (local.get $receiver) (i32.const 256) (local.get $len))))
        (i64.store (i32.const 512)
          (i64.xor (i64.load (i32.const 1032)) (i64.const 0x8000000000000000)))
        (local.set $itr (call $dbl_find_primary (local.get $receiver) (local.get $receiver)
          (i64.const -5915305344019464192) (i32.const 512) (i64.load (i32.const 1024))))
        (if (i32.lt_s (local.get $itr) (i32.const 0))
          (then
            (drop (call $dbl_store (local.get $receiver) (i64.const -5915305344019464192)
              (local.get $receiver) (i64.load (i32.const 1024)) (i32.const 512))))
          (else
            (call $dbl_update (local.get $itr) (local.get $receiver) (i32.const 512))))
        (return)))

    ;; setvotes
    (if (i64.eq (local.get $action) (i64.const -4416981865089466368))
      (then
        (call $need (i32.const 16) (local.get $size))
        (local.set $itr (call $find (local.get $receiver) (local.get $receiver)
          (i64.const -5915305344019464192) (i64.load (i32.const 1024))))
        (call $assert (i32.ge_s (local.get $itr) (i32.const 0)) (i32.const 48))
        (local.set $len (call $get (local.get $itr) (i32.const 256) (i32.const 240)))
        (i64.store (i32.const 264) (i64.load (i32.const 1032)))
        (call $update (local.get $itr) (local.get $receiver) (i32.const 256) (local.get $len))
        (local.set $itr (call $dbl_find_primary (local.get $receiver) (local.get $receiver)
          (i64.const -5915305344019464192) (i32.const 512) (i64.load (i32.const 1024))))
        (call $assert (i32.ge_s (local.get $itr) (i32.const 0)) (i32.const 48))
        (i64.store (i32.const 512)
          (i64.xor (i64.load (i32.const 1032)) (i64.const 0x8000000000000000)))
        (call $dbl_update (local.get $itr) (local.get $receiver) (i32.const 512))
        (return)))

    ;; vote
    (if (i64.eq (local.get $action) (i64.const -2507766120631500800))
      (then
        (call $need (i32.const 24) (local.get $size))
        (call $require_auth (i64.load (i32.const 1024)))
        (local.set $itr (call $find (local.get $receiver) (local.get $receiver)
          (i64.const -2507753063930920960) (i64.load (i32.const 1024))))
        ;; Leap eosio::voter_info row layout: owner, proxy, producers vector,
        ;; staked, last_vote_weight, proxied_vote_weight, is_proxy, flags1,
        ;; reserved2, reserved3. The synthetic row chooses one producer and
        ;; leaves stake/proxy accounting zero; this preserves the ABI shape.
        (i64.store (i32.const 256) (i64.load (i32.const 1024)))
        (i64.store (i32.const 264) (i64.const 0))
        (i32.store8 (i32.const 272) (i32.const 1))
        (i64.store (i32.const 273) (i64.load (i32.const 1032)))
        (i64.store (i32.const 281) (i64.const 0))
        (call $copy (i32.const 289) (i32.const 1040) (i32.const 8))
        (i64.store (i32.const 297) (i64.const 0))
        (i32.store8 (i32.const 305) (i32.const 0))
        (i32.store (i32.const 306) (i32.const 0))
        (i32.store (i32.const 310) (i32.const 0))
        (i64.store (i32.const 314) (i64.const 0))
        (if (i32.lt_s (local.get $itr) (i32.const 0))
          (then (drop (call $store (local.get $receiver) (i64.const -2507753063930920960)
            (local.get $receiver) (i64.load (i32.const 1024)) (i32.const 256) (i32.const 66))))
          (else (call $update (local.get $itr) (local.get $receiver) (i32.const 256) (i32.const 66))))
        (return)))

    ;; setalimits
    (if (i64.eq (local.get $action) (i64.const -4417353135101706240))
      (then
        (call $need (i32.const 32) (local.get $size))
        (call $set_limits (i64.load (i32.const 1024)) (i64.load (i32.const 1032))
          (i64.load (i32.const 1040)) (i64.load (i32.const 1048)))
        (return)))

    ;; setparams
    (if (i64.eq (local.get $action) (i64.const -4417095151382429696))
      (then
        (call $need (i32.const 1) (local.get $size))
        (call $set_params (i32.const 1024) (local.get $size))
        (return)))

    ;; defer
    (if (i64.eq (local.get $action) (i64.const 5374671771557429248))
      (then
        (call $need (i32.const 9) (local.get $size))
        (i64.store (i32.const 600) (i64.load (i32.const 1024)))
        (i64.store (i32.const 608) (i64.const 0))
        ;; trx is an ABI `bytes`: varuint length at 1032, then the packed trx.
        (local.set $i (i32.const 1032)) (local.set $len (i32.const 0)) (local.set $url (i32.const 0))
        (block $v (loop $vl
          (call $need (i32.add (i32.sub (local.get $i) (i32.const 1024)) (i32.const 1)) (local.get $size))
          (local.set $itr (i32.load8_u (local.get $i)))
          (local.set $len (i32.or (local.get $len)
            (i32.shl (i32.and (local.get $itr) (i32.const 127)) (local.get $url))))
          (local.set $i (i32.add (local.get $i) (i32.const 1)))
          (local.set $url (i32.add (local.get $url) (i32.const 7)))
          (br_if $v (i32.eqz (i32.and (local.get $itr) (i32.const 128))))
          (br $vl)))
        (call $need (i32.add (i32.sub (local.get $i) (i32.const 1024)) (local.get $len)) (local.get $size))
        (call $send_deferred (i32.const 600) (local.get $receiver) (local.get $i)
          (local.get $len) (i32.const 0))
        (return)))

    ;; mark
    (if (i64.eq (local.get $action) (i64.const -7949134817285636096))
      (then
        (local.set $itr (call $find (local.get $receiver) (local.get $receiver)
          (i64.const -7949121623146102784) (i64.const 0)))
        (if (i32.lt_s (local.get $itr) (i32.const 0))
          (then
            (i64.store (i32.const 640) (i64.const 1))
            (drop (call $store (local.get $receiver) (i64.const -7949121623146102784)
              (local.get $receiver) (i64.const 0) (i32.const 640) (i32.const 8))))
          (else
            (drop (call $get (local.get $itr) (i32.const 640) (i32.const 8)))
            (i64.store (i32.const 640) (i64.add (i64.load (i32.const 640)) (i64.const 1)))
            (call $update (local.get $itr) (local.get $receiver) (i32.const 640) (i32.const 8))))
        (return)))

    ;; idxstore
    (if (i64.eq (local.get $action) (i64.const 8249341979956084736))
      (then
        (call $need (i32.const 32) (local.get $size))
        (drop (call $store (local.get $receiver) (i64.const -7592058520560730112)
          (local.get $receiver) (i64.load (i32.const 1024)) (i32.const 1024) (i32.const 32)))
        (drop (call $dbl_store (local.get $receiver) (i64.const -7592058520560730112)
          (local.get $receiver) (i64.load (i32.const 1024)) (i32.const 1032)))
        (drop (call $ld_store (local.get $receiver) (i64.const -7592058520560730112)
          (local.get $receiver) (i64.load (i32.const 1024)) (i32.const 1040)))
        (return)))

    ;; issue
    (if (i64.eq (local.get $action) (i64.const 8516769789752901632))
      (then
        (call $need (i32.const 16) (local.get $size))
        (call $add_balance (local.get $receiver) (i64.load (i32.const 1024)) (i64.load (i32.const 1032)))
        (return)))

    ;; transfer
    (if (i64.eq (local.get $action) (i64.const -3617168760277827584))
      (then
        (call $need (i32.const 24) (local.get $size))
        (call $assert (i64.gt_s (i64.load (i32.const 1040)) (i64.const 0)) (i32.const 112))
        (call $require_auth (i64.load (i32.const 1024)))
        (call $require_recipient (i64.load (i32.const 1024)))
        (call $require_recipient (i64.load (i32.const 1032)))
        (call $add_balance (local.get $receiver) (i64.load (i32.const 1024))
          (i64.sub (i64.const 0) (i64.load (i32.const 1040))))
        (call $add_balance (local.get $receiver) (i64.load (i32.const 1032)) (i64.load (i32.const 1040)))
        (return)))

    ;; activate
    (if (i64.eq (local.get $action) (i64.const 3617214701412286464))
      (then
        (call $need (i32.const 32) (local.get $size))
        (call $preactivate (i32.const 1024))
        (return)))

    ;; note and everything else (onblock, native-action hooks on eosio): no-op
  )
)
