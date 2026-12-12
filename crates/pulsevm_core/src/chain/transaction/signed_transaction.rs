use std::collections::BTreeSet;

use pulsevm_constants::MAX_TRANSACTION_SIGNATURES;
use pulsevm_crypto::{
    AuthorityPublicKey,
    Bytes,
    ML_DSA_TRANSACTION_CONTEXT,
    MlDsaPrivateKey,
};
use pulsevm_error::ChainError;
use pulsevm_proc_macros::{
    NumBytes,
    Read,
    Write,
};
use pulsevm_serialization::Write;
use serde::Serialize;
use sha2::Digest as Sha2Digest;

use crate::{
    chain::{
        id::Id,
        protocol_features::{
            ProtocolExecutionContext,
            ProtocolFeature,
            ProtocolUpgradeSchedule,
        },
        transaction::transaction::Transaction,
        webassembly::cost,
    },
    crypto::{
        PrivateKey,
        PublicKey,
        Signature,
    },
};

#[derive(Debug, Clone, PartialEq, Eq, Read, Write, NumBytes, Serialize, Default)]
pub struct SignedTransaction {
    transaction: Transaction,
    // Signature order and duplicates are part of the packed transaction's
    // consensus bytes. Authorization derives its own unique recovered-key set.
    signatures: Vec<Signature>,
    context_free_data: Vec<Bytes>,
}

impl SignedTransaction {
    #[inline]
    pub fn new(
        transaction: Transaction,
        signatures: Vec<Signature>,
        context_free_data: Vec<Bytes>,
    ) -> Self {
        Self {
            transaction,
            signatures,
            context_free_data,
        }
    }

    pub fn transaction(&self) -> &Transaction {
        &self.transaction
    }

    pub fn signatures(&self) -> &[Signature] {
        &self.signatures
    }

    pub fn context_free_data(&self) -> &Vec<Bytes> {
        &self.context_free_data
    }

    /// Leap's `tx_duplicate_sig`.
    ///
    /// `transaction::get_signature_keys` asserts
    /// `allow_duplicate_keys || successful_insertion` on every recovery, and
    /// both of the paths that reach here want the strict form -- the flag exists
    /// upstream for callers that do not, and there are none here.
    fn duplicate_signature_key() -> ChainError {
        ChainError::TransactionError(
            "transaction includes more than one signature signed using the same key".to_string(),
        )
    }

    /// Reject an oversized signature set before hashing or recovering any key.
    fn check_signature_count(&self) -> Result<(), ChainError> {
        if self.signatures.len() > MAX_TRANSACTION_SIGNATURES {
            return Err(ChainError::TransactionError(format!(
                "transaction has {} signatures, exceeding the limit of {}",
                self.signatures.len(),
                MAX_TRANSACTION_SIGNATURES
            )));
        }
        Ok(())
    }

    #[must_use]
    #[inline]
    pub fn recovered_keys(&self, chain_id: &Id) -> Result<BTreeSet<PublicKey>, ChainError> {
        self.check_signature_count()?;
        let mut recovered_keys: BTreeSet<PublicKey> = BTreeSet::new();
        let digest = self
            .transaction
            .signing_digest(chain_id, &self.context_free_data)?;
        let digest = pulsevm_crypto::Digest(digest);

        for signature in self.signatures.iter() {
            let public_key = signature.recover_public_key(&digest)?;
            // Collapsing a duplicate silently is what let extra signatures ride
            // along: `all_keys_used()` still passed, while the NET billed for
            // them did not shrink. Reject instead, as Leap does.
            if !recovered_keys.insert(public_key) {
                return Err(Self::duplicate_signature_key());
            }
        }

        Ok(recovered_keys)
    }

    /// Recover all public-key variants supported by transaction signatures.
    #[must_use]
    #[inline]
    pub fn recovered_authority_keys(
        &self,
        chain_id: &Id,
    ) -> Result<BTreeSet<AuthorityPublicKey>, ChainError> {
        let protocol = ProtocolUpgradeSchedule::default()
            .execution_context(1)
            .map_err(|e| ChainError::TransactionError(e.to_string()))?;
        self.recovered_authority_keys_with_protocol(chain_id, protocol)
    }

    pub fn recovered_authority_keys_with_protocol(
        &self,
        chain_id: &Id,
        protocol: ProtocolExecutionContext,
    ) -> Result<BTreeSet<AuthorityPublicKey>, ChainError> {
        self.check_signature_protocol(protocol)?;
        self.check_signature_count()?;
        let mut recovered_keys = BTreeSet::new();
        let digest = self
            .transaction
            .signing_digest(chain_id, &self.context_free_data)?;
        let digest = pulsevm_crypto::Digest(digest);

        for signature in &self.signatures {
            // As in `recovered_keys`: a duplicate must be an error, not a
            // silent collapse. Failing here also stops the recovery loop at the
            // offending signature rather than paying for every remaining one.
            if !recovered_keys.insert(signature.recover_authority_key(&digest)?) {
                return Err(Self::duplicate_signature_key());
            }
        }

        Ok(recovered_keys)
    }

    /// Enforce activation during trusted replay too: a newer binary can decode
    /// an ML-DSA signature from a block produced before the feature activates.
    pub fn check_signature_protocol(
        &self,
        protocol: ProtocolExecutionContext,
    ) -> Result<(), ChainError> {
        if !protocol.feature_enabled(ProtocolFeature::MlDsa)
            && self
                .signatures
                .iter()
                .any(|signature| signature.ml_dsa_parameters().is_some())
        {
            return Err(ChainError::TransactionError(
                "ML-DSA signatures require protocol version 5".into(),
            ));
        }
        Ok(())
    }

    pub fn ml_dsa_cpu_usage(&self) -> Result<u64, ChainError> {
        let mut parameters = self
            .signatures
            .iter()
            .filter_map(Signature::ml_dsa_parameters)
            .peekable();
        // Historical receipt replay does not reapply modern signature limits
        // to legacy envelopes whose authorization was already trusted.
        if parameters.peek().is_none() {
            return Ok(0);
        }
        self.check_signature_count()?;
        Ok(parameters
            .map(|parameters| {
                cost::ml_dsa_verify(parameters, 32, ML_DSA_TRANSACTION_CONTEXT.len() as u64)
            })
            .sum())
    }

    pub fn sign_ml_dsa(mut self, key: &MlDsaPrivateKey, chain_id: &Id) -> Result<Self, ChainError> {
        let digest = self
            .transaction
            .signing_digest(chain_id, &self.context_free_data)?;
        let signature = key
            .sign(&digest, ML_DSA_TRANSACTION_CONTEXT)
            .map_err(|e| ChainError::TransactionError(e.to_string()))?;
        self.signatures.push(Signature::new_ml_dsa(signature));
        Ok(self)
    }

    #[inline]
    pub fn sign(mut self, private_key: &PrivateKey, chain_id: &Id) -> Result<Self, ChainError> {
        let digest = self
            .transaction
            .signing_digest(chain_id, &self.context_free_data)?;
        let signature = private_key.sign(&pulsevm_crypto::Digest(digest))?;
        self.signatures.push(signature);
        Ok(self)
    }
}

#[inline]
pub fn signing_digest(
    chain_id: &Id,
    trx_bytes: &Vec<u8>,
    cfd_bytes: &Vec<Bytes>,
) -> Result<[u8; 32], ChainError> {
    let cf_hash = if cfd_bytes.is_empty() {
        [0u8; 32]
    } else {
        let cfd_bytes = cfd_bytes.pack().map_err(|e| {
            ChainError::SerializationError(format!("failed to pack transaction: {}", e))
        })?;
        sha2::Sha256::digest(&cfd_bytes).into()
    };

    // main signing hash
    let mut hasher = sha2::Sha256::new();
    hasher.update(&chain_id.0);
    hasher.update(trx_bytes);
    hasher.update(&cf_hash);

    Ok(hasher.finalize().into())
}

#[cfg(test)]
mod tests {
    use std::{
        collections::BTreeSet,
        str::FromStr,
    };

    use base64::{
        Engine as _,
        engine::general_purpose::URL_SAFE_NO_PAD,
    };
    use p256::ecdsa::SigningKey;
    use pulsevm_crypto::{
        AuthorityPublicKey,
        Bytes,
        R1Signature,
        WebAuthnSignature,
    };
    use pulsevm_database::TimePointSec;
    use pulsevm_serialization::{
        Read,
        Write,
    };
    use sha2::{
        Digest as _,
        Sha256,
    };

    use crate::{
        crypto::{
            PrivateKey,
            Signature,
        },
        id::Id,
        transaction::{
            SignedTransaction,
            Transaction,
            TransactionHeader,
        },
    };
    use pulsevm_constants::MAX_TRANSACTION_SIGNATURES;
    use pulsevm_crypto::K1Signature;
    use secp256k1::{
        Message,
        SECP256K1,
        SecretKey,
    };

    /// A transaction with no actions, signed by `keys`.
    fn transaction_signed_by(sigs: Vec<Signature>) -> (SignedTransaction, Id) {
        let chain_id =
            Id::from_str("c8c4a47932fc0a938972f48f32489e7e91f024697e498ceb3d3c3afcf28f68b6")
                .unwrap();
        let tx = SignedTransaction::new(
            Transaction::new(
                TransactionHeader::new(TimePointSec::new(100), 1, 2, 4.into(), 3, 5.into()),
                vec![],
                vec![],
            ),
            sigs,
            vec![],
        );
        (tx, chain_id)
    }

    #[test]
    fn ml_dsa_transaction_signature_checks_activation_digest_and_duplicate_keys() {
        use crate::protocol_features::ProtocolUpgradeSchedule;
        use pulsevm_crypto::{
            MlDsaParameterSet,
            MlDsaPrivateKey,
        };
        let schedule = ProtocolUpgradeSchedule::from_upgrade_bytes(
            br#"{"protocol_upgrades":[{"protocol_version":5,"activation_height":100}]}"#,
        )
        .unwrap();
        for parameters in [
            MlDsaParameterSet::MlDsa44,
            MlDsaParameterSet::MlDsa65,
            MlDsaParameterSet::MlDsa87,
        ] {
            let key = MlDsaPrivateKey::from_seed(parameters, [31; 32]);
            let (transaction, chain_id) = transaction_signed_by(Vec::new());
            let transaction = transaction.sign_ml_dsa(&key, &chain_id).unwrap();
            assert!(
                transaction
                    .recovered_authority_keys_with_protocol(
                        &chain_id,
                        schedule.execution_context(99).unwrap()
                    )
                    .is_err()
            );
            for height in [100, 101] {
                assert_eq!(
                    transaction
                        .recovered_authority_keys_with_protocol(
                            &chain_id,
                            schedule.execution_context(height).unwrap()
                        )
                        .unwrap(),
                    BTreeSet::from([AuthorityPublicKey::from(key.public_key())])
                );
            }
            let signature = transaction.signatures[0].clone();
            let bytes = signature.pack().unwrap();
            let mut position = 0;
            assert_eq!(Signature::read(&bytes, &mut position).unwrap(), signature);
            assert_eq!(position, bytes.len());
            assert_eq!(
                Signature::from_str(&signature.to_string()).unwrap(),
                signature
            );
            let protocol = schedule.execution_context(100).unwrap();
            assert!(
                transaction
                    .recovered_authority_keys_with_protocol(&Id::new([7; 32]), protocol)
                    .is_err()
            );
            let mut tampered = transaction.clone();
            tampered.context_free_data.push(Bytes::from(vec![1]));
            assert!(
                tampered
                    .recovered_authority_keys_with_protocol(&chain_id, protocol)
                    .is_err()
            );
            let mut duplicate = transaction;
            duplicate.signatures.push(signature.clone());
            assert!(
                duplicate
                    .recovered_authority_keys_with_protocol(&chain_id, protocol)
                    .unwrap_err()
                    .to_string()
                    .contains("more than one signature")
            );
            duplicate.signatures = vec![signature; MAX_TRANSACTION_SIGNATURES + 1];
            assert!(
                duplicate
                    .ml_dsa_cpu_usage()
                    .unwrap_err()
                    .to_string()
                    .contains("exceeding the limit")
            );
        }
    }

    /// Two *distinct* canonical signatures over the same digest from the same
    /// key, which is what an attacker padding a transaction actually produces.
    ///
    /// `PrivateKey::sign` grinds a deterministic RFC6979 nonce, so it cannot
    /// yield two different signatures on its own; `..._with_noncedata` varies
    /// the nonce while staying inside RFC6979, exactly the case libsecp256k1
    /// documents it for.
    fn two_signatures_same_key(digest: &[u8; 32]) -> (Signature, Signature) {
        let secret = SecretKey::new(&mut secp256k1::rand::thread_rng());
        let msg = Message::from_digest(*digest);

        let mut made = Vec::new();
        for seed in 0u8..64 {
            let sig = SECP256K1.sign_ecdsa_recoverable_with_noncedata(&msg, &secret, &[seed; 32]);
            let (recid, compact) = sig.serialize_compact();
            let mut bytes = [0u8; 65];
            bytes[0] = 31 + i32::from(recid) as u8;
            bytes[1..].copy_from_slice(&compact);
            let k1 = K1Signature::from_compact65(&bytes);
            // Only canonical ones, so this test stays valid once the canonical
            // check lands on the recovery path.
            if k1.is_canonical() {
                made.push(Signature::new(k1));
                if made.len() == 2 {
                    break;
                }
            }
        }
        assert_eq!(made.len(), 2, "expected two canonical signatures");
        (made[0].clone(), made[1].clone())
    }

    /// Leap throws `tx_duplicate_sig` here. Collapsing the duplicate into a
    /// a set instead meant `all_keys_used()` still passed while the NET
    /// billed for the extra signatures did not shrink -- the amplification half
    /// of the signature-malleability censorship vector.
    #[test]
    fn duplicate_recovered_keys_are_rejected() {
        let (tx, chain_id) = transaction_signed_by(Vec::new());
        let digest = tx
            .transaction
            .signing_digest(&chain_id, &tx.context_free_data)
            .unwrap();

        let (first, second) = two_signatures_same_key(&digest);
        assert_ne!(
            first, second,
            "the two signatures must be distinct on the wire"
        );

        let mut sigs = Vec::new();
        sigs.push(first);
        sigs.push(second);
        assert_eq!(sigs.len(), 2, "both must survive wire-level dedup");

        let (padded, chain_id) = transaction_signed_by(sigs);

        let err = padded
            .recovered_authority_keys(&chain_id)
            .expect_err("two signatures recovering one key must be rejected");
        assert!(
            err.to_string()
                .contains("more than one signature signed using the same key"),
            "expected a duplicate-signature error, got: {err}"
        );

        // The K1-only path must agree.
        let err = padded
            .recovered_keys(&chain_id)
            .expect_err("recovered_keys must reject duplicates too");
        assert!(
            err.to_string()
                .contains("more than one signature signed using the same key"),
            "expected a duplicate-signature error, got: {err}"
        );
    }

    /// The check must not fire on a legitimately multi-signed transaction --
    /// two *different* keys is the normal multisig case.
    #[test]
    fn distinct_keys_are_still_accepted() {
        let (tx, chain_id) = transaction_signed_by(Vec::new());

        let signed = tx
            .clone()
            .sign(&PrivateKey::random(), &chain_id)
            .unwrap()
            .sign(&PrivateKey::random(), &chain_id)
            .unwrap();
        assert_eq!(signed.signatures().len(), 2);

        let keys = signed
            .recovered_authority_keys(&chain_id)
            .expect("two distinct keys must be accepted");
        assert_eq!(keys.len(), 2, "both keys must be recovered");
    }

    /// A single signature is the overwhelmingly common case and must be
    /// untouched.
    #[test]
    fn a_single_signature_is_unaffected() {
        let (tx, chain_id) = transaction_signed_by(Vec::new());
        let key = PrivateKey::random();
        let signed = tx.sign(&key, &chain_id).unwrap();

        let keys = signed.recovered_authority_keys(&chain_id).unwrap();
        assert_eq!(keys.len(), 1);
    }

    fn garbage_signatures(count: usize) -> Vec<Signature> {
        (0..count)
            .map(|i| {
                let mut bytes = [0u8; 65];
                // Header 0 and zero r/s are deliberately invalid. Distinguish
                // each value so wire-level set deduplication cannot shrink it.
                bytes[1..5].copy_from_slice(&(i as u32).to_le_bytes());
                Signature::new(K1Signature::from_compact65(&bytes))
            })
            .collect()
    }

    #[test]
    fn too_many_signatures_are_rejected_before_recovery() {
        let signatures = garbage_signatures(MAX_TRANSACTION_SIGNATURES + 1);
        assert_eq!(signatures.len(), MAX_TRANSACTION_SIGNATURES + 1);
        let (transaction, chain_id) = transaction_signed_by(signatures);
        assert_eq!(transaction.ml_dsa_cpu_usage().unwrap(), 0);

        for error in [
            transaction.recovered_authority_keys(&chain_id).unwrap_err(),
            transaction.recovered_keys(&chain_id).unwrap_err(),
        ] {
            assert!(
                error.to_string().contains("exceeding the limit"),
                "the count must be rejected before invalid signatures are recovered: {error}"
            );
        }
    }

    #[test]
    fn signature_limit_is_inclusive() {
        let (at_limit, _) = transaction_signed_by(garbage_signatures(MAX_TRANSACTION_SIGNATURES));
        at_limit
            .check_signature_count()
            .expect("the configured signature limit must be accepted");

        let (over_limit, _) =
            transaction_signed_by(garbage_signatures(MAX_TRANSACTION_SIGNATURES + 1));
        assert!(over_limit.check_signature_count().is_err());
    }

    #[test]
    fn test_signing_digest() {
        let private_key =
            PrivateKey::from_str("PVT_K1_2pjSqJxTbRHq8h8aHHTux81Ypscb36Q2syB8UJbZcUmxbfZdnT")
                .unwrap();
        let public_key = private_key.get_public_key();
        let tx = SignedTransaction::new(
            Transaction::new(
                TransactionHeader::new(TimePointSec::new(100), 1, 2, 4.into(), 3, 5.into()),
                vec![],
                vec![],
            ),
            Vec::new(),
            vec![],
        );
        let chain_id =
            Id::from_str("c8c4a47932fc0a938972f48f32489e7e91f024697e498ceb3d3c3afcf28f68b6")
                .unwrap();
        let signing_digest = tx
            .transaction
            .signing_digest(&chain_id, &tx.context_free_data)
            .unwrap();
        let hex_digest = hex::encode(signing_digest);
        assert_eq!(
            hex_digest,
            "667bb523586b34e4bff2913b421ddd356e0c9db5bc83c93fd65092d18bcdeeac"
        );
        let signed_tx = tx.sign(&private_key, &chain_id).unwrap();
        assert_eq!(signed_tx.signatures.len(), 1);
        let recovered_keys = signed_tx.recovered_keys(&chain_id).unwrap();
        assert_eq!(recovered_keys.len(), 1);
        assert!(recovered_keys.contains(&public_key));
    }

    #[test]
    fn binary_round_trip_preserves_signature_order_and_duplicates() {
        let first = Signature::from_str("SIG_K1_KZDbad1igYb6zfjGqziC4DwanAYv96DMJDb3NLgMgLwSximq6Gf3GjFQEVDsRYEihRvsx8BxSLvYHhyCVYyxHZZh2H2vtX").unwrap();
        let second = Signature::from_str("SIG_K1_K6tVhH5eiejjjnyBU1LnTkYDzHnLxiQSGZdc5N3qwo6aUz1pcABEicDJvr1wHKDhW24DmP2v7smw6hzBjWr5sJgHfi5SRQ").unwrap();
        let expected = vec![first.clone(), second, first];
        let signed = SignedTransaction::new(Transaction::default(), expected.clone(), vec![]);
        let packed = signed.pack().unwrap();
        let decoded = SignedTransaction::read(&packed, &mut 0).unwrap();

        assert_eq!(decoded.signatures(), expected);
    }

    #[test]
    fn recovered_authority_keys_preserve_r1_and_webauthn_variants() {
        let tx = Transaction::new(
            TransactionHeader::new(TimePointSec::new(100), 1, 2, 4.into(), 3, 5.into()),
            vec![],
            vec![],
        );
        let chain_id =
            Id::from_str("c8c4a47932fc0a938972f48f32489e7e91f024697e498ceb3d3c3afcf28f68b6")
                .unwrap();
        let digest = tx.signing_digest(&chain_id, &vec![]).unwrap();
        let digest = pulsevm_crypto::Digest(digest);

        let signing_key = SigningKey::from_bytes((&[11u8; 32]).into()).unwrap();
        let (r1, recovery_id) = signing_key
            .sign_prehash_recoverable(digest.as_bytes())
            .unwrap();
        let (r1, recovery_id) = match r1.normalize_s() {
            Some(r1) => (r1, recovery_id.to_byte() ^ 1),
            None => (r1, recovery_id.to_byte()),
        };
        let mut compact = [0u8; 65];
        compact[0] = 31 + recovery_id;
        compact[1..].copy_from_slice(&r1.to_bytes());
        let r1_signature = Signature::new_r1(R1Signature::from_compact65(&compact));
        let r1_tx = SignedTransaction::new(tx.clone(), vec![r1_signature], vec![]);
        let r1_keys = r1_tx.recovered_authority_keys(&chain_id).unwrap();
        assert!(
            r1_keys.contains(&AuthorityPublicKey::R1(
                signing_key
                    .verifying_key()
                    .to_encoded_point(true)
                    .as_bytes()
                    .try_into()
                    .unwrap(),
            ))
        );

        let client_json = format!(
            r#"{{"type":"webauthn.get","challenge":"{}","origin":"https://example.test"}}"#,
            URL_SAFE_NO_PAD.encode(digest.as_bytes()),
        );
        let mut auth_data = vec![0u8; 37];
        auth_data[..32].copy_from_slice(&Sha256::digest(b"example.test"));
        auth_data[32] = 0x01;
        let mut signed_data = auth_data.clone();
        signed_data.extend_from_slice(&Sha256::digest(client_json.as_bytes()));
        let signed_digest: [u8; 32] = Sha256::digest(signed_data).into();
        let (wa, recovery_id) = signing_key
            .sign_prehash_recoverable(&signed_digest)
            .unwrap();
        let (wa, recovery_id) = match wa.normalize_s() {
            Some(wa) => (wa, recovery_id.to_byte() ^ 1),
            None => (wa, recovery_id.to_byte()),
        };
        let mut wa_compact = [0u8; 65];
        wa_compact[0] = 31 + recovery_id;
        wa_compact[1..].copy_from_slice(&wa.to_bytes());
        let wa_tx = SignedTransaction::new(
            tx,
            vec![Signature::new_webauthn(WebAuthnSignature::new(
                wa_compact,
                auth_data,
                client_json,
            ))],
            vec![],
        );
        let wa_keys = wa_tx.recovered_authority_keys(&chain_id).unwrap();
        assert!(
            wa_keys.contains(&AuthorityPublicKey::WebAuthn {
                point: signing_key
                    .verifying_key()
                    .to_encoded_point(true)
                    .as_bytes()
                    .try_into()
                    .unwrap(),
                user_presence: 1,
                rpid: "example.test".into(),
            })
        );
    }
}
