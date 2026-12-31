use std::collections::VecDeque;

use pulsevm_chain_types::MigrationActivationCertificate;
use pulsevm_crypto::{
    Digest,
    FixedBytes,
};
use pulsevm_database::{
    BlockTimestamp,
    Database,
};
use pulsevm_error::ChainError;
use pulsevm_proc_macros::{
    NumBytes,
    Read,
    Write,
};
use pulsevm_serialization::{
    Read as SerializationRead,
    Write,
};
use serde::{
    Serialize,
    ser::SerializeStruct,
};

use crate::{
    chain::{
        Name,
        id::Id,
        producer_schedule::ProducerSchedule,
        transaction::TransactionReceipt,
    },
    crypto::Signature,
    utils::pulse_assert,
};

/// Leap's protocol-feature activation extension. The extension payload is the
/// canonical serialized `vector<checksum256>` and is part of the signed block
/// header. Extension id 0 is reserved for this payload in Leap.
pub const PROTOCOL_FEATURE_ACTIVATION_EXTENSION_ID: u16 = 0;
/// Leap's WTMSIG producer-authority schedule-change extension.
pub const PRODUCER_SCHEDULE_CHANGE_EXTENSION_ID: u16 = 1;
/// PulseVM's sealed-start activation certificate extension (#113), carried by
/// the first successor block `H+1` when genesis specifies `activation_signers`.
pub const MIGRATION_ACTIVATION_CERT_EXTENSION_ID: u16 = 2;

/// Number of 500 ms slots a block may be ahead of a validator's local clock.
/// Twenty slots (ten seconds) leaves room for normal clock and network jitter
/// while preventing a producer from moving chain time arbitrarily far ahead.
pub const MAX_FUTURE_BLOCK_TIME_SLOTS: u32 = 20;

#[derive(Debug, Default, Clone, Read, Write, NumBytes)]
pub struct BlockHeader {
    pub timestamp: BlockTimestamp,
    pub producer: Name,
    pub confirmed: u16,
    pub previous: Id,
    pub transaction_mroot: Digest,
    pub action_mroot: Digest,
    pub schedule_version: u32,
    // Placeholder for new producers, we don't use this for now
    pub new_producers: Option<ProducerSchedule>,
    // Placeholder for header extensions, we don't use this for now
    pub header_extensions: Vec<(u16, Vec<u8>)>,
}

impl BlockHeader {
    fn digest(&self) -> Result<Digest, ChainError> {
        let packed = self
            .pack()
            .map_err(|e| ChainError::SerializationError(e.to_string()))?;
        Ok(Digest::hash(&packed))
    }

    /// The digest a producer signs (and a validator recovers the signer from).
    /// The header commits to the producer, previous, merkle roots, schedule
    /// version and any `new_producers`, but not to the signature itself, so
    /// signing it is well-defined — and a schedule change rides inside it.
    pub fn sig_digest(&self) -> Result<Digest, ChainError> {
        self.digest()
    }

    /// The producer schedule this block activates, if it changes one. The change
    /// travels in the signed header, so it is committed with the block and can be
    /// reconstructed from the block log — the schedule is never trusted from an
    /// out-of-band source.
    pub fn new_schedule(&self) -> Result<Option<ProducerSchedule>, ChainError> {
        let mut authority_payload = None;
        for (id, payload) in &self.header_extensions {
            if *id == PRODUCER_SCHEDULE_CHANGE_EXTENSION_ID {
                if authority_payload.replace(payload.as_slice()).is_some() {
                    return Err(ChainError::BlockError(
                        "duplicate producer schedule change extension".into(),
                    ));
                }
            }
        }
        if self.new_producers.is_some() && authority_payload.is_some() {
            return Err(ChainError::BlockError(
                "block contains both legacy and authority producer schedules".into(),
            ));
        }
        match authority_payload {
            Some(payload) => ProducerSchedule::read_authority_schedule_bounded(payload)
                .map(Some)
                .map_err(|error| {
                    ChainError::BlockError(format!(
                        "invalid producer schedule change extension: {error}"
                    ))
                }),
            None => Ok(self.new_producers.clone()),
        }
    }

    /// Hash the schedule in its canonical wire representation. Format-1
    /// authorities must hash the original extension payload, not the reduced
    /// single-key view used by PulseVM's current signature verifier.
    pub fn new_schedule_hash(&self) -> Result<Option<Digest>, ChainError> {
        let schedule = self.new_schedule()?;
        let Some(schedule) = schedule else {
            return Ok(None);
        };
        if let Some((_, payload)) = self
            .header_extensions
            .iter()
            .find(|(id, _)| *id == PRODUCER_SCHEDULE_CHANGE_EXTENSION_ID)
        {
            return Ok(Some(Digest::hash(payload)));
        }
        let packed = schedule
            .pack()
            .map_err(|error| ChainError::SerializationError(error.to_string()))?;
        Ok(Some(Digest::hash(&packed)))
    }

    /// Decode the optional Leap protocol-feature activation extension. Unknown
    /// header extensions remain rejected until their consensus semantics are
    /// implemented; accepting them as opaque bytes would make block ids valid
    /// while silently ignoring state transitions.
    pub fn protocol_feature_activations(&self) -> Result<Vec<Digest>, ChainError> {
        let mut decoded = None;
        for (id, payload) in &self.header_extensions {
            if *id == PRODUCER_SCHEDULE_CHANGE_EXTENSION_ID
                || *id == MIGRATION_ACTIVATION_CERT_EXTENSION_ID
            {
                continue;
            }
            if *id != PROTOCOL_FEATURE_ACTIVATION_EXTENSION_ID {
                return Err(ChainError::BlockError(format!(
                    "unsupported block header extension {}",
                    id
                )));
            }
            if decoded.is_some() {
                return Err(ChainError::BlockError(
                    "duplicate protocol feature activation extension".into(),
                ));
            }
            let mut pos = 0;
            let features = Vec::<Digest>::read(payload, &mut pos).map_err(|error| {
                ChainError::BlockError(format!(
                    "invalid protocol feature activation extension: {error}"
                ))
            })?;
            if pos != payload.len() || features.is_empty() {
                return Err(ChainError::BlockError(
                    "protocol feature activation extension must contain a non-empty digest vector"
                        .into(),
                ));
            }
            for (index, feature) in features.iter().enumerate() {
                if features[..index].contains(feature) {
                    return Err(ChainError::BlockError(
                        "protocol feature activation extension contains a duplicate digest".into(),
                    ));
                }
            }
            decoded = Some(features);
        }
        Ok(decoded.unwrap_or_default())
    }

    /// Pack the protocol-feature activation extension from an ordered digest
    /// list while preserving any other recognized extensions (such as the
    /// sealed-start activation certificate).
    pub fn set_protocol_feature_activations(
        &mut self,
        features: &[Digest],
    ) -> Result<(), ChainError> {
        self.header_extensions
            .retain(|(id, _)| *id != PROTOCOL_FEATURE_ACTIVATION_EXTENSION_ID);
        if features.is_empty() {
            return Ok(());
        }
        let payload = features
            .to_vec()
            .pack()
            .map_err(|error| ChainError::SerializationError(error.to_string()))?;
        self.header_extensions
            .push((PROTOCOL_FEATURE_ACTIVATION_EXTENSION_ID, payload));
        self.header_extensions.sort_by_key(|(id, _)| *id);
        Ok(())
    }

    /// Decode the optional sealed-start activation certificate header extension.
    pub fn activation_certificate(
        &self,
    ) -> Result<Option<MigrationActivationCertificate>, ChainError> {
        let mut decoded = None;
        for (id, payload) in &self.header_extensions {
            if *id != MIGRATION_ACTIVATION_CERT_EXTENSION_ID {
                continue;
            }
            if decoded.is_some() {
                return Err(ChainError::BlockError(
                    "duplicate migration activation certificate extension".into(),
                ));
            }
            decoded = Some(MigrationActivationCertificate::from_wire_bytes(payload)?);
        }
        Ok(decoded)
    }

    /// Attach the sealed-start activation certificate to the header extensions.
    pub fn set_activation_certificate(
        &mut self,
        cert: &MigrationActivationCertificate,
    ) -> Result<(), ChainError> {
        let payload = cert.to_wire_bytes()?;
        self.header_extensions
            .retain(|(id, _)| *id != MIGRATION_ACTIVATION_CERT_EXTENSION_ID);
        self.header_extensions
            .push((MIGRATION_ACTIVATION_CERT_EXTENSION_ID, payload));
        self.header_extensions.sort_by_key(|(id, _)| *id);
        Ok(())
    }

    fn block_num(&self) -> u32 {
        Self::num_from_id(&self.previous) + 1
    }

    #[inline]
    pub fn num_from_id(id: &Id) -> u32 {
        // First 4 bytes contain the block number in big-endian.
        u32::from_be_bytes(id.0.0[0..4].try_into().unwrap())
    }

    #[inline]
    pub fn id_from_num(id: &Id) -> u32 {
        // First 4 bytes contain the block number in big-endian.
        u32::from_be_bytes(id.0.0[0..4].try_into().unwrap())
    }

    #[inline]
    pub fn calculate_id(&self) -> Result<Id, ChainError> {
        let mut result = self.digest()?; // exclude producer_signature etc.
        let bn_be = self.block_num().to_be_bytes(); // endian_reverse_u32 on LE == write BE bytes
        // Overwrite the first 4 bytes with the big-endian block number
        result.0[0..4].copy_from_slice(&bn_be);
        Ok(Id(FixedBytes(result.0)))
    }

    /// The TaPoS prefix clients put in `ref_block_prefix`: bytes 8..12 of the
    /// block id read as a little-endian u32, the way Antelope derives it.
    pub fn ref_block_prefix(&self) -> Result<u32, ChainError> {
        let id = self.calculate_id()?;
        let prefix: [u8; 4] = id.as_bytes()[8..12]
            .try_into()
            .expect("a 32-byte id has bytes 8..12");
        Ok(u32::from_le_bytes(prefix))
    }

    /// Validate the timestamp against its parent and a validator's current
    /// timestamp. `BlockTimestamp` is represented as a slot count, so every
    /// value is necessarily aligned to the 500 ms protocol boundary.
    pub fn validate_timestamp(
        &self,
        parent_timestamp: &BlockTimestamp,
        now: &BlockTimestamp,
    ) -> Result<(), ChainError> {
        pulse_assert(
            self.timestamp.slot() > parent_timestamp.slot(),
            ChainError::BlockError(format!(
                "block timestamp {} is not after parent timestamp {}",
                self.timestamp.slot(),
                parent_timestamp.slot()
            )),
        )?;

        let max_allowed = now.slot().saturating_add(MAX_FUTURE_BLOCK_TIME_SLOTS);
        pulse_assert(
            self.timestamp.slot() <= max_allowed,
            ChainError::BlockError(format!(
                "block timestamp {} is too far in the future (maximum {})",
                self.timestamp.slot(),
                max_allowed
            )),
        )?;

        Ok(())
    }

    pub fn validate(&self, db: &Database) -> Result<(), ChainError> {
        pulse_assert(
            db.is_account(self.producer.as_u64())?,
            ChainError::BlockError("producer account does not exist".into()),
        )?;
        // `schedule_version` names the schedule active for this block. A
        // `new_producers` payload is only a pending schedule and therefore has
        // the next version; its relationship to the active and prior pending
        // schedules is validated by the controller's header state.
        if let Some(schedule) = self.new_schedule()? {
            pulse_assert(
                !schedule.producers.is_empty(),
                ChainError::BlockError("new producer schedule is empty".into()),
            )?;
        }
        self.protocol_feature_activations()?;
        self.activation_certificate()?;
        Ok(())
    }
}

#[derive(Debug, Default, Clone, Read, Write, NumBytes)]
pub struct SignedBlockHeader {
    pub header: BlockHeader,
    pub signature: Signature,
}

impl SignedBlockHeader {
    pub fn validate(&self, db: &Database) -> Result<(), ChainError> {
        self.header.validate(db)?;
        // The producer signature is authenticated by the controller
        // (`verify_block_signature`), which holds the producer schedule active
        // at this block's parent. A header alone cannot be checked against a
        // key, so this only checks the header's own fields.
        Ok(())
    }
}

#[derive(Debug, Default, Clone, Read, Write, NumBytes)]
pub struct SignedBlock {
    pub signed_block_header: SignedBlockHeader,
    // Placeholder for transactions, we don't use this for now
    pub transactions: VecDeque<TransactionReceipt>,
    // Placeholder for header extensions, we don't use this for now
    pub block_extensions: Vec<(u16, Vec<u8>)>,
}

impl SignedBlock {
    pub fn new(
        parent_id: Id,
        timestamp: BlockTimestamp,
        producer: Name,
        transaction_receipts: VecDeque<TransactionReceipt>,
        transaction_mroot: Digest,
        action_mroot: Digest,
    ) -> Self {
        SignedBlock {
            signed_block_header: SignedBlockHeader {
                header: BlockHeader {
                    timestamp,
                    producer,     // Use the provided producer name
                    confirmed: 0, // Placeholder confirmed count
                    previous: parent_id,
                    transaction_mroot,
                    action_mroot,              // Use the provided action merkle root
                    schedule_version: 0,       // Placeholder schedule version
                    new_producers: None,       // Placeholder for new producers
                    header_extensions: vec![], // Placeholder for header extensions
                },
                signature: Signature::default(), // Placeholder signature
            },
            transactions: transaction_receipts,
            block_extensions: vec![],
        }
    }

    pub fn id(&self) -> Result<Id, ChainError> {
        self.signed_block_header.header.calculate_id()
    }

    pub fn previous_id(&self) -> &Id {
        &self.signed_block_header.header.previous
    }

    pub fn block_num(&self) -> u32 {
        self.signed_block_header.header.block_num()
    }

    pub fn timestamp(&self) -> &BlockTimestamp {
        &self.signed_block_header.header.timestamp
    }

    pub fn validate_syntactically(&self, db: &Database) -> Result<(), ChainError> {
        self.signed_block_header.validate(db)?;

        pulse_assert(
            self.block_extensions.is_empty(),
            ChainError::BlockError("block extensions not supported".into()),
        )?;

        Ok(())
    }

    pub fn validate_semantically(
        &self,
        transaction_mroot: Digest,
        action_mroot: Digest,
    ) -> Result<(), ChainError> {
        self.validate_transaction_mroot(transaction_mroot)?;
        self.validate_action_mroot(action_mroot)
    }

    pub fn validate_transaction_mroot(&self, transaction_mroot: Digest) -> Result<(), ChainError> {
        pulse_assert(
            self.signed_block_header.header.transaction_mroot == transaction_mroot,
            ChainError::BlockError(format!(
                "transaction merkle root mismatch: expected {}, got {}",
                transaction_mroot, self.signed_block_header.header.transaction_mroot
            )),
        )
    }

    pub fn validate_action_mroot(&self, action_mroot: Digest) -> Result<(), ChainError> {
        pulse_assert(
            self.signed_block_header.header.action_mroot == action_mroot,
            ChainError::BlockError(format!(
                "action merkle root mismatch: expected {}, got {}",
                action_mroot, self.signed_block_header.header.action_mroot
            )),
        )?;
        Ok(())
    }
}

impl Serialize for SignedBlock {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        let header = &self.signed_block_header.header;
        // Same fields and order as nodeos's get_block, so clients that derive
        // TaPoS or decode the signature from the response (eosjs 16, WharfKit)
        // find everything they expect. header_extensions and block_extensions
        // are still left out.
        let mut state = serializer.serialize_struct("Block", 13)?;
        state.serialize_field("timestamp", &header.timestamp)?;
        state.serialize_field("producer", &header.producer)?;
        state.serialize_field("confirmed", &header.confirmed)?;
        state.serialize_field("previous", &header.previous)?;
        state.serialize_field("transaction_mroot", &header.transaction_mroot)?;
        state.serialize_field("action_mroot", &header.action_mroot)?;
        state.serialize_field("schedule_version", &header.schedule_version)?;
        state.serialize_field("new_producers", &header.new_producers)?;
        state.serialize_field("producer_signature", &self.signed_block_header.signature)?;
        state.serialize_field("transactions", &self.transactions)?;
        state.serialize_field("id", &header.calculate_id().unwrap())?;
        state.serialize_field("block_num", &header.block_num())?;
        state.serialize_field(
            "ref_block_prefix",
            &header
                .ref_block_prefix()
                .map_err(serde::ser::Error::custom)?,
        )?;
        state.end()
    }
}

#[cfg(test)]
mod tests {
    use std::str::FromStr;

    use pulsevm_serialization::{
        Read,
        Write,
    };

    use super::{
        BlockHeader,
        MAX_FUTURE_BLOCK_TIME_SLOTS,
        PRODUCER_SCHEDULE_CHANGE_EXTENSION_ID,
        PROTOCOL_FEATURE_ACTIVATION_EXTENSION_ID,
    };
    use crate::{
        block::SignedBlock,
        chain::{
            Name,
            crypto::PrivateKey,
            producer_schedule::{
                ProducerKey,
                ProducerSchedule,
            },
        },
        crypto::Signature,
    };
    use pulsevm_crypto::Digest;
    use pulsevm_database::BlockTimestamp;

    #[test]
    pub fn test_block_serialization() {
        let signed_block = SignedBlock::default();
        let packed = signed_block.pack().unwrap();
        let _ = SignedBlock::read(&packed, &mut 0).unwrap();
    }

    #[test]
    fn serialized_block_carries_the_tapos_and_signature_fields_clients_read() {
        // Arrange
        let mut block = SignedBlock::default();
        block.signed_block_header.header.schedule_version = 7;
        block.signed_block_header.header.new_producers = Some(ProducerSchedule {
            version: 7,
            producers: vec![ProducerKey {
                producer_name: Name::from_str("pulse").unwrap(),
                block_signing_key: PrivateKey::random().get_public_key(),
            }],
        });
        block.signed_block_header.signature = Signature::from_str(
            "SIG_K1_KZDbad1igYb6zfjGqziC4DwanAYv96DMJDb3NLgMgLwSximq6Gf3GjFQEVDsRYEihRvsx8BxSLvYHhyCVYyxHZZh2H2vtX",
        )
        .unwrap();
        let id = block.id().unwrap();

        // Act
        let json = serde_json::to_value(&block).unwrap();

        // Assert
        let expected_prefix = u32::from_le_bytes(id.as_bytes()[8..12].try_into().unwrap());
        assert_eq!(json["ref_block_prefix"], expected_prefix);
        assert_eq!(
            json["producer_signature"],
            block.signed_block_header.signature.to_string()
        );
        assert_eq!(json["schedule_version"], 7);
        assert_eq!(json["new_producers"]["version"], 7);
        assert_eq!(
            json["new_producers"]["producers"][0]["producer_name"],
            "pulse"
        );
    }

    #[test]
    fn serialized_block_without_a_schedule_change_has_null_new_producers() {
        // Act
        let json = serde_json::to_value(SignedBlock::default()).unwrap();

        // Assert
        assert!(json["new_producers"].is_null());
        assert_eq!(json["schedule_version"], 0);
        // A block always has a well-formed signature string, never an empty body.
        let signature = json["producer_signature"].as_str().unwrap();
        assert!(Signature::from_str(signature).is_ok(), "{signature}");
    }

    #[test]
    fn new_schedule_round_trips_none_some_and_garbage() {
        // No schedule change -> None.
        assert!(BlockHeader::default().new_schedule().unwrap().is_none());

        // A stamped header decodes back to the same schedule.
        let schedule = ProducerSchedule {
            version: 1,
            producers: vec![ProducerKey {
                producer_name: Name::from_str("pulse").unwrap(),
                block_signing_key: PrivateKey::random().get_public_key(),
            }],
        };
        let mut header = BlockHeader::default();
        header.new_producers = Some(schedule.clone());
        header.schedule_version = 1;
        assert_eq!(header.new_schedule().unwrap().as_ref(), Some(&schedule));
    }

    #[test]
    fn protocol_feature_activation_extension_round_trips_and_rejects_duplicates() {
        let features = [Digest([1u8; 32]), Digest([2u8; 32])];
        let mut header = BlockHeader::default();
        header.set_protocol_feature_activations(&features).unwrap();
        assert_eq!(header.protocol_feature_activations().unwrap(), features);

        let mut duplicate = BlockHeader::default();
        duplicate
            .set_protocol_feature_activations(&[features[0], features[0]])
            .unwrap();
        assert!(duplicate.protocol_feature_activations().is_err());
    }

    #[test]
    fn timestamp_must_advance_beyond_parent() {
        let parent = BlockTimestamp::new(100);
        let now = BlockTimestamp::new(100);

        for slot in [99, 100] {
            let mut header = BlockHeader::default();
            header.timestamp = BlockTimestamp::new(slot);
            assert!(
                header.validate_timestamp(&parent, &now).is_err(),
                "timestamp {slot} must not be accepted after parent 100"
            );
        }
    }

    #[test]
    fn timestamp_may_skip_slots_but_not_run_too_far_ahead() {
        let parent = BlockTimestamp::new(100);
        let now = BlockTimestamp::new(100);

        let mut accepted = BlockHeader::default();
        accepted.timestamp = BlockTimestamp::new(100 + MAX_FUTURE_BLOCK_TIME_SLOTS);
        assert!(accepted.validate_timestamp(&parent, &now).is_ok());

        let mut rejected = BlockHeader::default();
        rejected.timestamp = BlockTimestamp::new(101 + MAX_FUTURE_BLOCK_TIME_SLOTS);
        assert!(rejected.validate_timestamp(&parent, &now).is_err());
    }

    #[test]
    fn schedule_hash_commits_to_the_selected_wire_format() {
        let schedule = ProducerSchedule {
            version: 9,
            producers: vec![ProducerKey {
                producer_name: Name::from_str("pulse").unwrap(),
                block_signing_key: PrivateKey::random().get_public_key(),
            }],
        };
        let mut legacy = BlockHeader {
            new_producers: Some(schedule.clone()),
            ..BlockHeader::default()
        };
        assert_eq!(
            legacy.new_schedule_hash().unwrap(),
            Some(Digest::hash(&schedule.pack().unwrap()))
        );
        legacy.new_producers = None;
        assert_eq!(legacy.new_schedule_hash().unwrap(), None);

        let invalid_authority = vec![0; 4];
        legacy
            .header_extensions
            .push((PRODUCER_SCHEDULE_CHANGE_EXTENSION_ID, invalid_authority));
        assert!(legacy.new_schedule().is_err());
    }

    #[test]
    fn schedule_extensions_reject_duplicates_and_mixed_formats() {
        let extension = (PRODUCER_SCHEDULE_CHANGE_EXTENSION_ID, vec![0; 4]);
        let mut duplicate = BlockHeader::default();
        duplicate.header_extensions = vec![extension.clone(), extension.clone()];
        assert!(duplicate.new_schedule().is_err());

        let mut mixed = BlockHeader::default();
        mixed.new_producers = Some(ProducerSchedule::default());
        mixed.header_extensions.push(extension);
        assert!(mixed.new_schedule().is_err());
    }

    #[test]
    fn protocol_feature_extensions_reject_unknown_empty_and_duplicate_entries() {
        let mut unknown = BlockHeader::default();
        unknown.header_extensions.push((99, Vec::new()));
        assert!(unknown.protocol_feature_activations().is_err());

        let mut empty = BlockHeader::default();
        empty.header_extensions.push((
            PROTOCOL_FEATURE_ACTIVATION_EXTENSION_ID,
            Vec::<Digest>::new().pack().unwrap(),
        ));
        assert!(empty.protocol_feature_activations().is_err());

        let mut duplicate_extension = BlockHeader::default();
        duplicate_extension.header_extensions = vec![
            (
                PROTOCOL_FEATURE_ACTIVATION_EXTENSION_ID,
                vec![Digest([1; 32])].pack().unwrap(),
            ),
            (
                PROTOCOL_FEATURE_ACTIVATION_EXTENSION_ID,
                vec![Digest([2; 32])].pack().unwrap(),
            ),
        ];
        assert!(duplicate_extension.protocol_feature_activations().is_err());

        let header = BlockHeader::default();
        assert!(header.protocol_feature_activations().unwrap().is_empty());
    }
}
