use core::{
    fmt,
    str::FromStr,
};

use p256::PublicKey as P256PublicKey;
use pulsevm_serialization::{
    NumBytes,
    Read,
    ReadError,
    Write,
    WriteError,
};
use serde::{
    Deserialize,
    Serialize,
};

use crate::{
    MlDsaParameterSet,
    MlDsaPublicKey,
    k1::{
        K1PublicKey,
        decode_b58_checked,
        encode_b58_checked,
    },
};

/// An Antelope authority key or a protocol-v5 PulseVM ML-DSA extension.
///
/// The packed form is exactly `fc::raw::pack(public_key_type)`: the variant
/// index as a varuint, followed by the variant payload.  Keeping the tagged
/// payload intact matters for imported chainbase state: a WebAuthn key is not
/// interchangeable with the same P-256 point used as an R1 key.
#[derive(Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum AuthorityPublicKey {
    /// Leap stores authority keys as opaque shims. Curve validation is deferred
    /// until a key is used by a cryptographic operation.
    K1([u8; 33]),
    R1([u8; 33]),
    WebAuthn {
        point: [u8; 33],
        /// `0`: none, `1`: user presence, `2`: user verification.
        user_presence: u8,
        rpid: String,
    },
    MlDsa(MlDsaPublicKey),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthorityKeyError(pub String);

impl fmt::Display for AuthorityKeyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for AuthorityKeyError {}

impl From<K1PublicKey> for AuthorityPublicKey {
    fn from(value: K1PublicKey) -> Self {
        Self::K1(value.compressed())
    }
}

impl From<MlDsaPublicKey> for AuthorityPublicKey {
    fn from(value: MlDsaPublicKey) -> Self {
        Self::MlDsa(value)
    }
}

impl AuthorityPublicKey {
    pub fn as_k1(&self) -> Option<K1PublicKey> {
        match self {
            Self::K1(point) => K1PublicKey::from_compressed(point).ok(),
            Self::R1(_) | Self::WebAuthn { .. } | Self::MlDsa(_) => None,
        }
    }

    /// Canonical Antelope binary representation, including the variant tag.
    pub fn to_packed(&self) -> Vec<u8> {
        match self {
            Self::MlDsa(key) => {
                let mut out = Vec::with_capacity(self.num_bytes());
                out.push(key.parameters().tag());
                out.extend_from_slice(key.as_bytes());
                out
            }
            Self::K1(point) => {
                let mut out = Vec::with_capacity(34);
                out.push(0);
                out.extend_from_slice(point);
                out
            }
            Self::R1(point) => {
                let mut out = Vec::with_capacity(34);
                out.push(1);
                out.extend_from_slice(point);
                out
            }
            Self::WebAuthn {
                point,
                user_presence,
                rpid,
            } => {
                let mut out = Vec::with_capacity(36 + rpid.len());
                out.push(2);
                out.extend_from_slice(point);
                out.push(*user_presence);
                write_varuint(rpid.len(), &mut out);
                out.extend_from_slice(rpid.as_bytes());
                out
            }
        }
    }

    pub fn from_packed(bytes: &[u8]) -> Result<Self, AuthorityKeyError> {
        let mut pos = 0;
        let tag = read_varuint(bytes, &mut pos)?;
        let result = match tag {
            0 => {
                let point: [u8; 33] = take(bytes, &mut pos, 33)?.try_into().unwrap();
                Self::K1(point)
            }
            1 => Self::R1(read_p256_point(bytes, &mut pos, "R1")?),
            2 => {
                let point = read_p256_point(bytes, &mut pos, "WebAuthn")?;
                let user_presence = take_byte(bytes, &mut pos)?;
                let rpid_len = read_varuint(bytes, &mut pos)? as usize;
                let rpid = take(bytes, &mut pos, rpid_len)?;
                let rpid = String::from_utf8(rpid.to_vec())
                    .map_err(|_| AuthorityKeyError("WebAuthn RP ID is not UTF-8".into()))?;
                if rpid.is_empty() {
                    return Err(AuthorityKeyError("WebAuthn RP ID cannot be empty".into()));
                }
                Self::WebAuthn {
                    point,
                    user_presence,
                    rpid,
                }
            }
            3..=5 => {
                if pos != 1 {
                    return Err(AuthorityKeyError("noncanonical ML-DSA key tag".into()));
                }
                let parameters = MlDsaParameterSet::from_tag(tag as u8)
                    .map_err(|e| AuthorityKeyError(e.to_string()))?;
                let key = MlDsaPublicKey::from_bytes(
                    parameters,
                    take(bytes, &mut pos, parameters.public_key_len())?,
                )
                .map_err(|e| AuthorityKeyError(e.to_string()))?;
                Self::MlDsa(key)
            }
            _ => {
                return Err(AuthorityKeyError(format!(
                    "unsupported authority public-key type {tag}"
                )));
            }
        };
        if pos != bytes.len() {
            return Err(AuthorityKeyError(
                "trailing bytes in authority public key".into(),
            ));
        }
        Ok(result)
    }

    /// Antelope JSON spelling, extended with `PUB_MLDSA{44,65,87}_`.
    #[allow(clippy::inherent_to_string_shadow_display)]
    pub fn to_string(&self) -> String {
        match self {
            Self::MlDsa(key) => key.to_string(),
            Self::K1(point) => format!("PUB_K1_{}", encode_b58_checked(point, b"K1")),
            Self::R1(point) => format!("PUB_R1_{}", encode_b58_checked(point, b"R1")),
            Self::WebAuthn {
                point,
                user_presence,
                rpid,
            } => {
                let mut data = Vec::with_capacity(35 + rpid.len());
                data.extend_from_slice(point);
                data.push(*user_presence);
                write_varuint(rpid.len(), &mut data);
                data.extend_from_slice(rpid.as_bytes());
                format!("PUB_WA_{}", encode_b58_checked(&data, b"WA"))
            }
        }
    }

    /// The spelling nodeos 5 prints in its JSON API: K1 keys in the legacy
    /// `EOS...` form, other curves unchanged. [`Self::to_string`] stays the
    /// modern form because that is what is stored and hashed; this is only for
    /// responses, where wallets and exchanges compare key strings verbatim.
    pub fn to_legacy_string(&self) -> String {
        match self {
            Self::K1(point) => format!("EOS{}", encode_b58_checked(point, b"")),
            _ => self.to_string(),
        }
    }

    pub fn from_string(s: &str) -> Result<Self, AuthorityKeyError> {
        if s.starts_with("PUB_MLDSA") {
            return MlDsaPublicKey::from_string(s)
                .map(Self::MlDsa)
                .map_err(|e| AuthorityKeyError(e.to_string()));
        }
        if let Some(data) = s.strip_prefix("PUB_K1_") {
            let point = decode_b58_checked(data, 33, b"K1")
                .map_err(|e| AuthorityKeyError(format!("invalid K1 authority key: {e}")))?;
            return Ok(Self::K1(point.try_into().unwrap()));
        }
        if let Some(data) = s.strip_prefix("EOS") {
            // Legacy K1 spelling, still accepted by nodeos: the same point with
            // a RIPEMD160 checksum that omits the key-type suffix.
            let point = decode_b58_checked(data, 33, b"")
                .map_err(|e| AuthorityKeyError(format!("invalid legacy K1 authority key: {e}")))?;
            return Ok(Self::K1(point.try_into().unwrap()));
        }
        if let Some(data) = s.strip_prefix("PUB_R1_") {
            let point = decode_b58_checked(data, 33, b"R1")
                .map_err(|e| AuthorityKeyError(format!("invalid R1 authority key: {e}")))?;
            let mut packed = vec![1];
            packed.extend_from_slice(&point);
            return Self::from_packed(&packed);
        }
        if let Some(data) = s.strip_prefix("PUB_WA_") {
            let raw = bs58::decode(data)
                .into_vec()
                .map_err(|_| AuthorityKeyError("invalid WebAuthn base58 data".into()))?;
            if raw.len() < 38 {
                return Err(AuthorityKeyError(
                    "WebAuthn base58 data is too short".into(),
                ));
            }
            let payload_len = raw.len() - 4;
            let payload = decode_b58_checked(data, payload_len, b"WA")
                .map_err(|e| AuthorityKeyError(format!("invalid WebAuthn authority key: {e}")))?;
            let mut packed = vec![2];
            packed.extend_from_slice(&payload);
            return Self::from_packed(&packed);
        }
        Err(AuthorityKeyError(
            "unsupported authority public-key prefix".into(),
        ))
    }
}

impl fmt::Display for AuthorityPublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_string())
    }
}

impl FromStr for AuthorityPublicKey {
    type Err = AuthorityKeyError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        Self::from_string(value)
    }
}

impl fmt::Debug for AuthorityPublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("AuthorityPublicKey")
            .field(&self.to_string())
            .finish()
    }
}

impl Serialize for AuthorityPublicKey {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        serializer.serialize_str(&self.to_string())
    }
}

impl<'de> Deserialize<'de> for AuthorityPublicKey {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let value = String::deserialize(deserializer)?;
        Self::from_string(&value).map_err(serde::de::Error::custom)
    }
}

impl NumBytes for AuthorityPublicKey {
    fn num_bytes(&self) -> usize {
        match self {
            Self::MlDsa(key) => 1 + key.as_bytes().len(),
            Self::K1(_) | Self::R1(_) => 34,
            Self::WebAuthn { rpid, .. } => 35 + varuint_len(rpid.len()) + rpid.len(),
        }
    }
}

impl Read for AuthorityPublicKey {
    fn read(bytes: &[u8], pos: &mut usize) -> Result<Self, ReadError> {
        let start = *pos;
        let end = packed_end(bytes, start).map_err(|e| ReadError::CustomError(e.to_string()))?;
        let key = Self::from_packed(&bytes[start..end])
            .map_err(|e| ReadError::CustomError(e.to_string()))?;
        *pos = end;
        Ok(key)
    }
}

impl Write for AuthorityPublicKey {
    fn write(&self, bytes: &mut [u8], pos: &mut usize) -> Result<(), WriteError> {
        let end = pos
            .checked_add(self.num_bytes())
            .filter(|end| *end <= bytes.len())
            .ok_or(WriteError::NotEnoughSpace)?;
        match self {
            Self::MlDsa(key) => {
                bytes[*pos] = key.parameters().tag();
                bytes[*pos + 1..end].copy_from_slice(key.as_bytes());
            }
            Self::K1(point) => {
                bytes[*pos] = 0;
                bytes[*pos + 1..end].copy_from_slice(point);
            }
            Self::R1(point) => {
                bytes[*pos] = 1;
                bytes[*pos + 1..end].copy_from_slice(point);
            }
            Self::WebAuthn {
                point,
                user_presence,
                rpid,
            } => {
                let mut packed = Vec::with_capacity(self.num_bytes());
                packed.push(2);
                packed.extend_from_slice(point);
                packed.push(*user_presence);
                write_varuint(rpid.len(), &mut packed);
                packed.extend_from_slice(rpid.as_bytes());
                bytes[*pos..end].copy_from_slice(&packed);
            }
        }
        *pos = end;
        Ok(())
    }
}

fn read_p256_point(
    bytes: &[u8],
    pos: &mut usize,
    name: &str,
) -> Result<[u8; 33], AuthorityKeyError> {
    let point: [u8; 33] = take(bytes, pos, 33)?.try_into().unwrap();
    P256PublicKey::from_sec1_bytes(&point)
        .map_err(|_| AuthorityKeyError(format!("invalid {name} P-256 public key")))?;
    Ok(point)
}

fn take<'a>(bytes: &'a [u8], pos: &mut usize, len: usize) -> Result<&'a [u8], AuthorityKeyError> {
    let end = pos
        .checked_add(len)
        .filter(|end| *end <= bytes.len())
        .ok_or_else(|| AuthorityKeyError("truncated authority public key".into()))?;
    let result = &bytes[*pos..end];
    *pos = end;
    Ok(result)
}

fn take_byte(bytes: &[u8], pos: &mut usize) -> Result<u8, AuthorityKeyError> {
    Ok(take(bytes, pos, 1)?[0])
}

fn packed_end(bytes: &[u8], start: usize) -> Result<usize, AuthorityKeyError> {
    let mut pos = start;
    match read_varuint(bytes, &mut pos)? {
        0 | 1 => {
            take(bytes, &mut pos, 33)?;
        }
        2 => {
            take(bytes, &mut pos, 34)?;
            let len = read_varuint(bytes, &mut pos)? as usize;
            take(bytes, &mut pos, len)?;
        }
        tag @ 3..=5 => {
            let parameters = MlDsaParameterSet::from_tag(tag as u8)
                .map_err(|e| AuthorityKeyError(e.to_string()))?;
            take(bytes, &mut pos, parameters.public_key_len())?;
        }
        tag => {
            return Err(AuthorityKeyError(format!(
                "unsupported authority public-key type {tag}"
            )));
        }
    }
    Ok(pos)
}

fn read_varuint(bytes: &[u8], pos: &mut usize) -> Result<u32, AuthorityKeyError> {
    let mut value = 0u32;
    for index in 0..5 {
        let byte = take_byte(bytes, pos)?;
        let part = (byte & 0x7f) as u32;
        if index == 4 && part > 0x0f {
            return Err(AuthorityKeyError(
                "authority public-key varuint overflows u32".into(),
            ));
        }
        value |= part << (index * 7);
        if byte & 0x80 == 0 {
            return Ok(value);
        }
    }
    Err(AuthorityKeyError(
        "authority public-key varuint is too long".into(),
    ))
}

fn write_varuint(value: usize, out: &mut Vec<u8>) {
    let mut value = u32::try_from(value).expect("Antelope string length exceeds varuint32");
    loop {
        let mut byte = (value & 0x7f) as u8;
        value >>= 7;
        if value != 0 {
            byte |= 0x80;
        }
        out.push(byte);
        if value == 0 {
            return;
        }
    }
}

fn varuint_len(value: usize) -> usize {
    let value = u32::try_from(value).expect("Antelope value exceeds varuint32");
    if value == 0 {
        1
    } else {
        ((32 - value.leading_zeros()) as usize).div_ceil(7)
    }
}

#[cfg(test)]
mod tests {
    use super::AuthorityPublicKey;
    use pulsevm_serialization::{
        Read,
        Write,
    };

    #[test]
    fn opaque_k1_authority_key_round_trips_without_curve_validation() {
        // Leap's authority public-key variant stores K1 payloads as raw shims.
        // Such a key can be persisted by updateauth even though no signature
        // can satisfy it; cryptographic consumers still reject it via as_k1.
        let packed = [0_u8; 34];
        let key = AuthorityPublicKey::from_packed(&packed).unwrap();

        assert_eq!(key.to_packed(), packed);
        assert!(key.as_k1().is_none());
        assert_eq!(AuthorityPublicKey::read(&packed, &mut 0).unwrap(), key);
        assert_eq!(
            AuthorityPublicKey::from_string(&key.to_string()).unwrap(),
            key
        );
    }

    #[test]
    fn legacy_string_spells_k1_keys_as_eos_and_leaves_other_curves_alone() {
        let legacy = "EOS5XPRJt1zUiLH98rtDLj9TnPi52DLQ7gTZbkRvBGJXLv6ak6Cdq";
        let k1 = AuthorityPublicKey::from_string(legacy).unwrap();
        assert_eq!(k1.to_legacy_string(), legacy);
        assert!(k1.to_string().starts_with("PUB_K1_"));

        // R1 and WebAuthn have no legacy spelling; nodeos prints them as-is.
        let r1 = AuthorityPublicKey::R1([2u8; 33]);
        assert!(r1.to_string().starts_with("PUB_R1_"));
        assert_eq!(r1.to_legacy_string(), r1.to_string());
    }

    #[test]
    fn legacy_eos_spelling_parses_to_the_same_k1_key() {
        let legacy = "EOS5XPRJt1zUiLH98rtDLj9TnPi52DLQ7gTZbkRvBGJXLv6ak6Cdq";
        let key = AuthorityPublicKey::from_string(legacy).unwrap();
        let modern = crate::k1::K1PublicKey::from_string(legacy).unwrap();

        assert_eq!(key, AuthorityPublicKey::from(modern));
        assert_eq!(
            AuthorityPublicKey::from_string(&key.to_string()).unwrap(),
            key
        );
        assert_eq!(
            serde_json::from_value::<AuthorityPublicKey>(serde_json::json!(legacy)).unwrap(),
            key
        );
        assert!(
            AuthorityPublicKey::from_string(
                "EOS5XPRJt1zUiLH98rtDLj9TnPi52DLQ7gTZbkRvBGJXLv6ak6Cdr"
            )
            .is_err()
        );
    }

    #[test]
    fn webauthn_packed_and_json_forms_round_trip() {
        let packed = [
            2, 3, 0x6b, 0x17, 0xd1, 0xf2, 0xe1, 0x2c, 0x42, 0x47, 0xf8, 0xbc, 0xe6, 0xe5, 0x63,
            0xa4, 0x40, 0xf2, 0x77, 0x03, 0x7d, 0x81, 0x2d, 0xeb, 0x33, 0xa0, 0xf4, 0xa1, 0x39,
            0x45, 0xd8, 0x98, 0xc2, 0x96, 0, 17, b'f', b'c', b't', b'e', b's', b't', b'i', b'n',
            b'g', b'.', b'i', b'n', b'v', b'a', b'l', b'i', b'd',
        ];
        let key = AuthorityPublicKey::from_packed(&packed).unwrap();
        assert_eq!(key.to_packed(), packed);
        assert_eq!(
            AuthorityPublicKey::from_string(&key.to_string()).unwrap(),
            key
        );
        let bytes = key.pack().unwrap();
        assert_eq!(AuthorityPublicKey::read(&bytes, &mut 0).unwrap(), key);
        let json = serde_json::to_string(&key).unwrap();
        assert_eq!(
            serde_json::from_str::<AuthorityPublicKey>(&json).unwrap(),
            key
        );
    }
}
