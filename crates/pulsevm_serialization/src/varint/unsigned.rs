use serde::{
    Deserialize,
    Serialize,
};

use crate::{
    NumBytes,
    Read,
    ReadError,
    Write,
    WriteError,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Default)]
pub struct VarUint32(pub u32);

impl NumBytes for VarUint32 {
    #[inline(always)]
    fn num_bytes(&self) -> usize {
        let v = self.0;
        if v == 0 {
            return 1;
        }
        let bits = 32 - v.leading_zeros(); // number of significant bits
        core::cmp::min((bits as usize).div_ceil(7), 5)
    }
}

impl Read for VarUint32 {
    /// Decode an `fc::unsigned_int` exactly as `fc::raw::unpack` does.
    ///
    /// Leap's unpacker has **no length bound**: it keeps consuming bytes while
    /// the continuation bit is set, accumulating into a `uint64_t` and finally
    /// truncating to `uint32_t`. A byte whose payload is zero contributes
    /// nothing at any shift, so a long run of `0x80` bytes followed by `0x00`
    /// decodes to `0`. XPR Mainnet block 415283583 carries exactly that: a
    /// 27-byte `0x80..0x80 0x00` encoding of `max_net_usage_words = 0` inside a
    /// `webauthn::exec` payload, which Leap accepts and a 5-byte cap rejected.
    ///
    /// Only a non-zero payload that would land past bit 63 is a genuine
    /// overflow; everything else is truncated to `u32` like Leap does, so a
    /// block Leap accepts is never rejected here.
    #[inline(always)]
    fn read(bytes: &[u8], pos: &mut usize) -> Result<Self, ReadError> {
        let mut result: u64 = 0;
        let mut shift = 0u32;

        loop {
            if *pos >= bytes.len() {
                return Err(ReadError::NotEnoughBytes);
            }
            let byte = bytes[*pos];
            *pos += 1;

            let low7 = u64::from(byte & 0x7F);

            if shift < 64 {
                result |= low7 << shift;
            } else if low7 != 0 {
                // A non-zero payload past bit 63 cannot be represented; Leap's
                // shift is undefined there, so refuse rather than guess.
                return Err(ReadError::Overflow);
            }

            if (byte & 0x80) == 0 {
                // fc truncates its uint64_t accumulator to uint32_t.
                return Ok(VarUint32(result as u32));
            }

            shift = shift.saturating_add(7);
        }
    }
}

impl Write for VarUint32 {
    #[inline(always)]
    fn write(&self, bytes: &mut [u8], pos: &mut usize) -> Result<(), WriteError> {
        // Preflight so we either write everything or nothing.
        let need = self.num_bytes();
        if bytes.len() < *pos + need {
            return Err(WriteError::NotEnoughSpace);
        }

        let mut v = self.0;
        loop {
            let mut b = (v & 0x7F) as u8;
            v >>= 7;
            if v != 0 {
                b |= 0x80;
            } // continuation bit
            bytes[*pos] = b;
            *pos += 1;
            if v == 0 {
                break;
            }
        }
        Ok(())
    }
}

impl From<usize> for VarUint32 {
    #[allow(clippy::cast_possible_truncation)]
    fn from(v: usize) -> Self {
        Self(v as u32)
    }
}

impl From<VarUint32> for i64 {
    fn from(v: VarUint32) -> Self {
        v.0 as i64
    }
}

impl From<i32> for VarUint32 {
    fn from(v: i32) -> Self {
        Self(v as u32)
    }
}

impl From<u32> for VarUint32 {
    fn from(v: u32) -> Self {
        Self(v)
    }
}

impl From<u16> for VarUint32 {
    fn from(v: u16) -> Self {
        Self(v.into())
    }
}

impl From<u8> for VarUint32 {
    fn from(v: u8) -> Self {
        Self(v.into())
    }
}

impl Serialize for VarUint32 {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        serializer.serialize_u32(self.0)
    }
}

impl<'de> Deserialize<'de> for VarUint32 {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let value = u32::deserialize(deserializer)?;
        Ok(VarUint32(value))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn varuint_num_bytes() {
        assert_eq!(VarUint32(0).num_bytes(), 1);
        assert_eq!(VarUint32(127).num_bytes(), 1);
        assert_eq!(VarUint32(128).num_bytes(), 2);
        assert_eq!(VarUint32(0x3FFF).num_bytes(), 2);
        assert_eq!(VarUint32(0x4000).num_bytes(), 3);
        assert_eq!(VarUint32(0x1F_FFFF).num_bytes(), 3);
        assert_eq!(VarUint32(0x20_0000).num_bytes(), 4);
        assert_eq!(VarUint32(0x0FFF_FFFF).num_bytes(), 4);
        assert_eq!(VarUint32(0x1000_0000).num_bytes(), 5);
        assert_eq!(VarUint32(u32::MAX).num_bytes(), 5);
    }

    #[test]
    fn varuint_read() {
        let mut p = 0;
        assert_eq!(VarUint32::read(&[0x00], &mut p).unwrap(), VarUint32(0));
        p = 0;
        assert_eq!(VarUint32::read(&[0x01], &mut p).unwrap(), VarUint32(1));
        p = 0;
        assert_eq!(VarUint32::read(&[0x7F], &mut p).unwrap(), VarUint32(127));
        p = 0;
        assert_eq!(
            VarUint32::read(&[0x80, 0x01], &mut p).unwrap(),
            VarUint32(128)
        );
        p = 0;
        assert_eq!(
            VarUint32::read(&[0xFF, 0x01], &mut p).unwrap(),
            VarUint32(255)
        );
        p = 0;
        assert_eq!(
            VarUint32::read(&[0xFF, 0xFF, 0xFF, 0xFF, 0x0F], &mut p).unwrap(),
            VarUint32(u32::MAX)
        );
    }

    /// XPR Mainnet block 415283583 (`webauthn::exec` for `mxsweep4`) encodes the
    /// inner transaction's `max_net_usage_words = 0` as 26 `0x80` bytes plus a
    /// terminating `0x00`. Leap's `fc::raw::unpack` accepts it; a 5-byte cap
    /// rejected the block and stalled the mainnet replay.
    #[test]
    fn varuint_read_accepts_fc_unbounded_zero_padding() {
        let mut encoded = vec![0x80u8; 26];
        encoded.push(0x00);
        let mut p = 0;
        assert_eq!(VarUint32::read(&encoded, &mut p).unwrap(), VarUint32(0));
        assert_eq!(p, encoded.len(), "the whole encoding is consumed");
    }

    /// Padding is only harmless while the payload is zero: a non-zero payload
    /// that would land past bit 63 is a real overflow, not a truncation.
    #[test]
    fn varuint_read_rejects_non_zero_payload_past_bit_63() {
        let mut encoded = vec![0x80u8; 10];
        encoded.push(0x01);
        let mut p = 0;
        assert!(matches!(
            VarUint32::read(&encoded, &mut p),
            Err(ReadError::Overflow)
        ));
    }

    /// Leap truncates its `uint64_t` accumulator to `uint32_t`, so a value that
    /// only fits in the upper bits decodes to its low 32 bits rather than
    /// failing.
    #[test]
    fn varuint_read_truncates_like_fc() {
        // 0x1_0000_0001 = 2^32 + 1, encoded in 5 groups of 7 bits.
        let mut p = 0;
        assert_eq!(
            VarUint32::read(&[0x81, 0x80, 0x80, 0x80, 0x10], &mut p).unwrap(),
            VarUint32(1)
        );
    }

    #[test]
    fn varuint_write() {
        let mut buf = [0u8; 16];
        let mut p = 0;

        VarUint32(0).write(&mut buf, &mut p).unwrap(); // [00]
        VarUint32(1).write(&mut buf, &mut p).unwrap(); // [01]
        VarUint32(127).write(&mut buf, &mut p).unwrap(); // [7F]
        VarUint32(128).write(&mut buf, &mut p).unwrap(); // [80 01]
        VarUint32(255).write(&mut buf, &mut p).unwrap(); // [FF 01]
        assert_eq!(&buf[..p], &[0x00, 0x01, 0x7F, 0x80, 0x01, 0xFF, 0x01]);

        // u64 little-endian example
        let mut buf2 = [0u8; 8];
        let mut p2 = 0;
        (0x1122334455667788u64).write(&mut buf2, &mut p2).unwrap();
        assert_eq!(&buf2, &[0x88, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22, 0x11]); // LE
    }
}
