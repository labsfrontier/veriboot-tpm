//! Internal `no_std` `serde` helpers for fixed-size byte arrays (including 48B and 64B arrays).

use alloc::format;
use alloc::string::String;
use core::fmt;

use serde::de::{self, Visitor};
use serde::{Deserializer, Serializer};

/// Serializes a fixed-size byte array as lowercase hex for human-readable formats, or raw bytes
/// for compact binary formats.
pub(crate) fn serialize_fixed<const N: usize, S>(
    bytes: &[u8; N],
    serializer: S,
) -> core::result::Result<S::Ok, S::Error>
where
    S: Serializer,
{
    if serializer.is_human_readable() {
        let encoded = hex::encode(bytes);
        serializer.serialize_str(&encoded)
    } else {
        serializer.serialize_bytes(bytes)
    }
}

/// Deserializes a fixed-size byte array from either a hex string (human-readable) or a byte
/// slice/sequence (binary formats).
pub(crate) fn deserialize_fixed<'de, const N: usize, D>(
    deserializer: D,
) -> core::result::Result<[u8; N], D::Error>
where
    D: Deserializer<'de>,
{
    struct FixedBytesVisitor<const N: usize>;

    impl<'de, const N: usize> Visitor<'de> for FixedBytesVisitor<N> {
        type Value = [u8; N];

        fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
            write!(formatter, "a {N}-byte array or {}-char hex string", N * 2)
        }

        fn visit_str<E>(self, value: &str) -> core::result::Result<Self::Value, E>
        where
            E: de::Error,
        {
            let decoded = hex::decode(value).map_err(|_| E::custom("invalid hex string"))?;
            decoded
                .try_into()
                .map_err(|_| E::custom(format!("expected exactly {N} decoded bytes")))
        }

        fn visit_bytes<E>(self, value: &[u8]) -> core::result::Result<Self::Value, E>
        where
            E: de::Error,
        {
            value
                .try_into()
                .map_err(|_| E::custom(format!("expected exactly {N} raw bytes")))
        }

        fn visit_seq<A>(self, mut seq: A) -> core::result::Result<Self::Value, A::Error>
        where
            A: de::SeqAccess<'de>,
        {
            let mut out = [0u8; N];
            for (idx, slot) in out.iter_mut().enumerate() {
                let Some(byte) = seq.next_element::<u8>()? else {
                    return Err(de::Error::invalid_length(idx, &self));
                };
                *slot = byte;
            }
            if seq.next_element::<u8>()?.is_some() {
                return Err(de::Error::custom(format!(
                    "expected at most {N} elements in byte sequence"
                )));
            }
            Ok(out)
        }
    }

    if deserializer.is_human_readable() {
        deserializer.deserialize_str(FixedBytesVisitor::<N>)
    } else {
        deserializer.deserialize_bytes(FixedBytesVisitor::<N>)
    }
}

/// Serde adapter for `[u8; 12]` AEAD nonces.
pub(crate) mod bytes12 {
    use serde::{Deserializer, Serializer};

    use super::{deserialize_fixed, serialize_fixed};

    pub(crate) fn serialize<S>(
        bytes: &[u8; 12],
        serializer: S,
    ) -> core::result::Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serialize_fixed(bytes, serializer)
    }

    pub(crate) fn deserialize<'de, D>(deserializer: D) -> core::result::Result<[u8; 12], D::Error>
    where
        D: Deserializer<'de>,
    {
        deserialize_fixed(deserializer)
    }
}

/// Serde adapter for `[u8; 32]` digests and keys.
pub(crate) mod bytes32 {
    use serde::{Deserializer, Serializer};

    use super::{deserialize_fixed, serialize_fixed};

    pub(crate) fn serialize<S>(
        bytes: &[u8; 32],
        serializer: S,
    ) -> core::result::Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serialize_fixed(bytes, serializer)
    }

    pub(crate) fn deserialize<'de, D>(deserializer: D) -> core::result::Result<[u8; 32], D::Error>
    where
        D: Deserializer<'de>,
    {
        deserialize_fixed(deserializer)
    }
}

/// Serde adapter for `[u8; 48]` SHA-384 digests.
pub(crate) mod bytes48 {
    use serde::{Deserializer, Serializer};

    use super::{deserialize_fixed, serialize_fixed};

    pub(crate) fn serialize<S>(
        bytes: &[u8; 48],
        serializer: S,
    ) -> core::result::Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serialize_fixed(bytes, serializer)
    }

    pub(crate) fn deserialize<'de, D>(deserializer: D) -> core::result::Result<[u8; 48], D::Error>
    where
        D: Deserializer<'de>,
    {
        deserialize_fixed(deserializer)
    }
}

/// Serde adapter for `[u8; 64]` Ed25519 signatures.
pub(crate) mod bytes64 {
    use serde::{Deserializer, Serializer};

    use super::{deserialize_fixed, serialize_fixed};

    pub(crate) fn serialize<S>(
        bytes: &[u8; 64],
        serializer: S,
    ) -> core::result::Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serialize_fixed(bytes, serializer)
    }

    pub(crate) fn deserialize<'de, D>(deserializer: D) -> core::result::Result<[u8; 64], D::Error>
    where
        D: Deserializer<'de>,
    {
        deserialize_fixed(deserializer)
    }
}

/// Serde adapter for `Vec<u8>` payloads (lowercase hex in human-readable formats, raw bytes in
/// binary formats).
pub(crate) mod byte_vec {
    use alloc::vec::Vec;
    use core::fmt;

    use serde::de::{self, Visitor};
    use serde::{Deserializer, Serializer};

    pub(crate) fn serialize<S>(bytes: &[u8], serializer: S) -> core::result::Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        if serializer.is_human_readable() {
            let encoded = hex::encode(bytes);
            serializer.serialize_str(&encoded)
        } else {
            serializer.serialize_bytes(bytes)
        }
    }

    pub(crate) fn deserialize<'de, D>(deserializer: D) -> core::result::Result<Vec<u8>, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct ByteVecVisitor;

        impl<'de> Visitor<'de> for ByteVecVisitor {
            type Value = Vec<u8>;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a hex string or byte array")
            }

            fn visit_str<E>(self, value: &str) -> core::result::Result<Self::Value, E>
            where
                E: de::Error,
            {
                hex::decode(value).map_err(|_| E::custom("invalid hex string"))
            }

            fn visit_bytes<E>(self, value: &[u8]) -> core::result::Result<Self::Value, E>
            where
                E: de::Error,
            {
                Ok(value.to_vec())
            }

            fn visit_seq<A>(self, mut seq: A) -> core::result::Result<Self::Value, A::Error>
            where
                A: de::SeqAccess<'de>,
            {
                let mut out = Vec::new();
                while let Some(byte) = seq.next_element::<u8>()? {
                    out.push(byte);
                }
                Ok(out)
            }
        }

        if deserializer.is_human_readable() {
            deserializer.deserialize_str(ByteVecVisitor)
        } else {
            deserializer.deserialize_bytes(ByteVecVisitor)
        }
    }
}

/// Formats a byte slice as lowercase hexadecimal (used in `Debug` implementations).
pub(crate) fn to_hex_string(bytes: &[u8]) -> String {
    hex::encode(bytes)
}
