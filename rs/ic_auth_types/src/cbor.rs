use serde::{Deserialize, de::DeserializeOwned, ser};
use std::io::Write;

/// Serializes a value as CBOR into a new `Vec<u8>`.
///
/// This uses the default `cbor2` encoder. Use
/// [`deterministic_cbor_into_vec`] when the bytes are hashed, signed, or used
/// as a stable wire-format fixture.
pub fn cbor_into_vec<T: ?Sized + ser::Serialize>(value: &T) -> Result<Vec<u8>, String> {
    cbor2::to_vec(value).map_err(|err| err.to_string())
}

/// Serializes a value as CBOR into a writer.
///
/// This is the streaming counterpart of [`cbor_into_vec`].
pub fn cbor_into<T: ?Sized + ser::Serialize, W: Write>(value: &T, w: W) -> Result<(), String> {
    cbor2::to_writer(value, w).map_err(|err| err.to_string())
}

/// Deserializes exactly one CBOR item from a byte slice, borrowing from `bytes`
/// where supported by `T`.
///
/// Trailing data after the first CBOR item is rejected.
pub fn cbor_from_slice_borrowed<'de, T: Deserialize<'de>>(bytes: &'de [u8]) -> Result<T, String> {
    let mut de = cbor2::de::Deserializer::from_slice(bytes);
    let value = T::deserialize(&mut de).map_err(|err| err.to_string())?;
    reject_trailing(de.offset(), bytes.len())?;
    Ok(value)
}

/// Deserializes exactly one CBOR item from a byte slice.
///
/// Uses typed `cbor2` deserialization, including support for IC types such as
/// [`ic_principal::Principal`].
///
/// `bytes` must contain the item and nothing else. `cbor2::from_slice` stops
/// at the end of the first item and ignores whatever follows, which would let
/// a signed payload carry arbitrary appended bytes without changing the value
/// it decodes to. Trailing data is therefore rejected here.
pub fn cbor_from_slice<T: DeserializeOwned>(bytes: &[u8]) -> Result<T, String> {
    cbor_from_slice_borrowed(bytes)
}

/// Fails when a CBOR item did not consume the whole input slice.
fn reject_trailing(offset: usize, len: usize) -> Result<(), String> {
    if offset < len {
        return Err(format!(
            "{} trailing bytes after the CBOR item",
            len - offset
        ));
    }
    Ok(())
}

/// Serializes a value into a new `Vec<u8>` using RFC 8949 deterministic CBOR.
///
/// Deterministic encoding sorts map keys by the bytewise lexicographic order
/// of their deterministic encodings, making the result suitable for hashes,
/// signatures, and cross-language fixtures.
pub fn deterministic_cbor_into_vec<T: ?Sized + ser::Serialize>(
    value: &T,
) -> Result<Vec<u8>, String> {
    cbor2::to_canonical_vec(value).map_err(|err| err.to_string())
}

/// Serializes a value into a writer using RFC 8949 deterministic CBOR.
///
/// This is the streaming counterpart of [`deterministic_cbor_into_vec`].
pub fn deterministic_cbor_into<T: ?Sized + ser::Serialize, W: Write>(
    value: &T,
    w: W,
) -> Result<(), String> {
    cbor2::to_canonical_writer(value, w).map_err(|err| err.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use cbor2::Value;
    use ic_principal::Principal;
    use serde::{Deserialize, Serialize, Serializer, ser::Error as _};

    struct ToggleSerialize(bool);

    impl Serialize for ToggleSerialize {
        fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
        where
            S: Serializer,
        {
            if self.0 {
                Err(S::Error::custom("intentional serialize failure"))
            } else {
                serializer.serialize_unit()
            }
        }
    }

    fn tag_inner(value: Value) -> Option<Box<Value>> {
        match value {
            Value::Tag(_, inner) => Some(inner),
            _ => None,
        }
    }

    fn map_entries(value: Value) -> Option<Vec<(Value, Value)>> {
        match value {
            Value::Map(entries) => Some(entries),
            _ => None,
        }
    }

    #[test]
    fn test_deterministic_value() {
        // https://datatracker.ietf.org/doc/html/rfc8949#section-4.2.1
        let value1 = vec![
            (Value::from(10), Value::from(10)),     // 0x0a
            (Value::from(100), Value::from(100)),   // 0x1864
            (Value::from(-1), Value::from(-1)),     // 0x20
            (Value::from("z"), Value::from("z")),   // 0x617a
            (Value::from("aa"), Value::from("aa")), // 0x626161
            (
                Value::Array(vec![Value::from(100)]),
                Value::Array(vec![Value::from(100)]),
            ), // 0x811864
            (
                Value::Array(vec![Value::from(-1)]),
                Value::Array(vec![Value::from(-1)]),
            ), // 0x8120
            (Value::from(false), Value::from(false)), // 0xf4
        ];
        let value2 = value1.iter().cloned().rev().collect::<Vec<_>>();

        let data1 = cbor_into_vec(&Value::Map(value1)).unwrap();
        println!("{}", hex::encode(&data1));
        // a80a0a186418642020617a617a62616162616181186481186481208120f4f4
        let data2 = deterministic_cbor_into_vec(&Value::Map(value2)).unwrap();
        println!("{}", hex::encode(&data2));
        assert_eq!(data1, data2);
    }

    #[test]
    fn test_writer_helpers_and_tagged_values() {
        let value = vec![
            (Value::from("b"), Value::from(2)),
            (Value::from("a"), Value::from(1)),
        ];
        let mut plain = Vec::new();
        cbor_into(&Value::Map(value.clone()), &mut plain).unwrap();
        assert_eq!(plain, cbor_into_vec(&Value::Map(value.clone())).unwrap());

        let tagged = Value::Tag(24, Box::new(Value::Map(value.into_iter().rev().collect())));
        let mut deterministic = Vec::new();
        deterministic_cbor_into(&tagged, &mut deterministic).unwrap();
        assert_eq!(deterministic, deterministic_cbor_into_vec(&tagged).unwrap());

        let decoded: Value = cbor2::from_slice(deterministic.as_slice()).unwrap();
        let inner = tag_inner(decoded).unwrap();
        let entries = map_entries(*inner).unwrap();
        assert_eq!(entries[0].0, Value::from("a"));
        assert_eq!(entries[1].0, Value::from("b"));
        assert!(tag_inner(Value::Null).is_none());
        assert!(map_entries(Value::Null).is_none());
    }

    #[test]
    fn test_helpers_return_serialize_errors() {
        assert!(cbor_into_vec(&ToggleSerialize(false)).is_ok());
        assert!(
            cbor_into_vec(&ToggleSerialize(true))
                .unwrap_err()
                .contains("intentional")
        );
        assert!(cbor_into(&ToggleSerialize(false), Vec::new()).is_ok());
        assert!(
            cbor_into(&ToggleSerialize(true), Vec::new())
                .unwrap_err()
                .contains("intentional")
        );
        assert!(deterministic_cbor_into_vec(&ToggleSerialize(false)).is_ok());
        assert!(
            deterministic_cbor_into_vec(&ToggleSerialize(true))
                .unwrap_err()
                .contains("intentional")
        );
        assert!(deterministic_cbor_into(&ToggleSerialize(false), Vec::new()).is_ok());
        assert!(
            deterministic_cbor_into(&ToggleSerialize(true), Vec::new())
                .unwrap_err()
                .contains("intentional")
        );
    }

    #[test]
    fn test_cbor_from_slice_rejects_trailing_bytes() {
        let clean = cbor_into_vec(&42u8).unwrap();
        assert_eq!(cbor_from_slice::<u8>(&clean).unwrap(), 42);

        // A second CBOR item, or arbitrary junk, appended after the first item
        // must not be silently dropped: otherwise a signed payload has
        // unboundedly many byte encodings that decode to the same value.
        let mut appended = clean.clone();
        appended.extend_from_slice(&cbor_into_vec(&7u8).unwrap());
        assert!(
            cbor_from_slice::<u8>(&appended)
                .unwrap_err()
                .contains("trailing")
        );

        let mut junk = clean;
        junk.extend_from_slice(&[0xff, 0xff, 0xff]);
        assert!(
            cbor_from_slice::<u8>(&junk)
                .unwrap_err()
                .contains("trailing")
        );

        // Principal fields enforce the same complete-consumption rule.
        #[derive(Debug, Deserialize)]
        struct PrincipalPayload {
            #[allow(dead_code)]
            principal: Principal,
        }
        let mut data = cbor_into_vec(&Value::Map(vec![(
            Value::from("principal"),
            Value::Bytes(vec![4]),
        )]))
        .unwrap();
        assert!(cbor_from_slice::<PrincipalPayload>(&data).is_ok());
        data.push(0xf6);
        assert!(
            cbor_from_slice::<PrincipalPayload>(&data)
                .unwrap_err()
                .contains("trailing")
        );
    }

    #[test]
    fn test_cbor_from_slice_handles_principal_bytes() {
        #[derive(Debug, Deserialize, PartialEq, Serialize)]
        struct PrincipalPayload {
            principal: Principal,
        }

        let payload = PrincipalPayload {
            principal: Principal::management_canister(),
        };
        let data = cbor_into_vec(&payload).unwrap();
        let decoded: PrincipalPayload = cbor_from_slice(&data).unwrap();

        assert_eq!(decoded, payload);
    }

    #[test]
    fn principal_bytes_preserve_candid_marker_and_indefinite_chunks() {
        for principal in [
            Principal::management_canister(),
            Principal::anonymous(),
            Principal::from_slice(&[2, 3]),
            Principal::from_slice(&[1; 29]),
        ] {
            let encoded = cbor_into_vec(&principal).unwrap();
            assert_eq!(cbor_from_slice::<Principal>(&encoded).unwrap(), principal);
        }
        let indefinite = [0x5f, 0x41, 0x02, 0x41, 0x03, 0xff];
        assert_eq!(
            cbor_from_slice::<Principal>(&indefinite).unwrap(),
            Principal::from_slice(&[2, 3])
        );
    }
}
