use ic_principal::Principal;
use serde::{Deserialize, Serialize};
use spki::{
    AlgorithmIdentifierRef, ObjectIdentifier, SubjectPublicKeyInfoRef,
    der::{Decode, Encode, asn1::BitStringRef},
};

const IC_CANISTER: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.4.1.56387.1.2");
const ED25519: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.101.112");
const EC_PUBLIC_KEY: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.2.1");
const SECP256K1: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.132.0.10");
const SECP256R1: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.3.1.7");

/// DER prefix for the 96-byte BLS12-381 Internet Computer root/subnet public key.
pub const IC_ROOT_PK_DER_PREFIX: &[u8; 37] = b"\x30\x81\x82\x30\x1d\x06\x0d\x2b\x06\x01\x04\x01\x82\xdc\x7c\x05\x03\x01\x02\x01\x06\x0c\x2b\x06\x01\x04\x01\x82\xdc\x7c\x05\x03\x02\x01\x03\x61\x00";

/// Length in bytes of a raw BLS12-381 public key.
pub const IC_ROOT_PK_LENGTH: usize = 96;

/// DER-encoded Internet Computer mainnet root public key (133 bytes).
pub const IC_ROOT_PK_DER: &[u8; 133] = b"\x30\x81\x82\x30\x1d\x06\x0d\x2b\x06\x01\x04\x01\x82\xdc\x7c\x05\x03\x01\x02\x01\x06\x0c\x2b\x06\x01\x04\x01\x82\xdc\x7c\x05\x03\x02\x01\x03\x61\x00\x81\x4c\x0e\x6e\xc7\x1f\xab\x58\x3b\x08\xbd\x81\x37\x3c\x25\x5c\x3c\x37\x1b\x2e\x84\x86\x3c\x98\xa4\xf1\xe0\x8b\x74\x23\x5d\x14\xfb\x5d\x9c\x0c\xd5\x46\xd9\x68\x5f\x91\x3a\x0c\x0b\x2c\xc5\x34\x15\x83\xbf\x4b\x43\x92\xe4\x67\xdb\x96\xd6\x5b\x9b\xb4\xcb\x71\x71\x12\xf8\x47\x2e\x0d\x5a\x4d\x14\x50\x5f\xfd\x74\x84\xb0\x12\x91\x09\x1c\x5f\x87\xb9\x88\x83\x46\x3f\x98\x09\x1a\x0b\xaa\xae";

/// Public key for Internet Computer canister signatures.
///
/// See <https://internetcomputer.org/docs/current/references/ic-interface-spec#canister-signatures>.
#[derive(Clone, Eq, PartialEq, Debug)]
pub struct CanisterSigPublicKey {
    /// Canister that issues signatures under this public key.
    pub canister_id: Principal,
    /// Application/user seed differentiating keys issued by the same canister.
    pub seed: Vec<u8>,
}

impl CanisterSigPublicKey {
    /// Constructs a new canister signature public key.
    pub fn new(canister_id: Principal, seed: Vec<u8>) -> Self {
        Self { canister_id, seed }
    }

    /// Parses the raw (non-DER) key payload: `[canister_id_len, canister_id..., seed...]`.
    pub fn try_from_raw(pk_raw: &[u8]) -> Result<Self, String> {
        let Some((&canister_id_len, rest)) = pk_raw.split_first() else {
            return Err("empty raw canister sig pk".to_string());
        };
        let canister_id_len = usize::from(canister_id_len);
        if rest.len() < canister_id_len {
            return Err("canister sig pk too short".to_string());
        }
        let (canister_id_raw, seed) = rest.split_at(canister_id_len);
        let canister_id = Principal::try_from_slice(canister_id_raw)
            .map_err(|e| format!("invalid canister id in canister sig pk: {e}"))?;
        Ok(Self {
            canister_id,
            seed: seed.to_vec(),
        })
    }

    /// Encodes this key in raw format (`[canister_id_len, canister_id..., seed...]`).
    pub fn to_raw(&self) -> Vec<u8> {
        let id = self.canister_id.as_slice();
        let mut raw = Vec::with_capacity(1 + id.len() + self.seed.len());
        raw.push(id.len() as u8);
        raw.extend_from_slice(id);
        raw.extend_from_slice(&self.seed);
        raw
    }

    /// Encodes this key as a DER SubjectPublicKeyInfo (handles both short and long DER lengths).
    pub fn to_der(&self) -> Vec<u8> {
        let raw = self.to_raw();
        SubjectPublicKeyInfoRef {
            algorithm: AlgorithmIdentifierRef {
                oid: IC_CANISTER,
                parameters: None,
            },
            subject_public_key: BitStringRef::from_bytes(&raw)
                .expect("raw canister sig pk fits in DER bit string"),
        }
        .to_der()
        .expect("failed to DER-encode canister sig public key")
    }
}

impl TryFrom<&[u8]> for CanisterSigPublicKey {
    type Error = String;

    fn try_from(pk_der: &[u8]) -> Result<Self, Self::Error> {
        let (alg, raw) = parse_public_key(pk_der)?;
        if alg != Algorithm::IcCanisterSignature {
            return Err(format!(
                "Expected canister signature public key, got {alg:?}"
            ));
        }
        Self::try_from_raw(raw)
    }
}

/// Public-key algorithms recognized in IC identity DER public keys.
#[derive(Clone, Copy, Debug, Deserialize, Eq, Hash, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Algorithm {
    /// Internet Computer canister signature public key.
    IcCanisterSignature,
    /// Ed25519 public key.
    Ed25519,
    /// ECDSA over the NIST P-256 curve, also known as secp256r1.
    EcdsaP256,
    /// ECDSA over the secp256k1 curve.
    EcdsaSecp256k1,
}

/// Parses a DER SubjectPublicKeyInfo public key.
///
/// For basic signatures, pass the returned raw bytes to [`crate::verify_basic_sig`].
/// The public canister signature verifier accepts the original DER key.
pub fn user_public_key_from_der(data: &[u8]) -> Result<(Algorithm, Vec<u8>), String> {
    let (algorithm, key) = parse_public_key(data)?;
    Ok((algorithm, key.to_vec()))
}

pub(crate) fn parse_public_key(data: &[u8]) -> Result<(Algorithm, &[u8]), String> {
    let spki = SubjectPublicKeyInfoRef::from_der(data)
        .map_err(|err| format!("Error in DER encoding: {err}"))?;
    let identifier = spki.algorithm;
    let algorithm = match (identifier.oid, identifier.parameters) {
        (IC_CANISTER, None) => Algorithm::IcCanisterSignature,
        (ED25519, None) => Algorithm::Ed25519,
        (EC_PUBLIC_KEY, Some(curve)) => match curve.decode_as::<ObjectIdentifier>() {
            Ok(SECP256K1) => Algorithm::EcdsaSecp256k1,
            Ok(SECP256R1) => Algorithm::EcdsaP256,
            _ => return Err("Unsupported EC curve".into()),
        },
        _ => return Err(format!("Unsupported algorithm: {}", identifier.oid)),
    };
    let key = spki
        .subject_public_key
        .as_bytes()
        .ok_or("Inconsistent key length")?;
    Ok((algorithm, key))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_user_public_key_from_der() {
        let data = hex::decode("303C300C060A2B0601040183B8430102032C000A0000000000000007010116FB513D360579FA1102D36E3BC8D53FB966F3AC9F717842B2B54C227582D786").unwrap();
        let (algo, pk) = user_public_key_from_der(&data).unwrap();
        println!("Algorithm: {algo:?}");
        assert_eq!(algo, Algorithm::IcCanisterSignature);
        assert_eq!(pk.len(), 43);

        let data = hex::decode("302A300506032B65700321004258A79844B5BC3089D6467A2CA67DA33EAB4A96ADCD93E72349B75C0A4C5219").unwrap();
        let (algo, pk) = user_public_key_from_der(&data).unwrap();
        println!("Algorithm: {algo:?}");
        assert_eq!(algo, Algorithm::Ed25519);
        assert_eq!(pk.len(), 32);
    }

    #[test]
    fn test_user_public_key_from_der_rejects_malformed_data() {
        for (case, encoded) in [
            ("truncated DER", "ff"),
            ("top-level integer", "020100"),
            ("two top-level items", "020100020101"),
            ("empty sequence", "3000"),
            ("missing key", "3003020100"),
            ("missing algorithm sequence", "3006020100030100"),
            ("integer algorithm identifier", "30083003020100030100"),
            (
                "extra algorithm parameter",
                "300e300906032b657005000500030100",
            ),
            ("key is not a bit string", "3009300506032b65700500"),
            ("trailing data", "300a300506032b657003010000"),
        ] {
            assert!(
                user_public_key_from_der(&hex::decode(encoded).unwrap()).is_err(),
                "{case}"
            );
        }
    }

    #[test]
    fn test_user_public_key_from_der_rejects_unsupported_algorithm() {
        let unsupported_key_info = hex::decode("300e300906052b0e03021a0500030100").unwrap();
        assert!(
            user_public_key_from_der(&unsupported_key_info)
                .unwrap_err()
                .contains("Unsupported algorithm")
        );
    }

    #[test]
    fn algorithms_require_matching_parameters_and_byte_aligned_keys() {
        // Ed25519 with explicit NULL and EC without a named curve are unsupported.
        for encoded in [
            "300c300706032b65700500030100",
            "300e300906072a8648ce3d0201030100",
        ] {
            assert!(user_public_key_from_der(&hex::decode(encoded).unwrap()).is_err());
        }
        let unaligned = hex::decode("300b300506032b657003020100").unwrap();
        assert_eq!(
            user_public_key_from_der(&unaligned).unwrap_err(),
            "Inconsistent key length"
        );
    }

    #[test]
    fn canister_sig_public_key_roundtrips_short_and_long_seeds_without_panicking() {
        // Short or malformed DER never panics.
        for bad in [&[][..], &[0x30], &[0x30, 0x05, 0x01, 0x02]] {
            assert!(CanisterSigPublicKey::try_from(bad).is_err());
        }
        // Long seed (> 109 bytes) requires DER long-form lengths.
        let key = CanisterSigPublicKey::new(Principal::from_slice(&[1, 2, 3]), vec![7; 150]);
        let der = key.to_der();
        assert_eq!(CanisterSigPublicKey::try_from(der.as_slice()).unwrap(), key);
        assert!(CanisterSigPublicKey::try_from_raw(&[]).is_err());
        assert!(CanisterSigPublicKey::try_from_raw(&[5, 1, 2]).is_err());
    }
}
