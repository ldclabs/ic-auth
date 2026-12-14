//! Verification of Internet Computer state-tree certificates.
//!
//! This mirrors the `ic-certificate-verification` crate, which this crate used
//! until it became unusable for canisters: that crate depends on `cached`,
//! which depends unconditionally on `web-time`, which reads the browser clock
//! through `js-sys` on `wasm32-unknown-unknown`. The resulting
//! `__wbindgen_placeholder__` imports are not exported by the IC runtime, so
//! any canister linking it is rejected at installation with
//!
//! ```text
//! Wasm module has an invalid import section. Module imports function
//! '__wbindgen_describe' from '__wbindgen_placeholder__' that is not exported
//! by the runtime.
//! ```
//!
//! Verifying canister signatures is precisely what a canister needs from this
//! crate, so gating the dependency behind a feature would not have helped.
//!
//! <https://internetcomputer.org/docs/current/references/ic-interface-spec#certification>

use candid::Principal;
use ic_auth_types::{cbor_from_slice, cbor_from_slice_borrowed};
use ic_certification::{
    Certificate as OwnedCertificate, LookupResult,
    certificate::{Certificate, Delegation},
    hash_tree::{HashTreeNode, SubtreeLookupResult},
};
use serde::Deserialize;
use serde_bytes::ByteBuf;
use std::sync::Arc;

use crate::{
    asn1::{IC_ROOT_PK_DER_PREFIX as DER_PREFIX, IC_ROOT_PK_LENGTH as KEY_LENGTH},
    signature_cache::{SignatureCache, SubnetDelegationCache, VerifiedSubnet},
};

pub const IC_STATE_ROOT_DOMAIN_SEPARATOR: &[u8; 14] = b"\x0Dic-state-root";

const BLS_SIG_CACHE_DOMAIN: &[u8] = b"ic-auth-bls-sig";
const SUBNET_DELEGATION_CACHE_DOMAIN: &[u8] = b"ic-auth-subnet-delegation";
const DER_KEY_LEN: usize = DER_PREFIX.len() + KEY_LENGTH;

pub(crate) fn needs_owned_cbor_storage(err: &str) -> bool {
    err.contains("invalid type: byte array, expected a borrowed byte array")
}

// ic-certification can borrow contiguous byte strings only. Retry decoding
// with owned storage only when a chunked CBOR byte string prevented borrowing
// (avoiding double-decoding malformed CBOR). Verification runs exactly once.
macro_rules! with_cbor_storage {
    ($decode:ident($bytes:expr), |$value:ident| $verify:block) => {{
        let bytes = $bytes;
        match $decode::<&[u8]>(bytes) {
            Ok($value) => $verify,
            Err(err) if $crate::certificate_verification::needs_owned_cbor_storage(&err) => {
                match $decode::<Vec<u8>>(bytes) {
                    Ok($value) => $verify,
                    Err(err) => Err(err),
                }
            }
            Err(err) => Err(err),
        }
    }};
}
pub(crate) use with_cbor_storage;

/// Verifies a certificate against `root_public_key`, the DER-encoded IC root
/// public key.
///
/// Checks, in order, that the certificate's `/time` is within
/// `allowed_certificate_time_offset_ns` of `current_time_ns`, that any subnet
/// delegation is itself signed by the root key and covers `canister_id`, and
/// that the certificate's BLS signature verifies under the resulting key.
pub fn verify_certificate(
    certificate: &OwnedCertificate,
    canister_id: &[u8],
    root_public_key: &[u8],
    current_time_ns: u128,
    allowed_certificate_time_offset_ns: u128,
) -> Result<(), String> {
    verify_certificate_inner(
        certificate,
        canister_id,
        root_public_key,
        current_time_ns,
        allowed_certificate_time_offset_ns,
    )
    .map(|_| ())
}

/// Verifies a certificate (owned or zero-copy borrowed) and returns its
/// verified `/time` in nanoseconds.
pub(crate) fn verify_certificate_inner<S: AsRef<[u8]> + Clone>(
    certificate: &Certificate<S>,
    canister_id: &[u8],
    root_public_key: &[u8],
    current_time_ns: u128,
    allowed_certificate_time_offset_ns: u128,
) -> Result<u128, String> {
    let cert_time = extract_certificate_time(certificate)?;
    check_certificate_time(
        cert_time,
        current_time_ns,
        allowed_certificate_time_offset_ns,
    )?;

    match &certificate.delegation {
        Some(delegation) => {
            let subnet_key = verify_delegation(delegation, canister_id, root_public_key)?;
            verify_certificate_signature(certificate, &subnet_key)?;
        }
        None => verify_certificate_signature(certificate, root_public_key)?,
    }
    Ok(cert_time)
}

/// Verifies the delegation certificate and returns the DER-encoded subnet key
/// that the delegating certificate must be signed with.
fn verify_delegation<S: AsRef<[u8]>>(
    delegation: &Delegation<S>,
    canister_id: &[u8],
    root_public_key: &[u8],
) -> Result<[u8; DER_KEY_LEN], String> {
    let subnet_id = delegation.subnet_id.as_ref();
    let cert_bytes = delegation.certificate.as_ref();
    let cache_key = SubnetDelegationCache::entry(&[
        SUBNET_DELEGATION_CACHE_DOMAIN,
        root_public_key,
        subnet_id,
        cert_bytes,
    ]);

    if let Some(cached) = SubnetDelegationCache::global().get(&cache_key) {
        let canister_id = Principal::try_from_slice(canister_id)
            .map_err(|err| format!("invalid canister id: {err}"))?;
        if !principal_is_within_ranges(&canister_id, &cached.ranges) {
            return Err(format!(
                "canister {canister_id} is not in the delegated subnet's canister ranges"
            ));
        }
        return Ok(cached.public_key_der);
    }

    let subnet = with_cbor_storage!(decode_certificate(cert_bytes), |cert| {
        verify_subnet(&cert, subnet_id, canister_id, root_public_key)
    })?;
    let key = subnet.public_key_der;
    SubnetDelegationCache::global().insert(cache_key, subnet);
    Ok(key)
}

fn verify_subnet<S: AsRef<[u8]> + Clone>(
    cert: &Certificate<S>,
    subnet_id: &[u8],
    canister_id: &[u8],
    root_public_key: &[u8],
) -> Result<VerifiedSubnet, String> {
    // A delegation may not itself be delegated: the chain is exactly one hop.
    if cert.delegation.is_some() {
        return Err("certificate has too many delegations".to_string());
    }

    let canister_id = Principal::try_from_slice(canister_id)
        .map_err(|err| format!("invalid canister id: {err}"))?;

    // Check cheap tree structure, canister ranges, and subnet public key before
    // running the expensive BLS pairing check.
    let canister_ranges = extract_canister_ranges(cert, subnet_id)?;
    if !principal_is_within_ranges(&canister_id, &canister_ranges) {
        // This subnet is not authorized to answer for this canister.
        return Err(format!(
            "canister {canister_id} is not in the delegated subnet's canister ranges"
        ));
    }

    let public_key_path = ["subnet".as_bytes(), subnet_id, "public_key".as_bytes()];
    let LookupResult::Found(subnet_public_key) = cert.tree.lookup_path(&public_key_path) else {
        return Err("subnet public key not found in delegation certificate".to_string());
    };
    extract_der(subnet_public_key)?;
    let subnet_key_der: [u8; DER_KEY_LEN] = subnet_public_key
        .try_into()
        .expect("extract_der verified exact DER length");

    // Only the signature is checked here. A subnet delegation is not reissued
    // on a regular basis, so its `/time` says nothing about freshness.
    verify_certificate_signature(cert, root_public_key)?;
    Ok(VerifiedSubnet {
        public_key_der: subnet_key_der,
        ranges: Arc::from(canister_ranges),
    })
}

fn extract_canister_ranges<S: AsRef<[u8]> + Clone>(
    cert: &Certificate<S>,
    subnet_id: &[u8],
) -> Result<Vec<(Principal, Principal)>, String> {
    // Current layout: /canister_ranges/<subnet_id>/<range_key>, which splits
    // one subnet's ranges over several leaves.
    let canister_ranges_path = ["canister_ranges".as_bytes(), subnet_id];
    match cert.tree.lookup_subtree(&canister_ranges_path) {
        SubtreeLookupResult::Found(subnet_tree) => {
            let mut ranges = Vec::new();
            collect_ranges_from_node(subnet_tree.as_ref(), &mut ranges)?;
            Ok(ranges)
        }
        SubtreeLookupResult::Absent | SubtreeLookupResult::Unknown => {
            // Legacy layout: /subnet/<subnet_id>/canister_ranges.
            let legacy_path = ["subnet".as_bytes(), subnet_id, "canister_ranges".as_bytes()];
            match cert.tree.lookup_path(&legacy_path) {
                LookupResult::Found(range_data) => parse_canister_ranges(range_data),
                _ => {
                    Err("subnet canister id ranges not found in delegation certificate".to_string())
                }
            }
        }
    }
}

/// Traverses `/canister_ranges/<subnet_id>` directly without allocating label
/// paths or performing redundant `lookup_path` walks.
fn collect_ranges_from_node<S: AsRef<[u8]>>(
    node: &HashTreeNode<S>,
    out: &mut Vec<(Principal, Principal)>,
) -> Result<(), String> {
    match node {
        HashTreeNode::Fork(pair) => {
            collect_ranges_from_node(&pair.0, out)?;
            collect_ranges_from_node(&pair.1, out)?;
        }
        HashTreeNode::Labeled(_, child) => {
            if let HashTreeNode::Leaf(range_data) = child.as_ref() {
                parse_canister_ranges_into(range_data.as_ref(), out)?;
            }
        }
        HashTreeNode::Empty() | HashTreeNode::Pruned(_) | HashTreeNode::Leaf(_) => {}
    }
    Ok(())
}

pub(crate) fn extract_certificate_time<S: AsRef<[u8]>>(
    certificate: &Certificate<S>,
) -> Result<u128, String> {
    let LookupResult::Found(encoded_certificate_time) =
        certificate.tree.lookup_path(["time".as_bytes()])
    else {
        return Err("missing time path in certificate tree".to_string());
    };

    decode_leb128_u128(encoded_certificate_time)
        .map_err(|err| format!("failed to decode certificate time: {err}"))
}

pub(crate) fn check_certificate_time(
    certificate_time: u128,
    current_time_ns: u128,
    allowed_certificate_time_offset_ns: u128,
) -> Result<(), String> {
    let max_certificate_time = current_time_ns.saturating_add(allowed_certificate_time_offset_ns);
    let min_certificate_time = current_time_ns.saturating_sub(allowed_certificate_time_offset_ns);

    if certificate_time > max_certificate_time {
        return Err(format!(
            "certificate time {certificate_time} is too far in the future, max: {max_certificate_time}"
        ));
    }
    if certificate_time < min_certificate_time {
        return Err(format!(
            "certificate time {certificate_time} is too far in the past, min: {min_certificate_time}"
        ));
    }
    Ok(())
}

#[cfg(test)]
pub(crate) fn verify_certificate_time<S: AsRef<[u8]>>(
    certificate: &Certificate<S>,
    current_time_ns: u128,
    allowed_certificate_time_offset_ns: u128,
) -> Result<(), String> {
    let certificate_time = extract_certificate_time(certificate)?;
    check_certificate_time(
        certificate_time,
        current_time_ns,
        allowed_certificate_time_offset_ns,
    )
}

fn verify_certificate_signature<S: AsRef<[u8]>>(
    certificate: &Certificate<S>,
    der_key: &[u8],
) -> Result<(), String> {
    let mut msg = [0u8; IC_STATE_ROOT_DOMAIN_SEPARATOR.len() + 32];
    msg[..IC_STATE_ROOT_DOMAIN_SEPARATOR.len()].copy_from_slice(IC_STATE_ROOT_DOMAIN_SEPARATOR);
    msg[IC_STATE_ROOT_DOMAIN_SEPARATOR.len()..].copy_from_slice(&certificate.tree.digest());

    let public_key = extract_der(der_key)?;
    verify_bls_signature_cached(public_key, certificate.signature.as_ref(), &msg)
}

/// Verifies a BLS signature, short-circuiting on a previously verified triple.
///
/// A subnet delegation certificate is stable for long stretches, so the same
/// signature is re-verified on request after request. Caching the successful
/// verifications keeps that off the hot path; see [`SignatureCache`].
fn verify_bls_signature_cached(
    public_key: &[u8],
    signature: &[u8],
    msg: &[u8],
) -> Result<(), String> {
    let entry = SignatureCache::entry(&[BLS_SIG_CACHE_DOMAIN, public_key, signature, msg]);
    if SignatureCache::global().contains(&entry) {
        return Ok(());
    }

    ic_verify_bls_signature::verify_bls_signature(signature, msg, public_key)
        .map_err(|_| "certificate signature verification failed".to_string())?;

    SignatureCache::global().insert(entry, 0);
    Ok(())
}

/// Strips the DER prefix from a BLS public key.
fn extract_der(buf: &[u8]) -> Result<&[u8], String> {
    if buf.len() != DER_KEY_LEN {
        return Err(format!(
            "DER key length mismatch: {}, expected: {DER_KEY_LEN}",
            buf.len()
        ));
    }
    if buf[..DER_PREFIX.len()] != DER_PREFIX[..] {
        return Err("DER key prefix mismatch".to_string());
    }
    Ok(&buf[DER_PREFIX.len()..])
}

/// Parses a certificate from its CBOR encoding.
pub fn parse_certificate_cbor(certificate_cbor: &[u8]) -> Result<OwnedCertificate, String> {
    decode_certificate(certificate_cbor)
}

pub(crate) fn decode_certificate<'de, S: AsRef<[u8]>>(
    certificate_cbor: &'de [u8],
) -> Result<Certificate<S>, String>
where
    Certificate<S>: Deserialize<'de>,
{
    // 0xd9d9f7 (cf. https://tools.ietf.org/html/rfc7049#section-2.4.5) is the
    // self-describing CBOR tag required to be present by the interface spec.
    let body = certificate_cbor
        .strip_prefix(&[0xd9, 0xd9, 0xf7])
        .ok_or_else(|| "certificate CBOR doesn't have a self-describing tag".to_string())?;
    cbor_from_slice_borrowed(body).map_err(|e| format!("failed to parse certificate CBOR: {e}"))
}

fn principal_is_within_ranges(principal: &Principal, ranges: &[(Principal, Principal)]) -> bool {
    ranges
        .iter()
        .any(|(start, end)| principal >= start && principal <= end)
}

/// Parses a CBOR array of `[start, end]` principal pairs.
fn parse_canister_ranges(data: &[u8]) -> Result<Vec<(Principal, Principal)>, String> {
    let mut out = Vec::new();
    parse_canister_ranges_into(data, &mut out)?;
    Ok(out)
}

fn parse_canister_ranges_into(
    data: &[u8],
    out: &mut Vec<(Principal, Principal)>,
) -> Result<(), String> {
    let ranges: Vec<(ByteBuf, ByteBuf)> = cbor_from_slice(data)
        .map_err(|err| format!("failed to parse canister ranges CBOR: {err}"))?;
    out.reserve(ranges.len());
    for (start, end) in ranges {
        // `Principal::from_slice` panics on an over-long slice, and this
        // input is attacker-controlled until the signature checks out.
        let start = Principal::try_from_slice(&start)
            .map_err(|err| format!("invalid canister range start: {err}"))?;
        let end = Principal::try_from_slice(&end)
            .map_err(|err| format!("invalid canister range end: {err}"))?;
        out.push((start, end));
    }
    Ok(())
}

/// Decodes an unsigned LEB128 integer, as the state tree encodes `/time`.
fn decode_leb128_u128(mut bytes: &[u8]) -> Result<u128, String> {
    let mut result: u128 = 0;
    let mut shift: u32 = 0;
    loop {
        let (&byte, rest) = bytes
            .split_first()
            .ok_or_else(|| "truncated LEB128 integer".to_string())?;
        bytes = rest;

        let payload = u128::from(byte & 0x7f);
        // Reject any byte whose bits would not survive the shift, so a padded
        // or oversized encoding cannot silently wrap to a small timestamp.
        if shift >= u128::BITS || (payload << shift) >> shift != payload {
            return Err("LEB128 integer overflows u128".to_string());
        }
        result |= payload << shift;

        if byte & 0x80 == 0 {
            return Ok(result);
        }
        shift += 7;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ic_certification::{Certificate, Delegation, HashTree, empty, fork, labeled, leaf};
    use ic_verify_bls_signature::PrivateKey;

    #[test]
    fn leb128_round_trips_and_rejects_bad_encodings() {
        assert_eq!(decode_leb128_u128(&[0x00]).unwrap(), 0);
        assert_eq!(decode_leb128_u128(&[0x7f]).unwrap(), 127);
        assert_eq!(decode_leb128_u128(&[0x80, 0x01]).unwrap(), 128);
        // A realistic IC timestamp in nanoseconds.
        assert_eq!(
            decode_leb128_u128(&[0x80, 0xd3, 0xcf, 0xe9, 0xd6, 0xf8, 0x8e, 0xb9, 0x18]).unwrap(),
            1_761_536_123_382_000_000
        );
        // Trailing bytes after the terminator are ignored, as in the reference
        // implementation, which reads the integer out of a longer buffer.
        assert_eq!(decode_leb128_u128(&[0x01, 0xff]).unwrap(), 1);

        assert!(decode_leb128_u128(&[]).is_err());
        assert!(decode_leb128_u128(&[0x80]).is_err());
        assert!(decode_leb128_u128(&[0x80; 32]).is_err());
    }

    #[test]
    fn der_prefix_and_length_are_enforced() {
        let key = [0u8; KEY_LENGTH];
        let mut der = DER_PREFIX.to_vec();
        der.extend_from_slice(&key);
        assert_eq!(extract_der(&der).unwrap(), key.to_vec());

        assert!(extract_der(&der[..der.len() - 1]).is_err());

        let mut wrong_prefix = der.clone();
        wrong_prefix[0] ^= 0xff;
        assert!(extract_der(&wrong_prefix).is_err());
    }

    #[test]
    fn canister_ranges_bound_the_delegated_subnet() {
        let low = Principal::from_slice(&[0, 0, 0, 0, 0, 0, 0, 0, 1, 1]);
        let high = Principal::from_slice(&[0, 0, 0, 0, 0, 0, 0, 10, 1, 1]);
        let ranges = vec![(low, high)];

        assert!(principal_is_within_ranges(&low, &ranges));
        assert!(principal_is_within_ranges(&high, &ranges));
        assert!(!principal_is_within_ranges(
            &Principal::anonymous(),
            &ranges
        ));
        // An empty or fully pruned range list proves no authority.
        assert!(!principal_is_within_ranges(&low, &[]));
    }

    #[test]
    fn canister_ranges_reject_malformed_principals() {
        let encoded = cbor2::to_vec(&vec![(
            ByteBuf::from(vec![0u8; 10]),
            ByteBuf::from(vec![0u8; 10]),
        )])
        .unwrap();
        assert_eq!(parse_canister_ranges(&encoded).unwrap().len(), 1);

        // A principal is at most 29 bytes; the reference implementation panics
        // on this input instead of reporting an error.
        let oversized = cbor2::to_vec(&vec![(
            ByteBuf::from(vec![0u8; 30]),
            ByteBuf::from(vec![0u8; 10]),
        )])
        .unwrap();
        assert!(parse_canister_ranges(&oversized).is_err());

        assert!(parse_canister_ranges(b"not cbor").is_err());
    }

    #[test]
    fn certificate_time_is_bounded_in_both_directions() {
        let now: u128 = 1_761_536_123_382_000_000;
        let offset: u128 = 300_000_000_000;

        let certificate_at = |time: u128| {
            let mut encoded = Vec::new();
            let mut value = time;
            loop {
                let mut byte = (value & 0x7f) as u8;
                value >>= 7;
                if value != 0 {
                    byte |= 0x80;
                }
                encoded.push(byte);
                if value == 0 {
                    break;
                }
            }
            Certificate {
                tree: labeled(b"time".to_vec(), leaf(encoded)),
                signature: vec![],
                delegation: None,
            }
        };

        verify_certificate_time(&certificate_at(now), now, offset).unwrap();
        verify_certificate_time(&certificate_at(now - offset), now, offset).unwrap();
        verify_certificate_time(&certificate_at(now + offset), now, offset).unwrap();

        let err =
            verify_certificate_time(&certificate_at(now + offset + 1), now, offset).unwrap_err();
        assert!(err.contains("too far in the future"), "{err}");

        let err =
            verify_certificate_time(&certificate_at(now - offset - 1), now, offset).unwrap_err();
        assert!(err.contains("too far in the past"), "{err}");

        let no_time = Certificate {
            tree: empty(),
            signature: vec![],
            delegation: None,
        };
        assert!(verify_certificate_time(&no_time, now, offset).is_err());
    }

    fn tagged_cbor(certificate: &Certificate) -> Vec<u8> {
        let mut out = vec![0xd9, 0xd9, 0xf7];
        out.extend(cbor2::to_vec(certificate).unwrap());
        out
    }

    /// Builds certificates the way a subnet does, so the delegation path can
    /// be exercised end to end instead of only in pieces. `ic-verify-bls-
    /// signature` exposes signing, so no test-only certificate builder crate
    /// is needed (the reference implementation's is unpublished).
    struct TestSubnet {
        root_key: PrivateKey,
        subnet_key: PrivateKey,
        subnet_id: Vec<u8>,
    }

    impl TestSubnet {
        const NOW_NS: u128 = 1_761_536_123_382_000_000;

        fn new() -> Self {
            Self {
                root_key: test_private_key(1),
                subnet_key: test_private_key(2),
                subnet_id: vec![0, 0, 0, 0, 0, 0, 0, 2, 1, 1],
            }
        }

        fn root_key_der(&self) -> Vec<u8> {
            der_encode(&self.root_key)
        }

        fn sign(&self, key: &PrivateKey, tree: &HashTree) -> Vec<u8> {
            let mut msg = IC_STATE_ROOT_DOMAIN_SEPARATOR.to_vec();
            msg.extend_from_slice(&tree.digest());
            key.sign(&msg).serialize().to_vec()
        }

        /// The certificate the subnet delegation is proved by, laid out either
        /// in the current `/canister_ranges` form or the legacy
        /// `/subnet/<id>/canister_ranges` one.
        fn delegation_certificate(
            &self,
            ranges: &[(Principal, Principal)],
            legacy_layout: bool,
        ) -> Certificate {
            let encoded_ranges = cbor2::to_vec(
                &ranges
                    .iter()
                    .map(|(start, end)| {
                        (
                            ByteBuf::from(start.as_slice().to_vec()),
                            ByteBuf::from(end.as_slice().to_vec()),
                        )
                    })
                    .collect::<Vec<_>>(),
            )
            .unwrap();

            let public_key = labeled(b"public_key".to_vec(), leaf(der_encode(&self.subnet_key)));
            // A fork's labels have to be in order for `lookup_subtree` to find
            // them, exactly as a subnet builds the tree.
            let tree = if legacy_layout {
                let subnet = labeled(
                    b"subnet".to_vec(),
                    labeled(
                        self.subnet_id.clone(),
                        fork(
                            labeled(b"canister_ranges".to_vec(), leaf(encoded_ranges)),
                            public_key,
                        ),
                    ),
                );
                fork(
                    subnet,
                    labeled(b"time".to_vec(), leaf(encode_leb128(Self::NOW_NS))),
                )
            } else {
                let canister_ranges = labeled(
                    b"canister_ranges".to_vec(),
                    labeled(
                        self.subnet_id.clone(),
                        // The subnet's ranges are split over range keys.
                        labeled(b"0".to_vec(), leaf(encoded_ranges)),
                    ),
                );
                let subnet = labeled(
                    b"subnet".to_vec(),
                    labeled(self.subnet_id.clone(), public_key),
                );
                fork(
                    canister_ranges,
                    fork(
                        subnet,
                        labeled(b"time".to_vec(), leaf(encode_leb128(Self::NOW_NS))),
                    ),
                )
            };
            let signature = self.sign(&self.root_key, &tree);
            Certificate {
                tree,
                signature,
                delegation: None,
            }
        }

        /// A certificate signed by the subnet key and delegated from the root.
        fn certificate(&self, delegation_certificate: &Certificate) -> Certificate {
            let tree = labeled(b"time".to_vec(), leaf(encode_leb128(Self::NOW_NS)));
            let signature = self.sign(&self.subnet_key, &tree);
            Certificate {
                tree,
                signature,
                delegation: Some(Delegation {
                    subnet_id: self.subnet_id.clone(),
                    certificate: tagged_cbor(delegation_certificate),
                }),
            }
        }
    }

    fn test_private_key(seed: u8) -> PrivateKey {
        let mut bytes = [0u8; 32];
        bytes[31] = seed;
        PrivateKey::deserialize(&bytes).unwrap()
    }

    fn der_encode(key: &PrivateKey) -> Vec<u8> {
        let mut der = DER_PREFIX.to_vec();
        der.extend_from_slice(&key.public_key().serialize());
        der
    }

    fn encode_leb128(mut value: u128) -> Vec<u8> {
        let mut encoded = Vec::new();
        loop {
            let mut byte = (value & 0x7f) as u8;
            value >>= 7;
            if value != 0 {
                byte |= 0x80;
            }
            encoded.push(byte);
            if value == 0 {
                return encoded;
            }
        }
    }

    #[test]
    fn a_delegated_certificate_verifies_under_the_root_key() {
        let subnet = TestSubnet::new();
        let canister_id = Principal::from_slice(&[0, 0, 0, 0, 0, 0, 0, 5, 1, 1]);
        let ranges = [(
            Principal::from_slice(&[0, 0, 0, 0, 0, 0, 0, 0, 1, 1]),
            Principal::from_slice(&[0, 0, 0, 0, 0, 0, 0, 10, 1, 1]),
        )];

        for legacy_layout in [false, true] {
            let delegation_certificate = subnet.delegation_certificate(&ranges, legacy_layout);
            let certificate = subnet.certificate(&delegation_certificate);

            verify_certificate(
                &certificate,
                canister_id.as_slice(),
                &subnet.root_key_der(),
                TestSubnet::NOW_NS,
                300_000_000_000,
            )
            .unwrap_or_else(|err| panic!("legacy_layout={legacy_layout}: {err}"));
        }
    }

    #[test]
    fn chunked_subnet_certificate_still_checks_the_root_signature() {
        let subnet = TestSubnet::new();
        let id = Principal::from_slice(&[1]);
        let delegation = subnet.delegation_certificate(&[(id, id)], false);
        let mut cert = subnet.certificate(&delegation);
        let encoded = &mut cert.delegation.as_mut().unwrap().certificate;
        // Replace the byte string "time" with two chunks of the same label.
        let i = encoded.windows(5).position(|w| w == b"\x44time").unwrap();
        encoded.splice(i..i + 5, *b"\x5f\x42ti\x42me\xff");
        assert!(needs_owned_cbor_storage(
            &decode_certificate::<&[u8]>(encoded).unwrap_err()
        ));
        let verify =
            |root: &[u8]| verify_certificate(&cert, id.as_slice(), root, TestSubnet::NOW_NS, 0);
        verify(&subnet.root_key_der()).unwrap();
        assert_eq!(
            verify(&der_encode(&test_private_key(3))).unwrap_err(),
            "certificate signature verification failed"
        );
    }

    #[test]
    fn malformed_cbor_is_not_decoded_twice() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        static CALLS: AtomicUsize = AtomicUsize::new(0);
        fn counting_decode<'de, S: AsRef<[u8]>>(
            bytes: &'de [u8],
        ) -> Result<ic_certification::certificate::Certificate<S>, String>
        where
            ic_certification::certificate::Certificate<S>: Deserialize<'de>,
        {
            CALLS.fetch_add(1, Ordering::Relaxed);
            decode_certificate(bytes)
        }

        // Missing self-describing tag, invalid CBOR syntax, wrong field type
        // (integer instead of byte string), and trailing bytes.
        let wrong_type = [
            0xd9, 0xd9, 0xf7, 0xa2, 0x64, b't', b'r', b'e', b'e', 0x81, 0x00, 0x69, b's', b'i',
            b'g', b'n', b'a', b't', b'u', b'r', b'e', 0x01,
        ];
        let mut with_trailing = tagged_cbor(&Certificate {
            tree: empty(),
            signature: vec![],
            delegation: None,
        });
        with_trailing.push(0x00);

        for malformed in [
            &[][..],
            &[0xd9, 0xd9, 0xf7, 0xff],
            &wrong_type,
            &with_trailing,
        ] {
            CALLS.store(0, Ordering::Relaxed);
            let res: Result<(), String> =
                with_cbor_storage!(counting_decode(malformed), |_c| { Ok(()) });
            assert!(res.is_err());
            assert_eq!(CALLS.load(Ordering::Relaxed), 1);
        }
    }

    #[test]
    fn a_delegated_certificate_is_bound_to_the_subnet_ranges_and_keys() {
        let subnet = TestSubnet::new();
        let ranges = [(
            Principal::from_slice(&[0, 0, 0, 0, 0, 0, 0, 0, 1, 1]),
            Principal::from_slice(&[0, 0, 0, 0, 0, 0, 0, 10, 1, 1]),
        )];
        let delegation_certificate = subnet.delegation_certificate(&ranges, false);
        let certificate = subnet.certificate(&delegation_certificate);
        let offset = 300_000_000_000;

        // A canister the delegated subnet does not host.
        let outside = Principal::from_slice(&[0, 0, 0, 0, 0, 0, 0, 11, 1, 1]);
        let err = verify_certificate(
            &certificate,
            outside.as_slice(),
            &subnet.root_key_der(),
            TestSubnet::NOW_NS,
            offset,
        )
        .unwrap_err();
        assert!(
            err.contains("not in the delegated subnet's canister ranges"),
            "{err}"
        );

        let canister_id = Principal::from_slice(&[0, 0, 0, 0, 0, 0, 0, 5, 1, 1]);

        // A root key that did not sign the delegation.
        let err = verify_certificate(
            &certificate,
            canister_id.as_slice(),
            &der_encode(&test_private_key(3)),
            TestSubnet::NOW_NS,
            offset,
        )
        .unwrap_err();
        assert_eq!(err, "certificate signature verification failed");

        // A certificate signed by the root key directly, rather than by the
        // subnet key the delegation names.
        let mut forged = certificate.clone();
        forged.signature = subnet.sign(&subnet.root_key, &forged.tree);
        let err = verify_certificate(
            &forged,
            canister_id.as_slice(),
            &subnet.root_key_der(),
            TestSubnet::NOW_NS,
            offset,
        )
        .unwrap_err();
        assert_eq!(err, "certificate signature verification failed");

        // A tampered tree no longer matches the signature.
        let mut tampered = certificate.clone();
        tampered.tree = labeled(
            b"time".to_vec(),
            leaf(encode_leb128(TestSubnet::NOW_NS + 1)),
        );
        assert!(
            verify_certificate(
                &tampered,
                canister_id.as_slice(),
                &subnet.root_key_der(),
                TestSubnet::NOW_NS,
                offset,
            )
            .is_err()
        );
    }

    #[test]
    fn a_delegation_without_ranges_is_rejected() {
        let subnet = TestSubnet::new();
        let canister_id = Principal::from_slice(&[0, 0, 0, 0, 0, 0, 0, 5, 1, 1]);

        // A well-formed, correctly ordered tree that simply carries no canister
        // ranges under either the current or the legacy path.
        let tree = fork(
            labeled(
                b"subnet".to_vec(),
                labeled(
                    subnet.subnet_id.clone(),
                    labeled(b"public_key".to_vec(), leaf(der_encode(&subnet.subnet_key))),
                ),
            ),
            labeled(b"time".to_vec(), leaf(encode_leb128(TestSubnet::NOW_NS))),
        );
        let signature = subnet.sign(&subnet.root_key, &tree);
        let delegation_certificate = Certificate {
            tree,
            signature,
            delegation: None,
        };
        let certificate = subnet.certificate(&delegation_certificate);

        let err = verify_certificate(
            &certificate,
            canister_id.as_slice(),
            &subnet.root_key_der(),
            TestSubnet::NOW_NS,
            300_000_000_000,
        )
        .unwrap_err();
        assert!(err.contains("canister id ranges not found"), "{err}");
    }

    #[test]
    fn a_delegation_may_not_be_delegated() {
        let inner = Certificate {
            tree: empty(),
            signature: vec![],
            delegation: None,
        };
        let nested = Certificate {
            tree: empty(),
            signature: vec![],
            delegation: Some(Delegation {
                subnet_id: vec![1],
                certificate: tagged_cbor(&inner),
            }),
        };
        let delegation = Delegation {
            subnet_id: vec![1],
            certificate: tagged_cbor(&nested),
        };
        let err = verify_delegation(&delegation, &[0u8; 10], &[]).unwrap_err();
        assert_eq!(err, "certificate has too many delegations");
    }

    #[test]
    fn certificate_cbor_requires_the_self_describing_tag() {
        let certificate = Certificate {
            tree: empty(),
            signature: vec![],
            delegation: None,
        };
        let _: ic_agent::Certificate = parse_certificate_cbor(&tagged_cbor(&certificate)).unwrap();

        assert_eq!(
            parse_certificate_cbor(&[]).unwrap_err(),
            "certificate CBOR doesn't have a self-describing tag"
        );
        assert!(
            parse_certificate_cbor(&cbor2::to_vec(&certificate).unwrap())
                .unwrap_err()
                .contains("self-describing tag")
        );
    }

    #[test]
    fn empty_ranges_authorize_no_canisters() {
        let subnet = TestSubnet::new();
        for legacy in [false, true] {
            let delegation = subnet.delegation_certificate(&[], legacy);
            let certificate = subnet.certificate(&delegation);
            let err = verify_certificate(
                &certificate,
                &[3],
                &subnet.root_key_der(),
                TestSubnet::NOW_NS,
                0,
            )
            .unwrap_err();
            assert!(err.contains("not in the delegated subnet's canister ranges"));
        }
    }

    #[test]
    fn pruning_ranges_does_not_remove_the_scope_check() {
        let subnet = TestSubnet::new();
        let inside = Principal::from_slice(&[1]);
        let outside = Principal::from_slice(&[3]);
        let ranges = [(inside, Principal::from_slice(&[2]))];
        let mut delegation = subnet.delegation_certificate(&ranges, false);
        let verify = |delegation: &Certificate, canister: &Principal| {
            verify_certificate(
                &subnet.certificate(delegation),
                canister.as_slice(),
                &subnet.root_key_der(),
                TestSubnet::NOW_NS,
                0,
            )
        };
        verify(&delegation, &inside).unwrap();
        assert!(verify(&delegation, &outside).is_err());
        let range_subtree = match delegation
            .tree
            .lookup_subtree([b"canister_ranges".as_slice(), subnet.subnet_id.as_slice()])
        {
            SubtreeLookupResult::Found(tree) => tree,
            _ => panic!("missing fixture subtree"),
        };
        let original_digest = delegation.tree.digest();
        delegation.tree = fork(
            labeled(
                b"canister_ranges".to_vec(),
                labeled(
                    subnet.subnet_id.clone(),
                    ic_certification::pruned(range_subtree.digest()),
                ),
            ),
            fork(
                labeled(
                    b"subnet".to_vec(),
                    labeled(
                        subnet.subnet_id.clone(),
                        labeled(b"public_key".to_vec(), leaf(der_encode(&subnet.subnet_key))),
                    ),
                ),
                labeled(b"time".to_vec(), leaf(encode_leb128(TestSubnet::NOW_NS))),
            ),
        );
        // Pruning preserves the original root signature, including cache hits.
        assert_eq!(delegation.tree.digest(), original_digest);
        for canister in [inside, outside] {
            let err = verify(&delegation, &canister).unwrap_err();
            assert!(err.contains("not in the delegated subnet's canister ranges"));
        }
    }
}
