//! Test vectors for the extra ECDSA certificate signature verifiers
//! (`bastion3270_net::transport::ecdsa::EXTRA_ECDSA_ALGS`).
//!
//! Project Wycheproof (<https://github.com/C2SP/wycheproof>) collects signatures that break
//! naive implementations: out-of-range and negative `r` / `s`, non-DER encodings, points not on
//! the curve, arithmetic edge cases (doubling inside the sum, `u1·G + u2·Q` at infinity), and
//! hashes longer than the curve order. Every vector must give exactly its expected result — a
//! verifier that accepts one `invalid` signature would let a forged host certificate through.
//!
//! Wycheproof has no vectors for P-521 with SHA-256 or SHA-384; those signatures were made by
//! OpenSSL as an independent reference, with changed messages, changed signatures and
//! signatures of another hash as invalid cases.
//!
//! The files are in `tests/data/` (see the README there).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use bastion3270_net::transport::ecdsa::EXTRA_ECDSA_ALGS;
use rustls_pki_types::{alg_id, AlgorithmIdentifier, SignatureVerificationAlgorithm};
use serde::Deserialize;

/// `ecdsa-with-SHA512` (`1.2.840.10045.4.3.4`, RFC 5758 §3.2) without parameters.
const ECDSA_SHA512: &[u8] = &[0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x04];

/// `id-ecPublicKey` with `secp521r1` (`1.3.132.0.35`, RFC 5480 §2.1.1.1).
const ECDSA_P521: &[u8] = &[
    0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x23,
];

/// One Wycheproof file in the `ecdsa_verify_schema_v1.json` format.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct TestFile {
    number_of_tests: usize,
    test_groups: Vec<TestGroup>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct TestGroup {
    public_key: PublicKey,
    sha: String,
    tests: Vec<TestCase>,
}

#[derive(Deserialize)]
struct PublicKey {
    /// SEC 1 uncompressed point (`04 || X || Y`), as rustls passes it from the certificate.
    uncompressed: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct TestCase {
    tc_id: u32,
    comment: String,
    msg: String,
    sig: String,
    result: String,
}

fn hex(s: &str) -> Vec<u8> {
    assert!(s.len().is_multiple_of(2), "odd hex length: {s}");
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex digit"))
        .collect()
}

/// The verifiers for the curve `public_key_alg_id` whose signature algorithm starts with
/// `signature_oid`: one per encoding of the algorithm (`ecdsa-with-SHA512` is accepted with and
/// without explicit NULL parameters).
fn verifiers(
    public_key_alg_id: AlgorithmIdentifier,
    signature_oid: &[u8],
    encodings: usize,
) -> Vec<&'static dyn SignatureVerificationAlgorithm> {
    let found: Vec<_> = EXTRA_ECDSA_ALGS
        .iter()
        .copied()
        .filter(|v| v.public_key_alg_id() == public_key_alg_id)
        .filter(|v| v.signature_alg_id().as_ref().starts_with(signature_oid))
        .collect();
    assert_eq!(
        found.len(),
        encodings,
        "verifiers for the signature algorithm"
    );
    found
}

/// Runs every vector of `json` against every verifier and lists all mismatches.
fn check(json: &str, sha: &str, verifiers: &[&'static dyn SignatureVerificationAlgorithm]) {
    let file: TestFile = serde_json::from_str(json).expect("test vector JSON");

    let mut checked = 0;
    let mut failures = Vec::new();
    for group in &file.test_groups {
        assert_eq!(group.sha, sha);
        let key = hex(&group.public_key.uncompressed);
        for case in &group.tests {
            let expected_valid = match case.result.as_str() {
                "valid" => true,
                "invalid" => false,
                other => panic!("tcId {}: unexpected result {other}", case.tc_id),
            };
            let msg = hex(&case.msg);
            let sig = hex(&case.sig);
            for verifier in verifiers {
                let accepted = verifier.verify_signature(&key, &msg, &sig).is_ok();
                if accepted != expected_valid {
                    failures.push(format!(
                        "tcId {} ({}): expected {}, got {}",
                        case.tc_id,
                        case.comment,
                        case.result,
                        if accepted { "accepted" } else { "rejected" }
                    ));
                }
            }
            checked += 1;
        }
    }

    assert_eq!(checked, file.number_of_tests, "every vector was run");
    assert!(
        failures.is_empty(),
        "{} of {} vectors failed:\n{}",
        failures.len(),
        checked,
        failures.join("\n")
    );
}

#[test]
fn wycheproof_p256_sha512() {
    check(
        include_str!("data/wycheproof/ecdsa_secp256r1_sha512_test.json"),
        "SHA-512",
        &verifiers(alg_id::ECDSA_P256, ECDSA_SHA512, 2),
    );
}

#[test]
fn wycheproof_p384_sha512() {
    check(
        include_str!("data/wycheproof/ecdsa_secp384r1_sha512_test.json"),
        "SHA-512",
        &verifiers(alg_id::ECDSA_P384, ECDSA_SHA512, 2),
    );
}

#[test]
fn wycheproof_p521_sha512() {
    check(
        include_str!("data/wycheproof/ecdsa_secp521r1_sha512_test.json"),
        "SHA-512",
        &verifiers(AlgorithmIdentifier::from_slice(ECDSA_P521), ECDSA_SHA512, 2),
    );
}

#[test]
fn openssl_p521_sha256() {
    check(
        include_str!("data/openssl/ecdsa_secp521r1_sha256_openssl.json"),
        "SHA-256",
        &verifiers(
            AlgorithmIdentifier::from_slice(ECDSA_P521),
            alg_id::ECDSA_SHA256.as_ref(),
            1,
        ),
    );
}

#[test]
fn openssl_p521_sha384() {
    check(
        include_str!("data/openssl/ecdsa_secp521r1_sha384_openssl.json"),
        "SHA-384",
        &verifiers(
            AlgorithmIdentifier::from_slice(ECDSA_P521),
            alg_id::ECDSA_SHA384.as_ref(),
            1,
        ),
    );
}
