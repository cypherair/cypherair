//! Which certificates and signatures rest on P-256 or Curve25519 alone, and
//! which subkeys receive a message's session key (issue 1091).
//!
//! The expected answers come from the algorithm list in that issue: ECDSA and
//! ECDH on NIST P-256, EdDSALegacy on Ed25519Legacy, ECDH on Curve25519Legacy,
//! Ed25519, and X25519 count; the RFC 9980 composites, Curve448, and RSA do not.

mod common;

use common::composite::{SoftwareCompositeHighMaterial, SoftwareCompositeMaterial};
use common::secure_enclave::SoftwareP256Material;

use openpgp::cert::{CertBuilder, CipherSuite};
use openpgp::policy::StandardPolicy;
use openpgp::serialize::Serialize;
use openpgp::types::{KeyFlags, PublicKeyAlgorithm};
use pgp_mobile::curve_exposure::CurveExposure;
use pgp_mobile::keys::{self, KeySuite, KeyValidity, SecureEnclaveCertificateVersion};
use pgp_mobile::signature_details::DetailedSignatureStatus;
use pgp_mobile::{decrypt, encrypt, PgpEngine};
use sequoia_openpgp as openpgp;

const TEXT: &[u8] = b"curve exposure";

struct Case {
    name: &'static str,
    public_cert: Vec<u8>,
    signed_message: Vec<u8>,
    expected: CurveExposure,
}

fn exposed() -> CurveExposure {
    CurveExposure {
        messages: true,
        signing: true,
    }
}

fn not_exposed() -> CurveExposure {
    CurveExposure {
        messages: false,
        signing: false,
    }
}

fn portable(
    engine: &PgpEngine,
    name: &'static str,
    suite: KeySuite,
    expected: CurveExposure,
) -> Case {
    let key = keys::generate_key_with_suite(name.to_string(), None, KeyValidity::Never, suite)
        .expect("portable key generates");
    Case {
        name,
        signed_message: engine
            .sign_cleartext(TEXT.to_vec(), key.cert_data.clone())
            .expect("portable key signs"),
        public_cert: key.public_key_data,
        expected,
    }
}

fn device_bound_p256(
    engine: &PgpEngine,
    name: &'static str,
    version: SecureEnclaveCertificateVersion,
) -> Case {
    let material =
        SoftwareP256Material::generate(version, KeyValidity::Never).expect("P-256 generates");
    Case {
        name,
        signed_message: engine
            .sign_cleartext_with_external_p256_signer(
                TEXT.to_vec(),
                material.public_key_data.clone(),
                material.signing_key_fingerprint.clone(),
                material.signing_provider(),
            )
            .expect("P-256 key signs"),
        public_cert: material.public_key_data,
        // ECDSA on NIST P-256 and ECDH on NIST P-256: both listed.
        expected: exposed(),
    }
}

fn imported(
    engine: &PgpEngine,
    name: &'static str,
    builder: CertBuilder,
    expected: CurveExposure,
) -> Case {
    let (cert, _) = builder
        .add_userid(format!("{name} <imported@example.test>"))
        .generate()
        .expect("imported key generates");
    let mut tsk = Vec::new();
    cert.as_tsk().serialize(&mut tsk).expect("TSK serializes");
    let mut public_cert = Vec::new();
    cert.serialize(&mut public_cert).expect("cert serializes");
    Case {
        name,
        signed_message: engine
            .sign_cleartext(TEXT.to_vec(), tsk)
            .expect("imported key signs"),
        public_cert,
        expected,
    }
}

#[test]
fn every_family_and_imported_key_reports_whether_it_rests_on_p256_or_curve25519() {
    let engine = PgpEngine::new();
    let composite = SoftwareCompositeMaterial::generate(KeyValidity::Never).expect("generates");
    let composite_high =
        SoftwareCompositeHighMaterial::generate(KeyValidity::Never).expect("generates");

    let cases = vec![
        // EdDSALegacy on Ed25519Legacy, ECDH on Curve25519Legacy.
        portable(
            &engine,
            "portableEd25519LegacyCurve25519Legacy",
            KeySuite::Ed25519LegacyCurve25519Legacy,
            exposed(),
        ),
        // Ed25519, X25519.
        portable(
            &engine,
            "portableEd25519X25519",
            KeySuite::Ed25519X25519,
            exposed(),
        ),
        // Ed448, X448: Curve448 does not count.
        portable(
            &engine,
            "portableEd448X448",
            KeySuite::Ed448X448,
            not_exposed(),
        ),
        // ML-DSA-65+Ed25519, ML-KEM-768+X25519: composites do not count.
        portable(
            &engine,
            "portableMlDsa65Ed25519MlKem768X25519",
            KeySuite::MlDsa65Ed25519MlKem768X25519,
            not_exposed(),
        ),
        // ML-DSA-87+Ed448, ML-KEM-1024+X448.
        portable(
            &engine,
            "portableMlDsa87Ed448MlKem1024X448",
            KeySuite::MlDsa87Ed448MlKem1024X448,
            not_exposed(),
        ),
        device_bound_p256(
            &engine,
            "deviceBoundEcdsaNistP256EcdhNistP256V4",
            SecureEnclaveCertificateVersion::V4,
        ),
        device_bound_p256(
            &engine,
            "deviceBoundEcdsaNistP256EcdhNistP256",
            SecureEnclaveCertificateVersion::V6,
        ),
        // ML-DSA-65+Ed25519, ML-KEM-768+X25519.
        Case {
            name: "deviceBoundMlDsa65Ed25519MlKem768X25519",
            signed_message: engine
                .sign_cleartext_with_external_composite_signer(
                    TEXT.to_vec(),
                    composite.public_key_data.clone(),
                    composite.signing_key_fingerprint.clone(),
                    composite.classical_eddsa_secret.clone(),
                    composite.signing_provider(),
                )
                .expect("composite key signs"),
            public_cert: composite.public_key_data.clone(),
            expected: not_exposed(),
        },
        // ML-DSA-87+Ed448, ML-KEM-1024+X448.
        Case {
            name: "deviceBoundMlDsa87Ed448MlKem1024X448",
            signed_message: engine
                .sign_cleartext_with_external_composite_high_signer(
                    TEXT.to_vec(),
                    composite_high.public_key_data.clone(),
                    composite_high.signing_key_fingerprint.clone(),
                    composite_high.classical_eddsa_secret.clone(),
                    composite_high.signing_provider(),
                )
                .expect("composite high key signs"),
            public_cert: composite_high.public_key_data.clone(),
            expected: not_exposed(),
        },
        // A v4 key from another implementation, which the suite label would
        // call Curve25519: ECDSA and ECDH on NIST P-256.
        imported(
            &engine,
            "imported P-256",
            CertBuilder::general_purpose(None::<&str>).set_cipher_suite(CipherSuite::P256),
            exposed(),
        ),
        // RSA does not count.
        imported(
            &engine,
            "imported RSA",
            CertBuilder::general_purpose(None::<&str>).set_cipher_suite(CipherSuite::RSA2k),
            not_exposed(),
        ),
        // A primary key that only certifies, EdDSALegacy on Ed25519Legacy, and
        // an RSA signing subkey: whoever breaks the primary can bind a signing
        // key of their own, so signatures rest on it. No encryption subkey.
        imported(
            &engine,
            "imported Ed25519 primary, RSA signing subkey",
            CertBuilder::new()
                .set_cipher_suite(CipherSuite::Cv25519)
                .add_subkey(KeyFlags::empty().set_signing(), None, CipherSuite::RSA2k),
            CurveExposure {
                messages: false,
                signing: true,
            },
        ),
    ];

    for case in cases {
        assert_eq!(
            engine
                .curve_exposure(case.public_cert.clone())
                .expect("cert parses"),
            case.expected,
            "{}",
            case.name
        );

        let verified = engine
            .verify_cleartext_detailed(case.signed_message, vec![case.public_cert])
            .expect("signature verifies");
        assert_eq!(verified.signatures.len(), 1, "{}", case.name);
        let entry = &verified.signatures[0];
        assert_eq!(
            entry.status,
            DetailedSignatureStatus::Valid,
            "{}",
            case.name
        );
        assert_eq!(
            entry.made_by_p256_or_curve25519_key, case.expected.signing,
            "{}",
            case.name
        );
    }
}

#[test]
fn message_to_classical_and_post_quantum_subkeys_goes_to_the_post_quantum_subkey_only() {
    let (cert, _) = CertBuilder::new()
        .set_cipher_suite(CipherSuite::MLDSA65_Ed25519)
        .set_profile(openpgp::Profile::RFC9580)
        .expect("RFC 9580 profile")
        .add_userid("Mixed <mixed@example.test>")
        .add_subkey(
            KeyFlags::empty().set_transport_encryption(),
            None,
            CipherSuite::Cv25519,
        )
        .add_transport_encryption_subkey()
        .generate()
        .expect("mixed cert generates");
    let mut public_cert = Vec::new();
    cert.serialize(&mut public_cert).expect("cert serializes");

    let policy = StandardPolicy::new();
    let encryption_subkeys: Vec<_> = cert
        .keys()
        .subkeys()
        .with_policy(&policy, None)
        .for_transport_encryption()
        .map(|ka| (ka.key().pk_algo(), ka.key().fingerprint().to_hex()))
        .collect();
    assert_eq!(
        encryption_subkeys.len(),
        2,
        "one classical, one post-quantum"
    );
    let post_quantum_fingerprint = encryption_subkeys
        .iter()
        .find(|(algo, _)| *algo == PublicKeyAlgorithm::MLKEM768_X25519)
        .map(|(_, fingerprint)| fingerprint.clone())
        .expect("post-quantum subkey");

    let ciphertext = encrypt::encrypt(TEXT, &[public_cert.clone()], None, None).expect("encrypts");
    assert_eq!(
        decrypt::parse_recipients(&ciphertext).expect("recipients parse"),
        vec![post_quantum_fingerprint]
    );

    // The classical subkey no longer receives the session key, so messages to
    // this certificate do not rest on it.
    assert!(
        !PgpEngine::new()
            .curve_exposure(public_cert)
            .expect("cert parses")
            .messages
    );
}
