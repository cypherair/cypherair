//! Which keys rest on P-256 or Curve25519 alone.
//!
//! These are the curves the December 2026 advisories flag after weaknesses in
//! deployed public-key cryptography were disclosed privately; the post-quantum
//! standards are stated to be unaffected. A key counts when its RFC 9580
//! algorithm is ECDSA or ECDH on NIST P-256, EdDSALegacy on Ed25519Legacy, ECDH
//! on Curve25519Legacy, Ed25519, or X25519. The RFC 9980 composites pair a
//! curve with ML-DSA or ML-KEM and hold while either half holds, so they do not
//! count, and neither does Curve448, RSA, or any other algorithm.
//!
//! Every answer is read off the keys' own algorithms and curves when it is
//! asked, never off the key version or the suite label, and nothing is stored.

use openpgp::cert::prelude::*;
use openpgp::crypto::mpi;
use openpgp::packet::{key, Key};
use openpgp::parse::Parse;
use openpgp::policy::StandardPolicy;
use openpgp::types::{Curve, RevocationStatus};
use sequoia_openpgp as openpgp;

use crate::encrypt::session_key_recipients;
use crate::error::PgpError;

/// Where a certificate rests on P-256 or Curve25519 alone, as it can be used
/// now: an expired or revoked certificate answers false to both.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Record)]
pub struct CurveExposure {
    /// A message encrypted to this certificate would give its session key to at
    /// least one such key.
    pub messages: bool,
    /// The primary key or a signing subkey is such a key, so a signature from
    /// this certificate, or a new binding in it, can rest on that curve alone.
    pub signing: bool,
}

pub fn curve_exposure(cert_data: &[u8]) -> Result<CurveExposure, PgpError> {
    let cert = openpgp::Cert::from_bytes(cert_data).map_err(|e| PgpError::InvalidKeyData {
        reason: e.to_string(),
    })?;
    let policy = StandardPolicy::new();

    // `revoked(false)` below sees only each key's own revocation, so the
    // certificate's is checked here, as `encrypt` does.
    if matches!(
        cert.revocation_status(&policy, None),
        RevocationStatus::Revoked(_)
    ) {
        return Ok(CurveExposure {
            messages: false,
            signing: false,
        });
    }

    let messages = session_key_recipients(&cert, &policy)
        .iter()
        .any(|ka| rests_on_p256_or_curve25519(ka.key()));
    let signing = cert
        .keys()
        .with_policy(&policy, None)
        .supported()
        .alive()
        .revoked(false)
        .filter(|ka| ka.primary() || ka.for_signing())
        .any(|ka| rests_on_p256_or_curve25519(ka.key()));

    Ok(CurveExposure { messages, signing })
}

pub(crate) fn rests_on_p256_or_curve25519<P: key::KeyParts, R: key::KeyRole>(
    key: &Key<P, R>,
) -> bool {
    match key.mpis() {
        mpi::PublicKey::ECDSA { curve, .. } => *curve == Curve::NistP256,
        mpi::PublicKey::ECDH { curve, .. } => matches!(curve, Curve::NistP256 | Curve::Cv25519),
        mpi::PublicKey::EdDSA { curve, .. } => *curve == Curve::Ed25519,
        mpi::PublicKey::Ed25519 { .. } | mpi::PublicKey::X25519 { .. } => true,
        _ => false,
    }
}
