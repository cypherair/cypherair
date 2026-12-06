import Foundation

/// FFI-owned entry point for whether messages to a certificate, and signatures
/// from it, rest on P-256 or Curve25519 alone.
///
/// The rule lives in `pgp-mobile/src/curve_exposure.rs`. The engine reads the
/// answer off the certificate's own algorithms on every call and nothing is
/// stored, so it is asked wherever it is shown. A message signature carries its
/// own answer, `DetailedSignatureVerification.Entry.madeByP256OrCurve25519Key`.
///
/// As in `PGPMessageFormatAdapter`, the engine is constructed here: the call
/// reads a public certificate, touches no custody, and the engine is stateless.
enum PGPCurveExposureAdapter {
    static func exposure(of certificate: Data) throws -> CurveExposure {
        do {
            return try PgpEngine().curveExposure(certData: certificate)
        } catch {
            throw PGPErrorMapper.map(error) { .invalidKeyData(reason: $0) }
        }
    }
}
