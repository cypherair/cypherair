import Foundation

struct ContactKeySummary: Identifiable, Hashable, Sendable {
    var id: String { keyId }

    let keyId: String
    let contactId: String
    let fingerprint: String
    let primaryUserId: String?
    let displayName: String
    let email: String?
    let keyVersion: UInt8
    let suite: PGPKeySuite
    let primaryAlgo: String
    let subkeyAlgo: String?
    let hasEncryptionSubkey: Bool
    let isRevoked: Bool
    let isExpired: Bool
    let manualVerificationState: ContactVerificationState
    let usageState: ContactKeyUsageState
    let certificationProjection: ContactCertificationProjection
    /// Messages to this key, or signatures from it, rest on P-256 or
    /// Curve25519 alone, as the engine reads the certificate.
    let restsOnP256OrCurve25519: Bool

    var shortKeyId: String {
        IdentityPresentation.shortKeyId(from: fingerprint)
    }

    var canEncryptTo: Bool {
        hasEncryptionSubkey && !isRevoked && !isExpired
    }

    var isVerified: Bool {
        manualVerificationState.isVerified
    }
}
