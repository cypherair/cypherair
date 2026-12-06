import CryptoKit
import Foundation
import LocalAuthentication
import Sealing
import os

/// The three session values and the identity wrapping and ML-KEM keys, alive
/// from unlock to relock. Relock erases the values; every later call throws `.locked`.
public final class UnlockedSession: @unchecked Sendable {
    private struct Values {
        var wrappingRootKey: SymmetricKey
        var identityCredential: SensitiveKeyBox
        var identityEnvelopeFactor: SensitiveKeyBox
    }

    public let identityWrappingKeyBlob: Data
    public let identityWrappingPublicKeyX963: Data
    public let identityKEMKeyBlob: Data
    public let identityKEMPublicKey: Data
    private let enclave: any Enclave
    private let values: OSAllocatedUnfairLock<Values?>

    init(rootSecret: borrowing SensitiveBuffer, metadata: SealedRootMetadata, enclave: any Enclave) {
        identityWrappingKeyBlob = metadata.identityWrappingKeyBlob
        identityWrappingPublicKeyX963 = metadata.identityWrappingPublicKeyX963
        identityKEMKeyBlob = metadata.identityKEMKeyBlob
        identityKEMPublicKey = metadata.identityKEMPublicKey
        self.enclave = enclave
        values = OSAllocatedUnfairLock(initialState: Values(
            wrappingRootKey: RootDerivations.wrappingRootKey(rootSecret: rootSecret),
            identityCredential: SensitiveKeyBox(RootDerivations.identityCredential(rootSecret: rootSecret)),
            identityEnvelopeFactor: SensitiveKeyBox(RootDerivations.identityEnvelopeFactor(rootSecret: rootSecret))
        ))
    }

    public var isLocked: Bool { values.withLock { $0 == nil } }

    /// One protected-data domain's key.
    public func domainKey(_ domain: String) throws(VaultError) -> SymmetricKey {
        guard let root = values.withLock({ $0?.wrappingRootKey }) else { throw .locked }
        return RootDerivations.domainKey(wrappingRootKey: root, domain: domain)
    }

    /// Runs `body` with the identity credential, for enclave keys the stores own.
    public func withIdentityCredential<R>(_ body: (borrowing SensitiveBuffer) throws -> R) throws -> R {
        guard let box = values.withLock({ $0?.identityCredential }) else { throw VaultError.locked }
        return try body(box.buffer)
    }

    /// A fresh context for one private operation: no biometric reuse, no
    /// passcode fallback. The caller evaluates the key's constraint on it inside
    /// the operation-prompt window, then disallows interaction, so the enclave
    /// never prompts on its own.
    public func operationContext(reason: String? = nil) -> LAContext {
        let context = LAContext()
        context.touchIDAuthenticationAllowableReuseDuration = 0
        context.localizedFallbackTitle = ""
        if let reason {
            context.localizedReason = reason
        }
        return context
    }

    /// Seals `plaintext` against the identity wrapping key and the identity
    /// ML-KEM key. Pure software, no prompt.
    public func sealForIdentity(
        plaintext: borrowing SensitiveBuffer,
        kind: SealedPayloadKind,
        associatedData: Data
    ) throws(VaultError) -> HybridSealedEnvelope {
        guard let factor = values.withLock({ $0?.identityEnvelopeFactor }) else { throw .locked }
        do {
            return try HybridSealedEnvelopeCodec.seal(
                plaintext: plaintext,
                kind: kind,
                associatedData: associatedData,
                kemKeyBlob: identityKEMKeyBlob,
                kemPublicKey: identityKEMPublicKey,
                sealingKeyBlob: identityWrappingKeyBlob,
                sealingPublicKeyX963: identityWrappingPublicKeyX963,
                factor: factor.buffer
            )
        } catch {
            throw .internalFailure("seal failed")
        }
    }

    /// Opens an identity envelope of either version: reconstructs the identity
    /// wrapping key with `context`, presenting the identity credential, and for
    /// the hybrid version the identity ML-KEM key, runs their enclave
    /// operations, then opens in software. Blocking while the
    /// enclave prompts; call off the main actor.
    public func openIdentityEnvelope(
        _ envelope: SealedEnvelope,
        kind: SealedPayloadKind,
        context: LAContext
    ) throws(VaultError) -> SensitiveBuffer {
        guard case let (credential, factor)? = values.withLock({ $0.map { ($0.identityCredential, $0.identityEnvelopeFactor) } }) else {
            throw .locked
        }
        switch envelope {
        case .legacy(let legacy):
            guard legacy.sealingKeyBlob == identityWrappingKeyBlob else { throw .sealedRootCorrupt }
            let shared = try VaultError.enclaveOperation {
                try enclave.keyAgreementKey(from: identityWrappingKeyBlob, credential: credential.buffer, context: context)
                    .sharedSecret(withEphemeralPublicKeyX963: legacy.ephemeralPublicKeyX963)
            }
            do {
                return try EnclaveSealedEnvelopeCodec.open(legacy, sharedSecret: shared, expectedKind: kind)
            } catch {
                throw .internalFailure("identity envelope did not open")
            }
        case .hybrid(let hybrid):
            guard hybrid.sealingKeyBlob == identityWrappingKeyBlob, hybrid.kemKeyBlob == identityKEMKeyBlob else {
                throw .sealedRootCorrupt
            }
            let agreement = try VaultError.enclaveOperation {
                try enclave.keyAgreementKey(from: identityWrappingKeyBlob, credential: credential.buffer, context: context)
                    .sharedSecret(withEphemeralPublicKeyX963: hybrid.ephemeralPublicKeyX963).sensitiveBytes()
            }
            let kem = try VaultError.enclaveOperation {
                try enclave.kemKey(from: identityKEMKeyBlob, context: context).decapsulate(hybrid.kemCiphertext)
            }
            do {
                return try HybridSealedEnvelopeCodec.open(hybrid, kemSecret: kem, agreementSecret: agreement, factor: factor.buffer, expectedKind: kind)
            } catch {
                throw .internalFailure("identity envelope did not open")
            }
        }
    }

    /// Erases the session values. Idempotent.
    public func relock() {
        values.withLock { $0 = nil }
    }
}
