import CryptoKit
import Foundation
import LocalAuthentication
import Sealing
import Security

/// The sealed root, the unlock chain, and the workflows around them.
///
/// One sealed root, one passphrase. The root secret is random and sealed under
/// the wrapping key, an ML-KEM key and a factor; the wrapping key's application
/// password and the factor both derive from the stretched passphrase. The root
/// yields the session values by derivation. Every enclave call that can prompt
/// runs off the caller's actor.
public struct Vault: Sendable {
    public let enclave: any Enclave
    public let rootRows: any RowStore
    /// The rows sealed against the identity wrapping key and the identity
    /// ML-KEM key, by payload kind. The unlock reseals any it finds in the
    /// first envelope version.
    public let identityRows: [SealedPayloadKind: any RowStore]
    public let stretcher: any PassphraseStretcher
    public let authenticator: any Authenticator

    public init(
        enclave: any Enclave,
        rootRows: any RowStore,
        identityRows: [SealedPayloadKind: any RowStore],
        stretcher: any PassphraseStretcher,
        authenticator: any Authenticator
    ) {
        self.enclave = enclave
        self.rootRows = rootRows
        self.identityRows = identityRows
        self.stretcher = stretcher
        self.authenticator = authenticator
    }

    /// The one row that holds the sealed root.
    public static let sealedRootService = "com.cypherair.vault.sealed-root"
    public static let sealedRootAccount = "com.cypherair"

    /// Whether onboarding has completed on this device. Reads no secret and
    /// shows no prompt.
    public func sealedRootExists() throws(VaultError) -> Bool {
        try rootRows.read(account: Self.sealedRootAccount) != nil
    }

    /// Onboarding: one presence prompt, then a fresh root sealed under new
    /// root keys, plus a new identity wrapping key, whose password is the
    /// identity credential, and a new identity ML-KEM key.
    public func bootstrap(passphrase: consuming SensitiveBuffer, reason: String) async throws(VaultError) -> UnlockedSession {
        guard enclave.isAvailable else { throw .enclaveUnavailable }
        guard try rootRows.read(account: Self.sealedRootAccount) == nil else { throw .internalFailure("a sealed root already exists") }
        let context = LAContext()
        defer { context.invalidate() }
        try await authenticator.authenticate(context: context, reason: reason)
        let result = try await Self.bootstrapWork(
            vault: self,
            passphrase: SensitiveKeyBox(passphrase),
            context: ContextCarrier(context: context)
        )
        try rootRows.write(account: Self.sealedRootAccount, data: result.encodedEnvelope)
        return result.session
    }

    /// Starts an unlock. The attempt owns one context: the first submission
    /// prompts for presence, a refused passphrase is retried on the same
    /// context without a second prompt.
    public func beginUnlock(reason: String) -> UnlockAttempt {
        UnlockAttempt(vault: self, reason: reason)
    }

    /// Proves the current passphrase, then reseals the same root under new
    /// root keys, with the application password and the factor derived from
    /// the new passphrase. One prompt, one atomic row update; nothing else on
    /// the device changes.
    public func changePassphrase(
        current: consuming SensitiveBuffer,
        new: consuming SensitiveBuffer,
        reason: String
    ) async throws(VaultError) {
        let sealed = try loadSealedRoot()
        let context = LAContext()
        defer { context.invalidate() }
        try await authenticator.authenticate(context: context, reason: reason)
        let encoded = try await Self.changePassphraseWork(
            vault: self,
            sealed: sealed,
            current: SensitiveKeyBox(current),
            new: SensitiveKeyBox(new),
            context: ContextCarrier(context: context)
        )
        try rootRows.write(account: Self.sealedRootAccount, data: encoded)
    }

    /// Deletes the sealed root. Every identity key on the device is unusable
    /// afterwards by construction; callers delete the rest.
    public func reset() throws(VaultError) {
        try rootRows.delete(account: Self.sealedRootAccount)
    }

    // MARK: - Chain

    enum SealedRoot: Sendable {
        case legacy(EnclaveSealedEnvelope, LegacySealedRootMetadata)
        case hybrid(HybridSealedEnvelope, SealedRootMetadata)
    }

    func loadSealedRoot() throws(VaultError) -> SealedRoot {
        guard let data = try rootRows.read(account: Self.sealedRootAccount) else { throw .noSealedRoot }
        let envelope: SealedEnvelope
        do {
            envelope = try SealedEnvelope.decode(data, expectedKind: .rootSecret)
        } catch {
            throw .sealedRootCorrupt
        }
        switch envelope {
        case .legacy(let legacy): return .legacy(legacy, try LegacySealedRootMetadata.decode(legacy.associatedData))
        case .hybrid(let hybrid): return .hybrid(hybrid, try SealedRootMetadata.decode(hybrid.associatedData))
        }
    }

    /// Opens the root, then reseals what is still in the first envelope
    /// version, all on the attempt's context: the root in one row update, then
    /// each identity row. Blocking; off the caller's actor.
    @concurrent
    static func unlockWork(
        vault: Vault,
        sealed: SealedRoot,
        passphrase: SensitiveKeyBox,
        context: ContextCarrier
    ) async throws(VaultError) -> UnlockedSession {
        let root: SensitiveBuffer
        let metadata: SealedRootMetadata
        switch sealed {
        case .hybrid(let envelope, let current):
            let stretched = try vault.stretch(passphrase.buffer, salt: current.stretchSalt, parameters: current.stretchParameters)
            root = try vault.openRoot(envelope, stretched: stretched, context: context.context)
            metadata = current
        case .legacy(let envelope, let legacy):
            let stretched = try vault.stretch(passphrase.buffer, salt: legacy.stretchSalt, parameters: legacy.stretchParameters)
            root = try vault.openLegacyRoot(envelope, stretched: stretched, context: context.context)
            metadata = legacy.adding(identityKEMKey: try vault.makeKEMKey(context: context.context))
            let encoded = try vault.sealRoot(root, metadata: metadata, stretched: stretched, context: context.context)
            try vault.rootRows.write(account: sealedRootAccount, data: encoded)
        }
        let session = UnlockedSession(rootSecret: root, metadata: metadata, enclave: vault.enclave)
        vault.resealLegacyIdentityRows(session: session, context: context.context)
        return session
    }

    /// Presents the wrapping key's application password, runs both enclave
    /// operations, and opens the root.
    func openRoot(_ envelope: HybridSealedEnvelope, stretched: borrowing SensitiveBuffer, context: LAContext) throws(VaultError) -> SensitiveBuffer {
        let applicationPassword = StretchedPassphrase.applicationPassword(stretched)
        let agreement = try VaultError.enclaveOperation {
            try enclave.keyAgreementKey(from: envelope.sealingKeyBlob, credential: applicationPassword, context: context)
                .sharedSecret(withEphemeralPublicKeyX963: envelope.ephemeralPublicKeyX963).sensitiveBytes()
        }
        let kem = try VaultError.enclaveOperation {
            try enclave.kemKey(from: envelope.kemKeyBlob, context: context).decapsulate(envelope.kemCiphertext)
        }
        do {
            return try HybridSealedEnvelopeCodec.open(
                envelope,
                kemSecret: kem,
                agreementSecret: agreement,
                factor: StretchedPassphrase.envelopeFactor(stretched),
                expectedKind: .rootSecret
            )
        } catch {
            throw .sealedRootCorrupt
        }
    }

    /// Opens a root in the first envelope version, whose wrapping key's
    /// application password is the stretched passphrase itself.
    func openLegacyRoot(_ envelope: EnclaveSealedEnvelope, stretched: borrowing SensitiveBuffer, context: LAContext) throws(VaultError) -> SensitiveBuffer {
        let shared = try VaultError.enclaveOperation {
            try enclave.keyAgreementKey(from: envelope.sealingKeyBlob, credential: stretched, context: context)
                .sharedSecret(withEphemeralPublicKeyX963: envelope.ephemeralPublicKeyX963)
        }
        do {
            return try EnclaveSealedEnvelopeCodec.open(envelope, sharedSecret: shared, expectedKind: .rootSecret)
        } catch {
            throw .sealedRootCorrupt
        }
    }

    /// Reseals every identity row still in the first envelope version. A row
    /// that fails stays as it is for the next unlock to meet: a damaged one
    /// reports the damage when its key is used, and one that met a passing
    /// Keychain or enclave failure is resealed then.
    func resealLegacyIdentityRows(session: UnlockedSession, context: LAContext) {
        for (kind, rows) in identityRows {
            guard let accounts = try? rows.accounts() else { continue }
            for (account, _) in accounts {
                do {
                    guard let data = try rows.read(account: account),
                          case .legacy(let legacy) = try SealedEnvelope.decode(data, expectedKind: kind) else { continue }
                    let secret = try session.openIdentityEnvelope(.legacy(legacy), kind: kind, context: context)
                    let resealed = try session.sealForIdentity(plaintext: secret, kind: kind, associatedData: legacy.associatedData)
                    try rows.write(account: account, data: try HybridSealedEnvelopeCodec.encode(resealed))
                } catch {
                    continue
                }
            }
        }
    }

    struct BootstrapResult: Sendable {
        let encodedEnvelope: Data
        let session: UnlockedSession
    }

    @concurrent
    static func bootstrapWork(
        vault: Vault,
        passphrase: SensitiveKeyBox,
        context: ContextCarrier
    ) async throws(VaultError) -> BootstrapResult {
        let root = try randomSecret(count: RootDerivations.rootSecretLength)
        let salt = try randomSalt()
        let stretched = try vault.stretch(passphrase.buffer, salt: salt, parameters: .current)
        let identityKey = try vault.makeKey(policy: .presenceAndPassword, credential: RootDerivations.identityCredential(rootSecret: root), context: context.context)
        let identityKEMKey = try vault.makeKEMKey(context: context.context)
        let metadata = SealedRootMetadata(
            stretchSalt: salt,
            stretchParameters: .current,
            identityWrappingKeyBlob: identityKey.dataRepresentation,
            identityWrappingPublicKeyX963: identityKey.publicKeyX963,
            identityKEMKeyBlob: identityKEMKey.dataRepresentation,
            identityKEMPublicKey: identityKEMKey.publicKeyRaw
        )
        let encoded = try vault.sealRoot(root, metadata: metadata, stretched: stretched, context: context.context)
        let session = UnlockedSession(rootSecret: root, metadata: metadata, enclave: vault.enclave)
        return BootstrapResult(encodedEnvelope: encoded, session: session)
    }

    @concurrent
    static func changePassphraseWork(
        vault: Vault,
        sealed: SealedRoot,
        current: SensitiveKeyBox,
        new: SensitiveKeyBox,
        context: ContextCarrier
    ) async throws(VaultError) -> Data {
        guard case .hybrid(let envelope, let metadata) = sealed else { throw .internalFailure("the unlock reseals the root first") }
        let currentStretched = try vault.stretch(current.buffer, salt: metadata.stretchSalt, parameters: metadata.stretchParameters)
        let root = try vault.openRoot(envelope, stretched: currentStretched, context: context.context)
        let salt = try randomSalt()
        let stretched = try vault.stretch(new.buffer, salt: salt, parameters: .current)
        let changed = SealedRootMetadata(
            stretchSalt: salt,
            stretchParameters: .current,
            identityWrappingKeyBlob: metadata.identityWrappingKeyBlob,
            identityWrappingPublicKeyX963: metadata.identityWrappingPublicKeyX963,
            identityKEMKeyBlob: metadata.identityKEMKeyBlob,
            identityKEMPublicKey: metadata.identityKEMPublicKey
        )
        return try vault.sealRoot(root, metadata: changed, stretched: stretched, context: context.context)
    }

    /// Seals `root` under a new wrapping key and a new ML-KEM key, both
    /// created on `context`. The wrapping key's application password and the
    /// envelope's factor are the two derivations of `stretched`.
    func sealRoot(
        _ root: borrowing SensitiveBuffer,
        metadata: SealedRootMetadata,
        stretched: borrowing SensitiveBuffer,
        context: LAContext
    ) throws(VaultError) -> Data {
        let wrappingKey = try makeKey(policy: .presenceAndPassword, credential: StretchedPassphrase.applicationPassword(stretched), context: context)
        let kemKey = try makeKEMKey(context: context)
        do {
            let envelope = try HybridSealedEnvelopeCodec.seal(
                plaintext: root,
                kind: .rootSecret,
                associatedData: try metadata.encoded(),
                kemKeyBlob: kemKey.dataRepresentation,
                kemPublicKey: kemKey.publicKeyRaw,
                sealingKeyBlob: wrappingKey.dataRepresentation,
                sealingPublicKeyX963: wrappingKey.publicKeyX963,
                factor: StretchedPassphrase.envelopeFactor(stretched)
            )
            return try HybridSealedEnvelopeCodec.encode(envelope)
        } catch let error as VaultError {
            throw error
        } catch {
            throw .internalFailure("root seal failed")
        }
    }

    func stretch(_ passphrase: borrowing SensitiveBuffer, salt: Data, parameters: UnlockStretchParameters) throws(VaultError) -> SensitiveBuffer {
        do {
            return try stretcher.stretch(passphrase: passphrase, salt: salt, parameters: parameters)
        } catch {
            throw .internalFailure("passphrase stretch failed")
        }
    }

    func makeKey(policy: EnclaveAccessPolicy, credential: borrowing SensitiveBuffer, context: LAContext) throws(VaultError) -> any EnclaveKeyAgreementKey {
        do {
            return try enclave.makeKeyAgreementKey(policy: policy, credential: credential, context: context)
        } catch let error as VaultError {
            throw error
        } catch {
            throw VaultError.fromEnclaveOperation(error)
        }
    }

    func makeKEMKey(context: LAContext) throws(VaultError) -> any EnclaveKEMKey {
        try VaultError.enclaveOperation { try enclave.makeKEMKey(context: context) }
    }

    static func randomSecret(count: Int) throws(VaultError) -> SensitiveBuffer {
        try SensitiveBuffer(count: count) { (buffer) throws(VaultError) in
            guard SecRandomCopyBytes(kSecRandomDefault, count, buffer.baseAddress!) == errSecSuccess else {
                throw .internalFailure("randomness unavailable")
            }
        }
    }

    static func randomSalt() throws(VaultError) -> Data {
        do { return try Randomness.bytes(count: UnlockStretchParameters.saltLength) } catch { throw .internalFailure("randomness unavailable") }
    }
}

/// Carries a context into work that runs off the caller's actor. The context is
/// used by exactly one chain and invalidated by its owner afterwards.
struct ContextCarrier: @unchecked Sendable {
    let context: LAContext
}

/// One unlock. Owns the context for its lifetime so a refused passphrase can be
/// retried without a second prompt.
public final class UnlockAttempt {
    private let vault: Vault
    private let reason: String
    private let context: LAContext
    private var authenticated = false
    private var finished = false

    init(vault: Vault, reason: String) {
        self.vault = vault
        self.reason = reason
        context = LAContext()
        context.touchIDAuthenticationAllowableReuseDuration = 0
    }

    /// Prompts for presence on the first call, then opens the root with
    /// `passphrase`. `.passphraseRejected` leaves the attempt open for a retry;
    /// success or `cancel()` ends it.
    public func submit(passphrase: consuming SensitiveBuffer) async throws(VaultError) -> UnlockedSession {
        guard !finished else { throw .internalFailure("unlock attempt already ended") }
        guard vault.enclave.isAvailable else { throw .enclaveUnavailable }
        let sealed = try vault.loadSealedRoot()
        if !authenticated {
            try await vault.authenticator.authenticate(context: context, reason: reason)
            authenticated = true
        }
        let session = try await Vault.unlockWork(
            vault: vault,
            sealed: sealed,
            passphrase: SensitiveKeyBox(passphrase),
            context: ContextCarrier(context: context)
        )
        finished = true
        context.invalidate()
        return session
    }

    public func cancel() {
        finished = true
        context.invalidate()
    }
}
