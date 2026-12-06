import CryptoKit
import LocalAuthentication
import Sealing
import Stores
import Vault
import XCTest
@testable import CypherAir

/// Runs the vault's unlock chain on the real Secure Enclave over rows held in
/// memory, so no Keychain row is touched: a vault in the first envelope
/// version, written the way 1.7.1 wrote it, opens with one prompt and comes out
/// in the hybrid version; it then opens again and hands its identity rows to
/// both kinds of operation context the app uses.
///
/// Needs five approvals with a person present: the 1.7.1 onboarding sheet, the
/// unlock sheet twice, one Touch ID or Face ID for a private operation, and the
/// sheet the enclave shows by itself for a portable key.
final class DeviceVaultUpgradeTests: SecureEnclaveCustodyDeviceTestCase {
    private let passphrase = "an unlock passphrase for the upgrade test"
    private let portableSecret = "portable secret certificate"
    private let splitCustodySecret = "split-custody classical half"

    func test_firstVersionVault_upgradesWithOnePrompt_andEveryIdentityRowOpens() async throws {
        try requireSecureEnclaveCustodyHardware()
        let enclave = HardwareEnclave()
        let rootRows = InMemoryRowStore()
        let portableKeys = IdentityEnvelopeStore.portableKeys(rows: InMemoryRowStore())
        let splitCustody = IdentityEnvelopeStore.splitCustody(rows: InMemoryRowStore())
        let stretcher = EngineStretcher(engine: PgpEngine())
        let vault = Vault(
            enclave: enclave,
            rootRows: rootRows,
            identityRows: [portableKeys.kind: portableKeys.rows, splitCustody.kind: splitCustody.rows],
            stretcher: stretcher,
            authenticator: PromptOnceAuthenticator()
        )

        let rootBytes = try await writeFirstVersionVault(
            enclave: enclave, stretcher: stretcher, rootRows: rootRows, portableKeys: portableKeys, splitCustody: splitCustody
        )

        try await waitForAuthenticationSessionToSettle()
        let upgraded = try await vault.beginUnlock(reason: "Upgrade 2 of 5: unlock once, as after the update.")
            .submit(passphrase: .utf8(passphrase))
        guard case .hybrid = try SealedEnvelope.decode(XCTUnwrap(rootRows.read(account: Vault.sealedRootAccount)), expectedKind: .rootSecret) else {
            return XCTFail("the root is still in the first version")
        }
        for store in [portableKeys, splitCustody] {
            let row = try XCTUnwrap(store.rows.accounts().first)
            guard case .hybrid = try SealedEnvelope.decode(XCTUnwrap(store.rows.read(account: row.account)), expectedKind: store.kind) else {
                XCTFail("a \(store.kind) row is still in the first version")
                continue
            }
        }
        let root = SensitiveBuffer(count: rootBytes.count) { $0.copyBytes(from: rootBytes) }
        let expectedCredential = RootDerivations.identityCredential(rootSecret: root).withUnsafeBytes { Data($0) }
        XCTAssertEqual(try upgraded.withIdentityCredential { $0.withUnsafeBytes { Data($0) } }, expectedCredential)
        upgraded.relock()

        try await waitForAuthenticationSessionToSettle()
        let attempt = vault.beginUnlock(reason: "Upgrade 3 of 5: unlock again; a wrong passphrase is tried first.")
        do {
            _ = try await attempt.submit(passphrase: .utf8("not the passphrase"))
            XCTFail("a wrong passphrase opened the root")
        } catch {
            XCTAssertEqual(error, .passphraseRejected)
        }
        let session = try await attempt.submit(passphrase: .utf8(passphrase))
        defer { session.relock() }

        try await waitForAuthenticationSessionToSettle()
        let operation = session.operationContext()
        defer { operation.invalidate() }
        try await PromptOnceAuthenticator().authenticateBiometrics(context: operation, reason: "Upgrade 4 of 5: approve once, as for a private operation.")
        let classicalHalf = try splitCustody.open(fingerprint: "bb", session: session, context: operation)
        XCTAssertTrue(classicalHalf.contentEquals(.utf8(splitCustodySecret)))

        try await waitForAuthenticationSessionToSettle()
        let portable = session.operationContext(reason: "Upgrade 5 of 5: the enclave asks by itself; approve once.")
        defer { portable.invalidate() }
        let certificate = try portableKeys.open(fingerprint: "aa", session: session, context: portable)
        XCTAssertTrue(certificate.contentEquals(.utf8(portableSecret)))
    }

    /// Writes what 1.7.1's onboarding and key storage left behind: a root in the
    /// first envelope version under a wrapping key whose application password
    /// is the stretched passphrase, the four-field metadata, and one identity
    /// row of each kind. Returns the root secret.
    private func writeFirstVersionVault(
        enclave: HardwareEnclave,
        stretcher: any PassphraseStretcher,
        rootRows: any RowStore,
        portableKeys: IdentityEnvelopeStore,
        splitCustody: IdentityEnvelopeStore
    ) async throws -> Data {
        struct FirstVersionMetadata: Codable {
            let stretchSalt: Data
            let stretchParameters: UnlockStretchParameters
            let identityWrappingKeyBlob: Data
            let identityWrappingPublicKeyX963: Data
        }
        try await waitForAuthenticationSessionToSettle()
        let onboarding = LAContext()
        defer { onboarding.invalidate() }
        onboarding.touchIDAuthenticationAllowableReuseDuration = 0
        try await PromptOnceAuthenticator().authenticate(context: onboarding, reason: "Upgrade 1 of 5: approve once, as at onboarding in 1.7.1.")

        let rootBytes = try Randomness.bytes(count: RootDerivations.rootSecretLength)
        let root = SensitiveBuffer(count: rootBytes.count) { $0.copyBytes(from: rootBytes) }
        let salt = try Randomness.bytes(count: UnlockStretchParameters.saltLength)
        let stretched = try stretcher.stretch(passphrase: .utf8(passphrase), salt: salt, parameters: .current)
        let wrappingKey = try enclave.makeKeyAgreementKey(policy: .presenceAndPassword, credential: stretched, context: onboarding)
        let identityKey = try enclave.makeKeyAgreementKey(
            policy: .presenceAndPassword,
            credential: RootDerivations.identityCredential(rootSecret: root),
            context: onboarding
        )
        let metadata = try StrictPropertyList.encode(FirstVersionMetadata(
            stretchSalt: salt,
            stretchParameters: .current,
            identityWrappingKeyBlob: identityKey.dataRepresentation,
            identityWrappingPublicKeyX963: identityKey.publicKeyX963
        ))
        let rootEnvelope = try EnclaveSealedEnvelopeCodec.seal(
            plaintext: root, kind: .rootSecret, associatedData: metadata,
            sealingKeyBlob: wrappingKey.dataRepresentation, sealingPublicKeyX963: wrappingKey.publicKeyX963
        )
        try rootRows.write(account: Vault.sealedRootAccount, data: try EnclaveSealedEnvelopeCodec.encode(rootEnvelope))
        for (store, account, secret) in [(portableKeys, "aa", portableSecret), (splitCustody, "bb", splitCustodySecret)] {
            let envelope = try EnclaveSealedEnvelopeCodec.seal(
                plaintext: .utf8(secret), kind: store.kind, associatedData: Data(account.utf8),
                sealingKeyBlob: identityKey.dataRepresentation, sealingPublicKeyX963: identityKey.publicKeyX963
            )
            try store.rows.write(account: account, data: try EnclaveSealedEnvelopeCodec.encode(envelope))
        }
        return rootBytes
    }
}

/// The system sheet, after which the context allows no interaction: an
/// enclave operation that needed a second prompt fails instead of showing one.
private struct PromptOnceAuthenticator: Authenticator {
    func authenticate(context: LAContext, reason: String) async throws(VaultError) {
        try await SystemAuthenticator().authenticate(context: context, reason: reason)
        context.interactionNotAllowed = true
    }

    func authenticateBiometrics(context: LAContext, reason: String) async throws(VaultError) {
        try await SystemAuthenticator().authenticateBiometrics(context: context, reason: reason)
        context.interactionNotAllowed = true
    }
}
