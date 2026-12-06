import CryptoKit
import Foundation
import LocalAuthentication
import Sealing
import Vault
import VaultTestSupport
import XCTest

final class VaultTests: XCTestCase {
    private var enclave: FakeEnclave!
    private var storage: InMemoryRowStore!
    private var portableRows: InMemoryRowStore!
    private var splitCustodyRows: InMemoryRowStore!
    private var authenticator: CountingAuthenticator!
    private var vault: Vault!

    override func setUp() {
        super.setUp()
        enclave = FakeEnclave()
        storage = InMemoryRowStore()
        portableRows = InMemoryRowStore()
        splitCustodyRows = InMemoryRowStore()
        authenticator = CountingAuthenticator()
        vault = makeVault(identityRows: [.secretCertificate: portableRows, .splitCustodyComponent: splitCustodyRows])
    }

    private func makeVault(identityRows: [SealedPayloadKind: any RowStore]) -> Vault {
        Vault(enclave: enclave, rootRows: storage, identityRows: identityRows, stretcher: FakeStretcher(), authenticator: authenticator)
    }

    private func bootstrap(_ passphrase: String = "correct horse") async throws -> UnlockedSession {
        try await vault.bootstrap(passphrase: .text(passphrase), reason: "test")
    }

    private func unlock(_ passphrase: String, vault: Vault? = nil) async throws -> UnlockedSession {
        try await (vault ?? self.vault).beginUnlock(reason: "test").submit(passphrase: .text(passphrase))
    }

    private func keyBytes(_ key: SymmetricKey) -> Data { key.withUnsafeBytes { Data($0) } }

    func test_bootstrap_createsTwoP256KeysWithThePassword_andTwoMLKEMKeysWithPresenceAlone() async throws {
        let session = try await bootstrap()
        XCTAssertEqual(enclave.createdPolicies.filter { $0 == .presenceAndPassword }.count, 2)
        XCTAssertEqual(enclave.createdPolicies.filter { $0 == .presenceOnly }.count, 2)
        XCTAssertEqual(enclave.createdPolicies.count, 4)
        XCTAssertEqual(authenticator.prompts, 1)
        XCTAssertTrue(try vault.sealedRootExists())
        XCTAssertFalse(session.isLocked)
    }

    func test_unlock_reproducesTheSameSessionValues() async throws {
        let first = try await bootstrap()
        let contactsKey = keyBytes(try first.domainKey("contacts"))
        let second = try await unlock("correct horse")
        XCTAssertEqual(keyBytes(try second.domainKey("contacts")), contactsKey)
        XCTAssertNotEqual(keyBytes(try second.domainKey("settings")), contactsKey)
        XCTAssertEqual(second.identityWrappingKeyBlob, first.identityWrappingKeyBlob)
    }

    func test_wrongPassphrase_isRejected_andRetryOnTheSameAttemptNeedsNoSecondPrompt() async throws {
        _ = try await bootstrap()
        let promptsAfterBootstrap = authenticator.prompts
        let attempt = vault.beginUnlock(reason: "test")
        do {
            _ = try await attempt.submit(passphrase: .text("wrong"))
            XCTFail("wrong passphrase opened the root")
        } catch {
            XCTAssertEqual(error as? VaultError, .passphraseRejected)
        }
        let session = try await attempt.submit(passphrase: .text("correct horse"))
        XCTAssertFalse(session.isLocked)
        XCTAssertEqual(authenticator.prompts, promptsAfterBootstrap + 1)
    }

    func test_cancelledOrFailedPresence_neverTouchesTheRoot() async throws {
        _ = try await bootstrap()
        authenticator.failure = .authenticationCancelled
        do {
            _ = try await unlock("correct horse")
            XCTFail("unlock succeeded without presence")
        } catch {
            XCTAssertEqual(error as? VaultError, .authenticationCancelled)
        }
    }

    func test_changePassphrase_keepsIdentityKeyAndRoot_andRetiresTheOldPassphrase() async throws {
        let before = try await bootstrap("old one")
        let contactsKey = keyBytes(try before.domainKey("contacts"))
        let secret = SensitiveBuffer.text("portable key")
        let envelope = try before.sealForIdentity(plaintext: secret, kind: .secretCertificate, associatedData: Data("fp".utf8))

        try await vault.changePassphrase(current: .text("old one"), new: .text("new one"), reason: "test")

        do {
            _ = try await unlock("old one")
            XCTFail("old passphrase still opens the root")
        } catch {
            XCTAssertEqual(error as? VaultError, .passphraseRejected)
        }
        let after = try await unlock("new one")
        XCTAssertEqual(keyBytes(try after.domainKey("contacts")), contactsKey, "root secret must survive a passphrase change")
        XCTAssertEqual(after.identityWrappingKeyBlob, before.identityWrappingKeyBlob, "identity keys never change with the passphrase")
        XCTAssertEqual(after.identityKEMKeyBlob, before.identityKEMKeyBlob, "identity keys never change with the passphrase")
        let opened = try after.openIdentityEnvelope(.hybrid(envelope), kind: .secretCertificate, context: after.operationContext())
        XCTAssertTrue(opened.contentEquals(.text("portable key")))
        XCTAssertEqual(Array(enclave.createdPolicies.dropFirst(4)), [.presenceAndPassword, .presenceOnly], "a passphrase change creates new root keys only")
    }

    func test_changePassphrase_withWrongCurrent_changesNothing() async throws {
        _ = try await bootstrap("old one")
        let stored = try storage.read(account: Vault.sealedRootAccount)
        do {
            try await vault.changePassphrase(current: .text("nope"), new: .text("new one"), reason: "test")
            XCTFail("change accepted a wrong current passphrase")
        } catch {
            XCTAssertEqual(error as? VaultError, .passphraseRejected)
        }
        XCTAssertEqual(try storage.read(account: Vault.sealedRootAccount), stored)
    }

    func test_relock_erasesTheSession() async throws {
        let session = try await bootstrap()
        session.relock()
        XCTAssertTrue(session.isLocked)
        XCTAssertThrowsError(try session.domainKey("contacts")) { XCTAssertEqual($0 as? VaultError, .locked) }
        XCTAssertThrowsError(try session.withIdentityCredential { _ in 0 }) { XCTAssertEqual($0 as? VaultError, .locked) }
        let secret = SensitiveBuffer.text("x")
        XCTAssertThrowsError(try session.sealForIdentity(plaintext: secret, kind: .secretCertificate, associatedData: Data()))
    }

    func test_identityEnvelope_needsTheIdentityCredential() async throws {
        let session = try await bootstrap()
        let secret = SensitiveBuffer.text("certificate")
        let envelope = try session.sealForIdentity(plaintext: secret, kind: .secretCertificate, associatedData: Data("fp".utf8))
        let opened = try session.openIdentityEnvelope(.hybrid(envelope), kind: .secretCertificate, context: session.operationContext())
        XCTAssertTrue(opened.contentEquals(.text("certificate")))
        // The fake enclave refuses the identity key without the exact credential,
        // exactly as the hardware does; a foreign credential must not open it.
        XCTAssertThrowsError(try enclave.keyAgreementKey(from: session.identityWrappingKeyBlob, credential: .text("not it"), context: LAContext()))
    }

    func test_damagedOrMissingRoot_isReportedAsSuch() async throws {
        do {
            _ = try await unlock("anything")
            XCTFail("unlock without a root succeeded")
        } catch {
            XCTAssertEqual(error as? VaultError, .noSealedRoot)
        }
        _ = try await bootstrap()
        storage.corrupt(account: Vault.sealedRootAccount)
        do {
            _ = try await unlock("correct horse")
            XCTFail("corrupt root opened")
        } catch {
            XCTAssertEqual(error as? VaultError, .sealedRootCorrupt)
        }
    }

    func test_reset_deletesTheRoot() async throws {
        _ = try await bootstrap()
        try vault.reset()
        XCTAssertFalse(try vault.sealedRootExists())
    }

    func test_unavailableEnclave_failsClosed() async throws {
        enclave.isAvailable = false
        do {
            _ = try await bootstrap()
            XCTFail("bootstrap without an enclave succeeded")
        } catch {
            XCTAssertEqual(error as? VaultError, .enclaveUnavailable)
        }
    }

    // MARK: - The first envelope version

    func test_firstVersionVault_opensWithOnePrompt_keepsItsRoot_andComesOutHybrid() async throws {
        let rootBytes = try writeFirstVersionVault(passphrase: "correct horse")
        let session = try await unlock("correct horse")
        XCTAssertEqual(authenticator.prompts, 1)

        // The root secret is unchanged, so every domain file still opens and
        // device-bound keys keep the identity credential they were created with.
        let root = SensitiveBuffer(count: rootBytes.count) { $0.copyBytes(from: rootBytes) }
        let expectedContactsKey = keyBytes(RootDerivations.domainKey(wrappingRootKey: RootDerivations.wrappingRootKey(rootSecret: root), domain: "contacts"))
        let expectedCredential = RootDerivations.identityCredential(rootSecret: root).withUnsafeBytes { Data($0) }
        XCTAssertEqual(keyBytes(try session.domainKey("contacts")), expectedContactsKey)
        XCTAssertEqual(try session.withIdentityCredential { $0.withUnsafeBytes { Data($0) } }, expectedCredential)

        guard case .hybrid = try SealedEnvelope.decode(XCTUnwrap(storage.read(account: Vault.sealedRootAccount)), expectedKind: .rootSecret) else {
            return XCTFail("the root is still in the first version")
        }
        try assertEveryIdentityRowIsHybridAndOpens(session: session)

        let again = try await unlock("correct horse")
        XCTAssertEqual(keyBytes(try again.domainKey("contacts")), expectedContactsKey)
    }

    func test_interruptedConversion_finishesAtTheNextUnlock() async throws {
        _ = try writeFirstVersionVault(passphrase: "correct horse")
        // A vault that knows no identity rows reseals only the root: the state an
        // unlock interrupted after the root's row update leaves behind.
        _ = try await unlock("correct horse", vault: makeVault(identityRows: [:]))
        guard case .hybrid = try SealedEnvelope.decode(XCTUnwrap(storage.read(account: Vault.sealedRootAccount)), expectedKind: .rootSecret),
              case .legacy = try SealedEnvelope.decode(XCTUnwrap(portableRows.read(account: "aa")), expectedKind: .secretCertificate) else {
            return XCTFail("not the state an interrupted conversion leaves")
        }

        let session = try await unlock("correct horse")
        try assertEveryIdentityRowIsHybridAndOpens(session: session)
    }

    private var firstVersionIdentityRows: [(rows: InMemoryRowStore, kind: SealedPayloadKind, account: String, secret: String)] {
        [(portableRows, .secretCertificate, "aa", "portable key"), (splitCustodyRows, .splitCustodyComponent, "bb", "classical half")]
    }

    /// Writes what 1.7.1 left behind: a root in the first envelope version under
    /// a wrapping key whose application password is the stretched passphrase,
    /// with the four-field metadata, and one identity row of each kind. Returns
    /// the root secret.
    private func writeFirstVersionVault(passphrase: String) throws -> Data {
        struct FirstVersionMetadata: Codable {
            let stretchSalt: Data
            let stretchParameters: UnlockStretchParameters
            let identityWrappingKeyBlob: Data
            let identityWrappingPublicKeyX963: Data
        }
        let rootBytes = Data((0..<32).map { _ in UInt8.random(in: 0...255) })
        let root = SensitiveBuffer(count: rootBytes.count) { $0.copyBytes(from: rootBytes) }
        let salt = Data(repeating: 0x5A, count: UnlockStretchParameters.saltLength)
        let stretched = try FakeStretcher().stretch(passphrase: .text(passphrase), salt: salt, parameters: .current)
        let wrappingKey = try enclave.makeKeyAgreementKey(policy: .presenceAndPassword, credential: stretched, context: LAContext())
        let identityKey = try enclave.makeKeyAgreementKey(
            policy: .presenceAndPassword,
            credential: RootDerivations.identityCredential(rootSecret: root),
            context: LAContext()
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
        try storage.write(account: Vault.sealedRootAccount, data: try EnclaveSealedEnvelopeCodec.encode(rootEnvelope))
        for row in firstVersionIdentityRows {
            let envelope = try EnclaveSealedEnvelopeCodec.seal(
                plaintext: .text(row.secret), kind: row.kind, associatedData: Data(row.account.utf8),
                sealingKeyBlob: identityKey.dataRepresentation, sealingPublicKeyX963: identityKey.publicKeyX963
            )
            try row.rows.write(account: row.account, data: try EnclaveSealedEnvelopeCodec.encode(envelope))
        }
        return rootBytes
    }

    private func assertEveryIdentityRowIsHybridAndOpens(session: UnlockedSession, line: UInt = #line) throws {
        for row in firstVersionIdentityRows {
            let envelope = try SealedEnvelope.decode(XCTUnwrap(row.rows.read(account: row.account)), expectedKind: row.kind)
            guard case .hybrid = envelope else {
                XCTFail("\(row.kind) row is still in the first version", line: line)
                continue
            }
            let opened = try session.openIdentityEnvelope(envelope, kind: row.kind, context: session.operationContext())
            XCTAssertTrue(opened.contentEquals(.text(row.secret)), line: line)
        }
    }
}
