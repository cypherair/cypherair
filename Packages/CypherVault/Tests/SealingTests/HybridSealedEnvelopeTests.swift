import CryptoKit
import Foundation
import XCTest
@testable import Sealing

/// The hybrid envelope's contract: it opens only with both shared secrets and
/// the factor, only as the kind it was sealed as, and only while every public
/// field is intact.
final class HybridSealedEnvelopeTests: XCTestCase {
    /// Software keys standing in for the two enclave keys: the seal side sees
    /// only their public keys and blobs, and the open side supplies the shared
    /// secrets exactly as the vault does with real enclave keys.
    private let kemKey = try! MLKEM1024.PrivateKey()
    private let sealingKey = P256.KeyAgreement.PrivateKey()
    private let factorBytes = Data(repeating: 0x7F, count: 32)

    private func buffer(_ bytes: some ContiguousBytes) -> SensitiveBuffer {
        let data = bytes.withUnsafeBytes { Data($0) }
        return SensitiveBuffer(count: data.count) { $0.copyBytes(from: data) }
    }

    private func seal(_ plaintext: String, kind: SealedPayloadKind = .rootSecret) throws -> HybridSealedEnvelope {
        try HybridSealedEnvelopeCodec.seal(
            plaintext: buffer(Data(plaintext.utf8)), kind: kind, associatedData: Data("meta".utf8),
            kemKeyBlob: Data("stand-in ML-KEM blob".utf8), kemPublicKey: kemKey.publicKey.rawRepresentation,
            sealingKeyBlob: Data("stand-in P-256 blob".utf8), sealingPublicKeyX963: sealingKey.publicKey.x963Representation,
            factor: buffer(factorBytes)
        )
    }

    private func open(
        _ envelope: HybridSealedEnvelope,
        kind: SealedPayloadKind = .rootSecret,
        kemSecret: Data? = nil,
        agreementSecret: Data? = nil,
        factor: Data? = nil
    ) throws -> String {
        let decapsulated = try kemKey.decapsulate(envelope.kemCiphertext).withUnsafeBytes { Data($0) }
        let agreed = try sealingKey.sharedSecretFromKeyAgreement(
            with: P256.KeyAgreement.PublicKey(x963Representation: envelope.ephemeralPublicKeyX963)
        ).withUnsafeBytes { Data($0) }
        let opened = try HybridSealedEnvelopeCodec.open(
            envelope,
            kemSecret: buffer(kemSecret ?? decapsulated),
            agreementSecret: buffer(agreementSecret ?? agreed),
            factor: buffer(factor ?? factorBytes),
            expectedKind: kind
        )
        return opened.withUnsafeBytes { String(decoding: $0, as: UTF8.self) }
    }

    func test_roundTrip_survivesEncoding_andDecodesAsTheHybridVersion() throws {
        let envelope = try seal("the root secret")
        let encoded = try HybridSealedEnvelopeCodec.encode(envelope)
        XCTAssertEqual(try SealedEnvelope.decode(encoded, expectedKind: .rootSecret), .hybrid(envelope))
        XCTAssertEqual(try open(HybridSealedEnvelopeCodec.decode(encoded, expectedKind: .rootSecret)), "the root secret")
    }

    func test_eachOfTheThreeSecrets_isNeeded() throws {
        let envelope = try seal("payload")
        let other = Data(repeating: 0x01, count: 32)
        for (input, attempt) in [
            ("ML-KEM shared secret", { try self.open(envelope, kemSecret: other) }),
            ("P-256 shared secret", { try self.open(envelope, agreementSecret: other) }),
            ("factor", { try self.open(envelope, factor: other) }),
        ] as [(String, () throws -> String)] {
            XCTAssertThrowsError(try attempt(), input) { XCTAssertEqual($0 as? SealingError, .authenticationFailed, input) }
        }
    }

    func test_everyPublicField_isAuthenticated() throws {
        let envelope = try seal("payload")
        func flipped(_ data: Data) -> Data { var copy = data; copy[copy.startIndex] ^= 0x01; return copy }
        let variants: [(String, HybridSealedEnvelope)] = [
            ("associatedData", envelope.with(associatedData: flipped(envelope.associatedData))),
            ("kemKeyBlob", envelope.with(kemKeyBlob: flipped(envelope.kemKeyBlob))),
            ("kemPublicKey", envelope.with(kemPublicKey: try MLKEM1024.PrivateKey().publicKey.rawRepresentation)),
            ("kemCiphertext", envelope.with(kemCiphertext: flipped(envelope.kemCiphertext))),
            ("sealingKeyBlob", envelope.with(sealingKeyBlob: flipped(envelope.sealingKeyBlob))),
            ("sealingPublicKeyX963", envelope.with(sealingPublicKeyX963: P256.KeyAgreement.PrivateKey().publicKey.x963Representation)),
            ("ephemeralPublicKeyX963", envelope.with(ephemeralPublicKeyX963: P256.KeyAgreement.PrivateKey().publicKey.x963Representation)),
            ("hkdfSalt", envelope.with(hkdfSalt: flipped(envelope.hkdfSalt))),
            ("nonce", envelope.with(nonce: flipped(envelope.nonce))),
            ("ciphertext", envelope.with(ciphertext: flipped(envelope.ciphertext))),
            ("tag", envelope.with(tag: flipped(envelope.tag))),
        ]
        // The secrets are those of the untouched envelope, so only the binding
        // can tell a changed field apart.
        let kemSecret = try kemKey.decapsulate(envelope.kemCiphertext).withUnsafeBytes { Data($0) }
        let agreementSecret = try sealingKey.sharedSecretFromKeyAgreement(
            with: P256.KeyAgreement.PublicKey(x963Representation: envelope.ephemeralPublicKeyX963)
        ).withUnsafeBytes { Data($0) }
        for (field, variant) in variants {
            XCTAssertThrowsError(try open(variant, kemSecret: kemSecret, agreementSecret: agreementSecret), field) { error in
                XCTAssertEqual(error as? SealingError, .authenticationFailed, field)
            }
        }
    }

    func test_wrongKind_isRefusedBeforeAnyCryptography() throws {
        let encoded = try HybridSealedEnvelopeCodec.encode(try seal("certificate", kind: .secretCertificate))
        XCTAssertThrowsError(try SealedEnvelope.decode(encoded, expectedKind: .splitCustodyComponent)) { error in
            XCTAssertEqual(error as? SealingError, .payloadKindMismatch)
        }
    }

    /// Pins the binding layout, the order of the three key-derivation inputs,
    /// and every label the hybrid envelope introduced. The answers were worked
    /// out from the construction as written, with Python's hashlib and hmac.
    func test_knownAnswers_pinTheBindingTheDerivationAndTheLabels() throws {
        let binding = HybridSealedEnvelopeCodec.Binding(
            kind: .secretCertificate,
            associatedData: Data("fp".utf8),
            kemKeyBlob: Data("kem blob".utf8),
            kemPublicKey: Data(repeating: 0x77, count: 1568),
            kemCiphertext: Data(repeating: 0x66, count: 1568),
            sealingKeyBlob: Data("blob".utf8),
            sealingPublicKeyX963: Data([0x04]) + Data(repeating: 0x11, count: 64),
            ephemeralPublicKeyX963: Data([0x04]) + Data(repeating: 0x22, count: 64),
            plaintextLength: 8
        )
        func hex(_ bytes: some ContiguousBytes) -> String { bytes.withUnsafeBytes { $0.map { String(format: "%02x", $0) }.joined() } }
        func filled(_ byte: UInt8) -> SensitiveBuffer { SensitiveBuffer(count: 32) { $0.initializeMemory(as: UInt8.self, repeating: byte) } }

        XCTAssertEqual(hex(SHA256.hash(data: binding.info)), KnownAnswers.hybridInfoDigest)
        XCTAssertEqual(hex(SHA256.hash(data: binding.aad)), KnownAnswers.hybridAADDigest)
        let key = try HybridSealedEnvelopeCodec.derivedKey(
            kemSecret: filled(0x55), agreementSecret: filled(0x88), factor: filled(0x99),
            salt: Data(repeating: 0x33, count: 32), info: binding.info
        )
        XCTAssertEqual(hex(key), KnownAnswers.hybridKey)
        XCTAssertEqual(StretchedPassphrase.applicationPassword(filled(0xA5)).withUnsafeBytes { hex($0) }, KnownAnswers.wrappingKeyApplicationPassword)
        XCTAssertEqual(StretchedPassphrase.envelopeFactor(filled(0xA5)).withUnsafeBytes { hex($0) }, KnownAnswers.rootEnvelopeFactor)
        XCTAssertEqual(RootDerivations.identityEnvelopeFactor(rootSecret: filled(0xA5)).withUnsafeBytes { hex($0) }, KnownAnswers.identityEnvelopeFactor)
    }
}

extension HybridSealedEnvelope {
    func with(
        associatedData: Data? = nil, kemKeyBlob: Data? = nil, kemPublicKey: Data? = nil, kemCiphertext: Data? = nil,
        sealingKeyBlob: Data? = nil, sealingPublicKeyX963: Data? = nil, ephemeralPublicKeyX963: Data? = nil,
        hkdfSalt: Data? = nil, nonce: Data? = nil, ciphertext: Data? = nil, tag: Data? = nil
    ) -> HybridSealedEnvelope {
        HybridSealedEnvelope(
            magic: magic, payloadKind: payloadKind,
            associatedData: associatedData ?? self.associatedData,
            kemKeyBlob: kemKeyBlob ?? self.kemKeyBlob,
            kemPublicKey: kemPublicKey ?? self.kemPublicKey,
            kemCiphertext: kemCiphertext ?? self.kemCiphertext,
            sealingKeyBlob: sealingKeyBlob ?? self.sealingKeyBlob,
            sealingPublicKeyX963: sealingPublicKeyX963 ?? self.sealingPublicKeyX963,
            ephemeralPublicKeyX963: ephemeralPublicKeyX963 ?? self.ephemeralPublicKeyX963,
            hkdfSalt: hkdfSalt ?? self.hkdfSalt, nonce: nonce ?? self.nonce,
            ciphertext: ciphertext ?? self.ciphertext, tag: tag ?? self.tag
        )
    }
}
