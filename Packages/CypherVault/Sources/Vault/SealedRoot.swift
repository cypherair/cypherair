import Foundation
import Sealing

/// The sealed root's public, authenticated metadata: what the unlock needs
/// before any prompt, and where the identity wrapping key and the identity
/// ML-KEM key live.
public struct SealedRootMetadata: Codable, Equatable, Sendable {
    public let stretchSalt: Data
    public let stretchParameters: UnlockStretchParameters
    public let identityWrappingKeyBlob: Data
    public let identityWrappingPublicKeyX963: Data
    public let identityKEMKeyBlob: Data
    public let identityKEMPublicKey: Data

    static let allowedKeys: Set<String> = [
        "stretchSalt", "stretchParameters", "identityWrappingKeyBlob", "identityWrappingPublicKeyX963",
        "identityKEMKeyBlob", "identityKEMPublicKey",
    ]

    func encoded() throws(VaultError) -> Data {
        do { return try StrictPropertyList.encode(self) } catch { throw .internalFailure("metadata encoding failed") }
    }

    static func decode(_ data: Data) throws(VaultError) -> SealedRootMetadata {
        let metadata: SealedRootMetadata
        do {
            metadata = try StrictPropertyList.decode(SealedRootMetadata.self, from: data, allowedKeys: allowedKeys)
        } catch {
            throw .sealedRootCorrupt
        }
        guard metadata.stretchSalt.count == UnlockStretchParameters.saltLength,
              !metadata.identityWrappingKeyBlob.isEmpty,
              metadata.identityWrappingPublicKeyX963.count == HybridSealedEnvelope.p256PublicKeyLength,
              !metadata.identityKEMKeyBlob.isEmpty,
              metadata.identityKEMPublicKey.count == HybridSealedEnvelope.kemPublicKeyLength else {
            throw .sealedRootCorrupt
        }
        return metadata
    }
}

/// The metadata of a root in the first envelope version, from before the
/// identity ML-KEM key existed. Read only by the unlock that reseals it.
struct LegacySealedRootMetadata: Codable {
    let stretchSalt: Data
    let stretchParameters: UnlockStretchParameters
    let identityWrappingKeyBlob: Data
    let identityWrappingPublicKeyX963: Data

    static func decode(_ data: Data) throws(VaultError) -> LegacySealedRootMetadata {
        let metadata: LegacySealedRootMetadata
        do {
            metadata = try StrictPropertyList.decode(
                LegacySealedRootMetadata.self,
                from: data,
                allowedKeys: ["stretchSalt", "stretchParameters", "identityWrappingKeyBlob", "identityWrappingPublicKeyX963"]
            )
        } catch {
            throw .sealedRootCorrupt
        }
        guard metadata.stretchSalt.count == UnlockStretchParameters.saltLength,
              !metadata.identityWrappingKeyBlob.isEmpty,
              metadata.identityWrappingPublicKeyX963.count == EnclaveSealedEnvelope.ephemeralPublicKeyLength else {
            throw .sealedRootCorrupt
        }
        return metadata
    }

    /// The same metadata with the identity ML-KEM key added.
    func adding(identityKEMKey: any EnclaveKEMKey) -> SealedRootMetadata {
        SealedRootMetadata(
            stretchSalt: stretchSalt,
            stretchParameters: stretchParameters,
            identityWrappingKeyBlob: identityWrappingKeyBlob,
            identityWrappingPublicKeyX963: identityWrappingPublicKeyX963,
            identityKEMKeyBlob: identityKEMKey.dataRepresentation,
            identityKEMPublicKey: identityKEMKey.publicKeyRaw
        )
    }
}
