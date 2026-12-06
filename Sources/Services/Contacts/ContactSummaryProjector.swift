import Foundation

struct ContactSummaryProjector {
    let curveExposure = ContactCurveExposureMemo()

    func identitySummaries(
        from snapshot: ContactsDomainSnapshot
    ) -> [ContactIdentitySummary] {
        let keysByContactId = Dictionary(grouping: snapshot.keyRecords, by: \.contactId)
        let tagSummariesByID = Dictionary(
            uniqueKeysWithValues: tagSummaries(from: snapshot).map { ($0.tagId, $0) }
        )
        return snapshot.identities
            .map { identity in
                let keys = (keysByContactId[identity.contactId] ?? [])
                    .sorted(by: contactKeySort)
                    .map(makeKeySummary)
                let tags = identity.tagIds.compactMap { tagSummariesByID[$0] }
                return ContactIdentitySummary(
                    contactId: identity.contactId,
                    displayName: identity.displayName,
                    primaryEmail: identity.primaryEmail,
                    tagIds: identity.tagIds,
                    tags: tags,
                    keys: keys
                )
            }
            .sorted(by: identitySummarySort)
    }

    func recipientSummaries(
        from snapshot: ContactsDomainSnapshot
    ) -> [ContactRecipientSummary] {
        identitySummaries(from: snapshot).compactMap { identity in
            guard let preferredKey = identity.preferredKey,
                  preferredKey.canEncryptTo else {
                return nil
            }
            return ContactRecipientSummary(
                contactId: identity.contactId,
                displayName: identity.displayName,
                tagIds: identity.tagIds,
                preferredKey: preferredKey
            )
        }
    }

    func tagSummaries(
        from snapshot: ContactsDomainSnapshot
    ) -> [ContactTagSummary] {
        let contactCountsByTagId = snapshot.identities.reduce(
            into: [String: Int]()
        ) { counts, identity in
            for tagId in identity.tagIds {
                counts[tagId, default: 0] += 1
            }
        }

        return snapshot.tags
            .map { tag in
                ContactTagSummary(
                    tagId: tag.tagId,
                    displayName: tag.displayName,
                    normalizedName: tag.normalizedName,
                    contactCount: contactCountsByTagId[tag.tagId, default: 0]
                )
            }
            .sorted { lhs, rhs in
                let nameOrder = lhs.displayName.localizedCaseInsensitiveCompare(rhs.displayName)
                if nameOrder != .orderedSame {
                    return nameOrder == .orderedAscending
                }
                return lhs.tagId < rhs.tagId
            }
    }

    func identitySummary(
        contactId: String,
        in snapshot: ContactsDomainSnapshot
    ) -> ContactIdentitySummary? {
        identitySummaries(from: snapshot).first { $0.contactId == contactId }
    }

    func keySummary(
        fingerprint: String,
        in snapshot: ContactsDomainSnapshot
    ) -> ContactKeySummary? {
        snapshot.keyRecords
            .first { $0.fingerprint == fingerprint }
            .map(makeKeySummary)
    }

    func keySummary(from keyRecord: ContactKeyRecord) -> ContactKeySummary {
        makeKeySummary(from: keyRecord)
    }

    private func makeKeySummary(from keyRecord: ContactKeyRecord) -> ContactKeySummary {
        ContactKeySummary(
            keyId: keyRecord.keyId,
            contactId: keyRecord.contactId,
            fingerprint: keyRecord.fingerprint,
            primaryUserId: keyRecord.primaryUserId,
            displayName: keyRecord.displayName,
            email: keyRecord.email,
            keyVersion: keyRecord.keyVersion,
            suite: keyRecord.suite,
            primaryAlgo: keyRecord.primaryAlgo,
            subkeyAlgo: keyRecord.subkeyAlgo,
            hasEncryptionSubkey: keyRecord.hasEncryptionSubkey,
            isRevoked: keyRecord.isRevoked,
            isExpired: keyRecord.isExpired,
            manualVerificationState: keyRecord.manualVerificationState,
            usageState: keyRecord.usageState,
            certificationProjection: keyRecord.certificationProjection,
            restsOnP256OrCurve25519: curveExposure.restsOnP256OrCurve25519(keyRecord.publicKeyData)
        )
    }

    private func contactKeySort(_ lhs: ContactKeyRecord, _ rhs: ContactKeyRecord) -> Bool {
        let lhsRank = usageSortRank(lhs.usageState)
        let rhsRank = usageSortRank(rhs.usageState)
        if lhsRank != rhsRank {
            return lhsRank < rhsRank
        }
        return lhs.fingerprint < rhs.fingerprint
    }

    private func usageSortRank(_ usageState: ContactKeyUsageState) -> Int {
        switch usageState {
        case .preferred:
            0
        case .additionalActive:
            1
        case .historical:
            2
        }
    }

    private func identitySummarySort(_ lhs: ContactIdentitySummary, _ rhs: ContactIdentitySummary) -> Bool {
        let lhsName = lhs.displayName.localizedCaseInsensitiveCompare(rhs.displayName)
        if lhsName != .orderedSame {
            return lhsName == .orderedAscending
        }

        let lhsEmail = lhs.primaryEmail ?? ""
        let rhsEmail = rhs.primaryEmail ?? ""
        let emailOrder = lhsEmail.localizedCaseInsensitiveCompare(rhsEmail)
        if emailOrder != .orderedSame {
            return emailOrder == .orderedAscending
        }

        let lhsShortKeyId = lhs.preferredKey?.shortKeyId ?? lhs.keys.first?.shortKeyId ?? ""
        let rhsShortKeyId = rhs.preferredKey?.shortKeyId ?? rhs.keys.first?.shortKeyId ?? ""
        if lhsShortKeyId != rhsShortKeyId {
            return lhsShortKeyId < rhsShortKeyId
        }

        return lhs.contactId < rhs.contactId
    }
}

/// Whether a contact certificate rests on P-256 or Curve25519 alone, for
/// messages to it or signatures from it. Summaries are projected on every
/// render and the engine parses the whole certificate to answer, so each answer
/// is kept in memory against the certificate's bytes until contacts close.
final class ContactCurveExposureMemo {
    private var answers: [Data: Bool] = [:]

    func restsOnP256OrCurve25519(_ certificate: Data) -> Bool {
        if let answer = answers[certificate] {
            return answer
        }
        let exposure = try? PGPCurveExposureAdapter.exposure(of: certificate)
        let answer = exposure.map { $0.messages || $0.signing } ?? false
        answers[certificate] = answer
        return answer
    }

    func forgetAll() {
        answers.removeAll()
    }
}
