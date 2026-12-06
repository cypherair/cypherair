import SwiftUI

/// The mark for a key that rests on P-256 or Curve25519 alone. The contact
/// list, a contact's keys and the signatures such a key made all carry this
/// same mark.
struct CurveExposureBadge: View {
    var body: some View {
        CypherStatusBadge(
            title: String(localized: "curveExposure.badge", defaultValue: "Key May Not Be Secure"),
            color: .orange
        )
        .accessibilityLabel(
            String(
                localized: "curveExposure.badge.accessibility",
                defaultValue: "The key may no longer be secure"
            )
        )
    }
}
