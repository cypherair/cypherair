import SwiftUI

/// Lists imported contacts (public keys).
struct ContactsView: View {
    @Environment(ContactService.self) private var contactService
    @Environment(AppSessionOrchestrator.self) private var appSessionOrchestrator

    var body: some View {
        ContactsScreenHostView(
            contactService: contactService,
            appSessionOrchestrator: appSessionOrchestrator
        )
    }
}

private struct ContactsScreenHostView: View {
    @Environment(\.appRouteNavigator) private var routeNavigator
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    let appSessionOrchestrator: AppSessionOrchestrator
    @State private var model: ContactsScreenModel

    init(contactService: ContactService, appSessionOrchestrator: AppSessionOrchestrator) {
        self.appSessionOrchestrator = appSessionOrchestrator
        _model = State(initialValue: ContactsScreenModel(contactService: contactService))
    }

    var body: some View {
        @Bindable var model = model

        Group {
            if model.contactsAvailability.isAvailable {
                contactsList
            } else {
                contactsUnavailableContent(model.contactsAvailability)
            }
        }
        .navigationTitle(String(localized: "contacts.title", defaultValue: "Contacts"))
        .cypherSearchable(
            text: $model.searchText,
            prompt: String(
                localized: "contacts.search.prompt",
                defaultValue: "Search contacts"
            )
        )
        .searchSuggestions {
            ForEach(model.tagSuggestions.prefix(6)) { tag in
                Button {
                    withAnimation(CypherMotion.quickEaseOut(reduceMotion: reduceMotion)) {
                        model.applyTagSuggestion(tag.tagId)
                    }
                } label: {
                    Label(tag.displayName, systemImage: "tag")
                }
            }
        }
        .toolbar {
            if model.contactsAvailability.isAvailable {
                ToolbarItemGroup(placement: .primaryAction) {
                    if model.canManageTags {
                        Button(
                            String(localized: "contacts.manageTags", defaultValue: "Manage Tags"),
                            systemImage: "tag"
                        ) {
                            routeNavigator.open(.tagManagement)
                        }
                        .accessibilityIdentifier("contacts.tags.toolbar")
                    }

                    Button(
                        String(localized: "contacts.add", defaultValue: "Add Contact"),
                        systemImage: "plus"
                    ) {
                        routeNavigator.open(.addContact)
                    }
                    .tutorialAnchor(.contactsAddButton)
                    .accessibilityIdentifier("contacts.add.toolbar")
                }
            }
        }
        .alert(
            String(localized: "error.title", defaultValue: "Error"),
            isPresented: $model.showDeleteError
        ) {
            Button(String(localized: "error.ok", defaultValue: "OK")) {}
        } message: {
            if let deleteError = model.deleteError {
                Text(deleteError)
            }
        }
        .onChange(of: appSessionOrchestrator.contentClearGeneration) {
            model.clearTransientInput()
        }
    }
}

private extension ContactsScreenHostView {
    var contactsList: some View {
        let contacts = model.visibleContacts
        let selectedTagIds = model.selectedTagFilterIds

        return List {
            if !model.tagFilters.isEmpty {
                Section {
                    TagFilterStrip(
                        tags: model.tagFilters,
                        selectedIds: selectedTagIds,
                        clearTitle: String(localized: "contacts.clearTagFilters", defaultValue: "Clear"),
                        toggle: { model.toggleTagFilter($0) },
                        clear: { model.clearTagFilters() }
                    )
                } header: {
                    Text(String(localized: "contacts.filterTags", defaultValue: "Filter Tags"))
                }
            }

            ForEach(contacts) { contact in
                NavigationLink(value: AppRoute.contactDetail(contactId: contact.contactId)) {
                    ContactRowView(contact: contact)
                }
                .accessibilityIdentifier("contacts.row")
                .contextMenu {
                    if let preferredKey = contact.preferredKey {
                        Button {
                            CypherClipboard.copy(preferredKey.fingerprint)
                        } label: {
                            Label(
                                String(localized: "contextMenu.copyFingerprint", defaultValue: "Copy Fingerprint"),
                                systemImage: "doc.on.doc"
                            )
                        }
                    }
                }
            }
            .onDelete { indexSet in
                model.deleteContacts(at: indexSet, from: contacts)
            }
        }
        .scrollDismissesKeyboardInteractivelyIfAvailable()
        .overlay {
            if contacts.isEmpty {
                if model.hasActiveSearchOrFilters {
                    noResultsContent
                        .transition(.opacity)
                } else {
                    emptyStateContent
                        .transition(.opacity)
                }
            }
        }
        .animation(
            CypherMotion.quickEaseOut(reduceMotion: reduceMotion),
            value: contacts.map(\.contactId)
        )
        .animation(
            CypherMotion.quickEaseOut(reduceMotion: reduceMotion),
            value: selectedTagIds
        )
        .animation(
            CypherMotion.quickEaseOut(reduceMotion: reduceMotion),
            value: model.hasActiveSearchOrFilters
        )
        .cypherMacReadableContent()
    }

    func contactsUnavailableContent(_ availability: ContactsAvailability) -> some View {
        ContentUnavailableView {
            Label(availability.unavailableTitle, systemImage: systemImage(for: availability))
        } description: {
            Text(availability.unavailableDescription)
        } actions: {
            if availability == .opening {
                ProgressView()
            }
        }
    }

    var emptyStateContent: some View {
        ContentUnavailableView {
            Label(
                String(localized: "contacts.empty.title", defaultValue: "No Contacts"),
                systemImage: "person.slash"
            )
        } description: {
            Text(String(localized: "contacts.empty.description", defaultValue: "Add a friend's public key to start encrypting messages to them."))
        } actions: {
            Button {
                routeNavigator.open(.addContact)
            } label: {
                Text(String(localized: "contacts.add", defaultValue: "Add Contact"))
            }
            .buttonStyle(.borderedProminent)
            .tutorialAnchor(.contactsAddButton)
            .accessibilityIdentifier("contacts.add")
        }
    }

    var noResultsContent: some View {
        ContentUnavailableView {
            Label(
                String(localized: "contacts.search.noResults.title", defaultValue: "No Matching Contacts"),
                systemImage: "magnifyingglass"
            )
        } description: {
            Text(String(localized: "contacts.search.noResults.description", defaultValue: "Try a different name, email, tag, fingerprint, or key ID."))
        }
    }

    func systemImage(for availability: ContactsAvailability) -> String {
        switch availability {
        case .opening:
            "lock.open"
        case .locked:
            "lock"
        case .damaged:
            "exclamationmark.triangle"
        case .available:
            "person.2"
        }
    }
}

private struct ContactRowView: View {
    let contact: ContactIdentitySummary

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            // The badges move under the name when both no longer fit on one
            // line, so a long name is not cut short to make room for them.
            ViewThatFits(in: .horizontal) {
                HStack(alignment: .firstTextBaseline, spacing: 6) {
                    name
                    badges
                }
                VStack(alignment: .leading, spacing: 4) {
                    name
                    HStack(spacing: 6) {
                        badges
                    }
                }
            }
            if let email = contact.primaryEmail {
                Text(email)
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
            }
            HStack(spacing: 6) {
                Text(contact.keyCountDescription)
                    .font(.caption)
                    .foregroundStyle(.secondary)

                HStack(spacing: 4) {
                    ForEach(contact.tags.prefix(3)) { tag in
                        CypherStatusBadge(title: tag.displayName, color: .blue)
                    }
                    if contact.tags.count > 3 {
                        CypherStatusBadge(
                            title: String.localizedStringWithFormat(
                                String(localized: "contacts.moreTags", defaultValue: "+%d"),
                                contact.tags.count - 3
                            ),
                            color: .secondary
                        )
                    }
                }
            }
        }
        .accessibilityIdentifier("contacts.row")
    }

    private var name: some View {
        Text(IdentityDisplayPresentation.displayName(contact.displayName))
            .font(.body.weight(.medium))
            .lineLimit(1)
    }

    @ViewBuilder
    private var badges: some View {
        if contact.hasUnverifiedKeys {
            CypherStatusBadge(
                title: String(localized: "contacts.unverified", defaultValue: "Unverified"),
                color: .orange
            )
        }
        if contact.preferredKey?.restsOnP256OrCurve25519 == true {
            CurveExposureBadge()
        }
        if !contact.canEncryptTo {
            CypherStatusBadge(
                title: String(localized: "contacts.noPreferredKey", defaultValue: "Needs Key"),
                color: .red
            )
        }
    }
}
