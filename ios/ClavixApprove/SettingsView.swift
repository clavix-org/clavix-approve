// Réglages: one short page of rows, each opening its own page, as in the
// iPhone's own Settings. All on one page, the plans, the key, the pins and
// the journal made a long list where nothing stood out. The paired
// machines are not here: each card of the main screen opens its own page.

import ClavixCore
import SwiftUI

struct SettingsView: View {
    @EnvironmentObject private var model: Model
    @EnvironmentObject private var subscriptions: Subscriptions

    /// The relay refuses the requests of a paired machine: same test as the main screen's banner.
    private var refused: Bool {
        RelaySubscription.shouldPrompt(status: subscriptions.status, pairings: model.pairings,
                                       notRequired: model.notRequired)
    }
    /// No machine on the hosted relay, and nothing bought: the row says so
    /// rather than « Aucun », which read as something missing.
    private var notNeeded: Bool {
        SubscriptionSection.hostedCount(model) == 0 && subscriptions.status?.isActive != true
    }

    var body: some View {
        Form {
            Section {
                NavigationLink { SubscriptionView() } label: {
                    LabeledContent {
                        if refused {
                            Label(SubscriptionSection.statusText(subscriptions.status),
                                  systemImage: "exclamationmark.triangle.fill")
                                .foregroundStyle(.red)
                        } else if notNeeded {
                            Text("Non requis")
                        } else {
                            Text(SubscriptionSection.statusText(subscriptions.status))
                        }
                    } label: {
                        Label("Abonnement", systemImage: "creditcard")
                    }
                }
            } footer: {
                if notNeeded {
                    Text("Vos machines passent par votre propre relais : seul le relais Clavix demande un abonnement.")
                }
            }
            Section {
                NavigationLink { RememberedServersView() } label: {
                    LabeledContent {
                        Text("\(model.remembered.pins.count)")
                    } label: {
                        Label("Serveurs retenus", systemImage: "server.rack")
                    }
                }
                NavigationLink { JournalView() } label: {
                    Label("Journal", systemImage: "list.bullet.rectangle")
                }
            }
            Section {
                HStack(spacing: 14) {
                    Logo(size: 52)
                    VStack(alignment: .leading, spacing: 2) {
                        Text("Clavix Approve").font(.headline)
                        Text(versionText).font(.footnote).foregroundStyle(.secondary)
                    }
                }
                .padding(.vertical, 4)
                Link(destination: Links.site) { Label("Site de Clavix", systemImage: "globe") }
                Link(destination: Links.source) { Label("Code source", systemImage: "chevron.left.forwardslash.chevron.right") }
                Link(destination: Links.threatModel) { Label("Modèle de menace", systemImage: "shield.lefthalf.filled") }
            } header: {
                Text("À propos")
            } footer: {
                Text("Clavix Approve fait partie de Clavix, client de bureau pour Vaultwarden et Bitwarden.")
            }
        }
        .navigationTitle("Réglages")
        .navigationBarTitleDisplayMode(.inline)
    }

    private var versionText: String {
        let v = Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String ?? "?"
        let b = Bundle.main.object(forInfoDictionaryKey: "CFBundleVersion") as? String ?? "?"
        return Keys.simulated ? String(localized: "Version \(v) (\(b)) — simulateur") : String(localized: "Version \(v) (\(b))")
    }
}

/// One machine, opened from its card on the main screen: what it is, how
/// it reaches this iPhone, the key to install in signature mode, and
/// « Oublier ».
struct MachineView: View {
    @EnvironmentObject private var model: Model
    @Environment(\.dismiss) private var dismiss
    let pairing: PairingRecord
    @State private var forgetting = false

    var body: some View {
        Form {
            Section {
                MachineCard(pairing: pairing)
            }
            Section {
                LabeledContent("Chiffres", value: pairing.fingerprint)
                    .monospacedDigit()
                LabeledContent("Relais", value: pairing.relay.host ?? pairing.relay.absoluteString)
            }
            if pairing.mode == .sign, let line = model.publicKeyLine {
                Section {
                    PublicKeyView(line: line)
                } header: {
                    Text("Clé SSH de cet iPhone")
                } footer: {
                    Text(Keys.simulated
                         ? "Clé logicielle (simulateur). Ajoutez cette ligne au fichier authorized_keys de chaque compte que cet iPhone doit ouvrir."
                         : "Dans la puce sécurisée de l’iPhone ; chaque signature demande le verrou de l’appareil. Ajoutez cette ligne au fichier authorized_keys de chaque compte que cet iPhone doit ouvrir.")
                }
            }
            Section {
                Button("Oublier cette machine", role: .destructive) { forgetting = true }
            } footer: {
                Text(pairing.mode == .sign
                     ? "Cet iPhone est retiré du relais et n’en reçoit plus de demandes. La clé reste valable sur les serveurs qui la listent : retirez-la aussi de leur authorized_keys."
                     : "Cet iPhone est retiré du relais et n’en reçoit plus de demandes.")
            }
        }
        .navigationTitle(Model.machineName(pairing))
        .navigationBarTitleDisplayMode(.inline)
        .confirmationDialog("Oublier \(Model.machineName(pairing)) ?", isPresented: $forgetting, titleVisibility: .visible) {
            Button("Oublier", role: .destructive) {
                Task {
                    await model.forget(machine: pairing)
                    dismiss()
                }
            }
        } message: {
            Text("Elle ne pourra plus rien demander à cet iPhone. Pour la retrouver, il faudra appairer à nouveau.")
        }
    }
}

struct RememberedServersView: View {
    @EnvironmentObject private var model: Model

    var body: some View {
        Form {
            Section {
                if model.remembered.pins.isEmpty { Text("Aucun.").foregroundStyle(.secondary) }
                ForEach(model.remembered.pins.sorted(by: { $0.value < $1.value }), id: \.key) { fp, name in
                    VStack(alignment: .leading) {
                        Label(name, systemImage: "server.rack").bold()
                        Text(fp).font(.system(.caption2, design: .monospaced)).foregroundStyle(.secondary)
                    }
                    .swipeActions { Button("Oublier", role: .destructive) { model.forget(pin: fp) } }
                }
            } footer: {
                Text("Glissez vers la gauche pour oublier un serveur : sa prochaine demande le présentera de nouveau comme inconnu.")
            }
        }
        .navigationTitle("Serveurs retenus")
        .navigationBarTitleDisplayMode(.inline)
    }
}

struct JournalView: View {
    @EnvironmentObject private var model: Model

    /// The entries by day, newest first, as they are stored.
    private var days: [(day: Date, entries: [JournalEntry])] {
        var out: [(day: Date, entries: [JournalEntry])] = []
        for e in model.remembered.journal {
            let day = Calendar.current.startOfDay(for: e.at)
            if out.last?.day == day { out[out.count - 1].entries.append(e) } else { out.append((day, [e])) }
        }
        return out
    }

    var body: some View {
        Form {
            if model.remembered.journal.isEmpty { Text("Vide.").foregroundStyle(.secondary) }
            ForEach(days, id: \.day) { group in
                Section(Self.title(group.day)) {
                    ForEach(group.entries) { e in
                        LabeledContent {
                            Text(e.at.formatted(date: .omitted, time: .shortened)).monospacedDigit()
                        } label: {
                            Text(e.text)
                        }
                    }
                }
            }
        }
        .navigationTitle("Journal")
        .navigationBarTitleDisplayMode(.inline)
    }

    private static func title(_ day: Date) -> String {
        let calendar = Calendar.current
        if calendar.isDateInToday(day) { return String(localized: "Aujourd’hui") }
        if calendar.isDateInYesterday(day) { return String(localized: "Hier") }
        return day.formatted(.dateTime.weekday(.wide).day().month(.wide).year())
    }
}
