// Réglages: one short page of rows, each opening its own page, as in the
// iPhone's own Settings. All on one page, the plans, the key, the pins and
// the journal made a long list where nothing stood out.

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

    var body: some View {
        Form {
            Section {
                NavigationLink { SubscriptionView() } label: {
                    LabeledContent {
                        if refused {
                            Label(SubscriptionSection.statusText(subscriptions.status),
                                  systemImage: "exclamationmark.triangle.fill")
                                .foregroundStyle(.red)
                        } else {
                            Text(SubscriptionSection.statusText(subscriptions.status))
                        }
                    } label: {
                        Label("Abonnement", systemImage: "creditcard")
                    }
                }
            }
            Section {
                NavigationLink { PairedMachinesView() } label: {
                    LabeledContent {
                        Text("\(model.pairings.count)")
                    } label: {
                        Label("Machines appairées", systemImage: "laptopcomputer.and.iphone")
                    }
                }
                NavigationLink { RememberedServersView() } label: {
                    LabeledContent {
                        Text("\(model.remembered.pins.count)")
                    } label: {
                        Label("Serveurs retenus", systemImage: "server.rack")
                    }
                }
                if model.publicKeyLine != nil {
                    NavigationLink { DeviceKeyView() } label: {
                        Label("Clé SSH de cet iPhone", systemImage: "key")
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
        return "Version \(v) (\(b))" + (Keys.simulated ? " — simulateur" : "")
    }
}

struct PairedMachinesView: View {
    @EnvironmentObject private var model: Model
    @State private var forgetting: PairingRecord?

    var body: some View {
        Form {
            Section {
                if model.pairings.isEmpty { Text("Aucune.").foregroundStyle(.secondary) }
                ForEach(model.pairings) { p in
                    VStack(alignment: .leading, spacing: 4) {
                        Text(Model.machineName(p)).bold()
                        Text(p.mode == .approve ? "Validation (Clavix)" : "Signature (clavix-agent)")
                            .font(.caption).foregroundStyle(.secondary)
                        Text("Chiffres \(p.fingerprint)\(p.confirmed ? "" : " (non confirmés)") · relais \(p.relay.host ?? p.relay.absoluteString)")
                            .font(.caption).foregroundStyle(.secondary)
                    }
                    .swipeActions { Button("Oublier", role: .destructive) { forgetting = p } }
                    .contextMenu { Button("Oublier cette machine", role: .destructive) { forgetting = p } }
                }
            } footer: {
                Text("Glissez vers la gauche pour oublier une machine : cet iPhone est retiré du relais et n’en reçoit plus de demandes. En mode signature, la clé reste valable sur les serveurs qui la listent ; retirez-la aussi de leur authorized_keys.")
            }
        }
        .navigationTitle("Machines appairées")
        .navigationBarTitleDisplayMode(.inline)
        .confirmationDialog("Oublier \(forgetting.map(Model.machineName) ?? "cette machine") ?",
                            isPresented: Binding(get: { forgetting != nil }, set: { if !$0 { forgetting = nil } }),
                            titleVisibility: .visible) {
            Button("Oublier", role: .destructive) {
                if let p = forgetting { Task { await model.forget(machine: p) } }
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

struct DeviceKeyView: View {
    @EnvironmentObject private var model: Model

    var body: some View {
        Form {
            if let line = model.publicKeyLine {
                Section {
                    PublicKeyView(line: line)
                } footer: {
                    Text(Keys.simulated
                         ? "Clé logicielle (simulateur)."
                         : "Dans la puce sécurisée de l’iPhone ; chaque signature demande le verrou de l’appareil.")
                }
            }
        }
        .navigationTitle("Clé SSH de cet iPhone")
        .navigationBarTitleDisplayMode(.inline)
    }
}

struct JournalView: View {
    @EnvironmentObject private var model: Model

    var body: some View {
        Form {
            if model.remembered.journal.isEmpty { Text("Vide.").foregroundStyle(.secondary) }
            ForEach(model.remembered.journal) { e in
                VStack(alignment: .leading) {
                    Text(e.text)
                    Text(e.at.formatted(date: .abbreviated, time: .standard)).font(.caption).foregroundStyle(.secondary)
                }
            }
        }
        .navigationTitle("Journal")
        .navigationBarTitleDisplayMode(.inline)
    }
}
