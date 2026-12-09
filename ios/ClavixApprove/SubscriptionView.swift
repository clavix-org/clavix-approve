// The subscription screens: the « Abonnement » page of Réglages and
// the banner of the main screen. Only the hosted relay asks for a
// subscription; the banner never shows for machines paired through
// another relay.

import ClavixCore
import StoreKit
import SwiftUI

/// The « Abonnement » page of Réglages, also opened by the main screen's banner.
struct SubscriptionView: View {
    var body: some View {
        Form { SubscriptionSection() }
            .navigationTitle("Abonnement")
            .navigationBarTitleDisplayMode(.inline)
    }
}

/// The « Abonnement » sections: the status, then the plans.
struct SubscriptionSection: View {
    @EnvironmentObject private var model: Model
    @EnvironmentObject private var subscriptions: Subscriptions
    @Environment(\.purchase) private var purchase
    /// The product being bought, or `restoring`.
    @State private var working: String?
    @State private var message: String?
    @State private var managing = false

    private static let restoring = "restore"

    private var covered: [PairingRecord] { RelaySubscription.covered(model.pairings, notRequired: model.notRequired) }
    /// Machines on the hosted relay, but for those whose relay checks no subscription.
    private var hostedCount: Int { Self.hostedCount(model) }

    /// Also tells Réglages whether to say « Non requis ».
    static func hostedCount(_ model: Model) -> Int {
        model.pairings.filter { RelaySubscription.needed(by: $0) && !model.notRequired.contains(EntitlementSync.key($0)) }.count
    }
    private var isActive: Bool { subscriptions.status?.isActive == true }
    /// The relay refuses the requests of a paired machine: same test as the main screen's banner.
    private var refused: Bool {
        RelaySubscription.shouldPrompt(status: subscriptions.status, pairings: model.pairings,
                                       notRequired: model.notRequired)
    }
    /// « 14 jours d’essai gratuit », as App Store Connect sets it, when this Apple ID may still take it.
    private var trial: String? {
        guard subscriptions.trialEligible, !isActive else { return nil }
        return subscriptions.products.lazy.compactMap(\.trialText).first
    }

    var body: some View {
        Section {
            LabeledContent("État") {
                if refused {
                    HStack(spacing: 6) {
                        Image(systemName: "exclamationmark.triangle.fill")
                        Text(Self.statusText(subscriptions.status))
                    }
                    .bold()
                    .foregroundStyle(.red)
                    .accessibilityElement(children: .ignore)
                        .accessibilityLabel("\(Self.statusText(subscriptions.status)) : le relais refuse les demandes")
                } else {
                    Text(Self.statusText(subscriptions.status)).bold()
                }
            }
            if hostedCount > 0 {
                LabeledContent("Machines sur le relais Clavix") {
                    Text("\(covered.count) / \(model.machineLimit)").monospacedDigit()
                }
            }
            ForEach(model.pairings) { p in
                if let issue = model.entitlementIssue(of: p) {
                    Label("\(Model.machineName(p)) — \(issue)", systemImage: "exclamationmark.triangle.fill")
                        .font(.footnote)
                        .foregroundStyle(.red)
                }
            }
            if model.hasRefusedProof {
                // The relay may have been fixed since: no need to wait for
                // the app's next attempt.
                Button {
                    Task { await model.resendEntitlement() }
                } label: {
                    Label("Renvoyer l’abonnement au relais", systemImage: "arrow.clockwise")
                }
            }
            if isActive {
                Button {
                    managing = true
                } label: {
                    Label("Gérer l’abonnement", systemImage: "gearshape")
                }
                .manageSubscriptionsSheet(isPresented: $managing)
            }
        } header: {
            Text("Abonnement")
        } footer: {
            Text(hostedCount == 0 && !isActive
                 ? "Inutile pour les machines appairées avec votre propre relais : seul le relais Clavix (approve.clavix.org) demande un abonnement. \(Self.limitsText)"
                 : "Requis pour les machines appairées via le relais Clavix (approve.clavix.org), pas pour celles de votre propre relais. \(Self.limitsText)")
        }

        Section {
            if subscriptions.products.isEmpty {
                if let error = subscriptions.productsError {
                    Text(error).foregroundStyle(.secondary)
                    Button("Réessayer") { Task { await subscriptions.loadProducts() } }
                } else {
                    HStack { Text("Chargement des offres…").foregroundStyle(.secondary); Spacer(); ProgressView() }
                }
            }
            ForEach(subscriptions.products, id: \.id) { product in
                plan(product)
            }
            Button {
                run(Self.restoring) { await subscriptions.restore() }
            } label: {
                HStack {
                    Text("Restaurer les achats")
                    if working == Self.restoring { Spacer(); ProgressView() }
                }
            }
            .disabled(working != nil)
        } header: {
            Text(trial.map { String(localized: "Formules — \($0)") } ?? String(localized: "Formules"))
        } footer: {
            VStack(alignment: .leading, spacing: 8) {
                if let message {
                    Label(message, systemImage: "info.circle")
                }
                Text(legalText)
                // One link per line: side by side, each wrapped on two lines.
                Link("Politique de confidentialité", destination: Links.privacy)
                Link("Conditions d’utilisation (CLUF)", destination: Links.appleEULA)
            }
        }

    }

    private static let limitsText =
        String(localized: "\(RelaySubscription.machineLimit) machines avec la formule Perso, \(RelaySubscription.proMachineLimit) avec la formule Pro.")

    @ViewBuilder private func plan(_ product: Product) -> some View {
        let isCurrent = subscriptions.current?.productID == product.id
        let isPro = RelaySubscription.isPro(product.id)
        HStack(alignment: .center, spacing: 12) {
            VStack(alignment: .leading, spacing: 2) {
                Text("\(isPro ? "Pro" : String(localized: "Perso")) — \(product.displayName)").bold()
                Text("Jusqu’à \(RelaySubscription.machines(for: product.id)) machines")
                    .font(.subheadline)
                Text("\(product.displayPrice) \(product.periodText)")
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
                if !isActive, subscriptions.trialEligible, let trial = product.trialText {
                    Text(trial).font(.caption).foregroundStyle(Color.accentColor)
                }
            }
            Spacer()
            if isCurrent {
                Label("Formule actuelle", systemImage: "checkmark.circle.fill")
                    .labelStyle(.iconOnly)
                    .foregroundStyle(Color.accentColor)
                    .accessibilityLabel("Formule actuelle")
            } else {
                Button {
                    run(product.id) {
                        let result = try await purchase(product)
                        return await subscriptions.handle(result)
                    }
                } label: {
                    if working == product.id {
                        ProgressView()
                    } else {
                        Text(isActive ? "Choisir" : "S’abonner").foregroundStyle(.white)
                    }
                }
                .buttonStyle(.borderedProminent)
                .controlSize(.small)
                .disabled(working != nil)
            }
        }
        .padding(.vertical, 2)
    }

    /// Also the summary on the « Abonnement » row of Réglages.
    static func statusText(_ status: ClavixCore.SubscriptionStatus?) -> String {
        switch status {
        case nil: return "…"
        case .never: return String(localized: "Aucun")
        case .expired: return String(localized: "Expiré")
        case .trial(let until):
            return until.map { String(localized: "Essai gratuit jusqu’au \(Self.day($0))") } ?? String(localized: "Essai gratuit")
        case .active(let until):
            return until.map { String(localized: "Actif jusqu’au \(Self.day($0))") } ?? String(localized: "Actif")
        }
    }

    private static func day(_ date: Date) -> String { date.formatted(date: .long, time: .omitted) }

    private var legalText: String {
        String(localized: """
            Abonnement à renouvellement automatique, payé avec votre compte Apple à la confirmation de l’achat, ou à la fin de l’essai gratuit s’il y en a un. \
            Il se renouvelle au même prix pour la même durée, sauf résiliation au moins 24 heures avant la fin de la période en cours. \
            Résiliable à tout moment dans Réglages > Identifiant Apple > Abonnements.
            """)
    }

    private func run(_ id: String, _ work: @escaping () async throws -> String?) {
        working = id
        message = nil
        Task {
            do {
                message = try await work()
            } catch StoreKitError.userCancelled {
                message = nil
            } catch {
                message = String(localized: "Achat impossible : \(error.localizedDescription)")
            }
            working = nil
        }
    }
}

/// Shown on the main screen when nothing is in force and a machine is
/// paired through the hosted relay: the relay refuses its requests (402)
/// before they reach this iPhone, so ssh fails on the machine.
struct SubscriptionBanner: View {
    @EnvironmentObject private var subscriptions: Subscriptions
    /// Set by « Voir les formules »: the main screen then opens the
    /// « Abonnement » page. A NavigationLink in a list row would add a chevron.
    @Binding var showPlans: Bool

    private var offersTrial: Bool { subscriptions.status == .never || subscriptions.trialEligible }

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            Label {
                Text("Abonnement requis : le relais refuse les demandes de vos machines")
                    .font(.subheadline.weight(.semibold))
            } icon: {
                Image(systemName: "exclamationmark.triangle.fill")
            }
            Text(offersTrial
                 ? "Sans abonnement, les machines appairées via approve.clavix.org n’envoient pas de demandes à cet iPhone. Celles de votre propre relais n’en ont pas besoin. 14 jours d’essai gratuit."
                 : "Sans abonnement, les machines appairées via approve.clavix.org n’envoient pas de demandes à cet iPhone. Celles de votre propre relais n’en ont pas besoin.")
                .font(.footnote)
                .opacity(0.9)
            Button {
                showPlans = true
            } label: {
                Text("Voir les formules")
                    .font(.subheadline.weight(.semibold))
                    .foregroundStyle(.red)
                    .padding(.horizontal, 14)
                    .padding(.vertical, 7)
                    .background(.white, in: Capsule())
            }
            .buttonStyle(.plain)
        }
        .foregroundStyle(.white)
        .padding(.vertical, 6)
        .accessibilityElement(children: .contain)
    }
}
