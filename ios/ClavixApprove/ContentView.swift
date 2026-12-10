import ClavixCore
import SwiftUI

enum Links {
    static let site = URL(string: "https://clavix.org")!
    static let source = URL(string: "https://github.com/clavix-org/clavix-approve")!
    static let threatModel = URL(string: "https://github.com/clavix-org/clavix-approve/blob/master/THREAT_MODEL.md")!
    static let privacy = URL(string: "https://clavix.org/approve/privacy/")!
    static let appleEULA = URL(string: "https://www.apple.com/legal/internet-services/itunes/dev/stdeula/")!
}

struct ContentView: View {
    @EnvironmentObject private var model: Model
    @State private var addingMachine = false

    var body: some View {
        NavigationStack {
            Group {
                if model.pairings.isEmpty {
                    PairView()
                } else {
                    RequestsView()
                }
            }
            .toolbar {
                ToolbarItem(placement: .principal) {
                    HStack(spacing: 8) {
                        Logo(size: 24)
                        Text("Clavix Approve").font(.headline)
                    }
                }
                if !model.pairings.isEmpty {
                    ToolbarItem(placement: .topBarLeading) {
                        Button { addingMachine = true } label: { Image(systemName: "plus") }
                            .accessibilityLabel("Appairer une autre machine")
                    }
                }
                ToolbarItem(placement: .topBarTrailing) {
                    NavigationLink { SettingsView() } label: { Image(systemName: "gearshape") }
                        .accessibilityLabel("Réglages")
                }
            }
            .navigationBarTitleDisplayMode(.inline)
        }
        .sheet(isPresented: $addingMachine) {
            NavigationStack {
                PairView()
                    .navigationTitle("Autre machine")
                    .navigationBarTitleDisplayMode(.inline)
                    .toolbar { Button("Annuler") { addingMachine = false } }
            }
        }
        .sheet(item: $model.pairingSheet) { sheet in
            switch sheet {
            case .consent(let offer): PairingConsentView(offer: offer)
            case .digits(let record): PairedView(record: record)
            }
        }
        .onChange(of: model.pairingSheet?.id) { _, id in if id != nil { addingMachine = false } }
        .alert("Appairage impossible", isPresented: Binding(get: { model.linkError != nil },
                                                             set: { if !$0 { model.linkError = nil } })) {
            Button("OK", role: .cancel) { model.linkError = nil }
        } message: {
            Text(model.linkError.map { "\($0)." } ?? "")
        }
    }
}

// ---- brand ----

struct Logo: View {
    var size: CGFloat
    var body: some View {
        Image("Logo")
            .resizable()
            .interpolation(.high)
            .frame(width: size, height: size)
            .accessibilityHidden(true)
    }
}

struct BrandHeader: View {
    var subtitle: LocalizedStringKey

    var body: some View {
        VStack(spacing: 10) {
            Logo(size: 84)
                .shadow(color: .black.opacity(0.15), radius: 8, y: 4)
            Text("Clavix Approve").font(.title.weight(.bold))
            Text(subtitle)
                .font(.callout)
                .foregroundStyle(.secondary)
                .multilineTextAlignment(.center)
        }
        .frame(maxWidth: .infinity)
        .padding(.vertical, 8)
    }
}

// ---- pairing ----

struct PairView: View {
    @EnvironmentObject private var model: Model
    @State private var code = ""
    @State private var relay = ""
    @State private var working = false
    @State private var error: String?
    @State private var scanning = false

    private var needsRelay: Bool { !code.lowercased().hasPrefix(PairingCode.scheme + ":") }

    var body: some View {
        Form {
            Section {
                BrandHeader(subtitle: "Vos connexions SSH, approuvées une à une sur cet iPhone. La clé ne quitte jamais l’appareil.")
            }
            .listRowBackground(Color.clear)

            Section {
                Step(number: 1, text: "Sur la machine, lancez :")
                CommandBox(text: "clavix-agent pair --add")
                Text("Sans `--add`, l’appairage remplace l’appareil déjà appairé. Pour Clavix sur l’ordinateur, ouvrez plutôt l’appairage dans ses réglages.")
                    .font(.footnote).foregroundStyle(.secondary)
            } header: {
                Text("Appairer une machine")
            }

            Section {
                Step(number: 2, text: "Scannez le QR code qu’elle affiche, ici ou avec l’appareil photo.")
                if QRScanner.isAvailable {
                    Button {
                        scanning = true
                    } label: {
                        Label("Scanner le QR code", systemImage: "qrcode.viewfinder")
                            .font(.headline)
                            .frame(maxWidth: .infinity)
                            .padding(.vertical, 6)
                    }
                    .buttonStyle(.borderedProminent)
                    .disabled(working)
                    .listRowInsets(EdgeInsets(top: 8, leading: 16, bottom: 8, trailing: 16))
                }
            }

            Section {
                HStack(alignment: .top) {
                    TextField("cva2-…", text: $code, axis: .vertical)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                        .font(.system(.body, design: .monospaced))
                    Button {
                        code = UIPasteboard.general.string ?? code
                    } label: {
                        Image(systemName: "doc.on.clipboard")
                    }
                    .buttonStyle(.borderless)
                    .accessibilityLabel("Coller")
                }
                if needsRelay && !code.isEmpty {
                    TextField("Adresse du relais", text: $relay)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                        .keyboardType(.URL)
                }
                Button {
                    Task { await pair() }
                } label: {
                    HStack {
                        Text("Appairer")
                        if working { Spacer(); ProgressView() }
                    }
                }
                .disabled(working || code.isEmpty)
            } header: {
                Text("Ou collez le code")
            } footer: {
                VStack(alignment: .leading, spacing: 6) {
                    if let error {
                        Label(error, systemImage: "exclamationmark.triangle.fill").foregroundStyle(.red)
                    }
                    if Keys.simulated {
                        Text("Simulateur : la clé est logicielle, pas dans la Secure Enclave. Pour essai seulement.")
                            .foregroundStyle(.orange)
                    } else {
                        Text("Les clés sont créées dans la puce sécurisée de cet iPhone et ne la quittent jamais. Chaque réponse demande le verrou de l’appareil.")
                    }
                }
            }
        }
        .onAppear {
            if relay.isEmpty {
                relay = (model.remembered.lastRelay ?? RelayAddress.official).absoluteString
            }
        }
        .sheet(isPresented: $scanning) {
            ScanSheet { link in
                code = link
                Task { await pair() }
            }
        }
    }

    /// Reads the machine's hello; the pairing sheet then asks the user to
    /// accept before anything is sent.
    private func pair() async {
        working = true
        error = nil
        defer { working = false }
        do {
            try await model.open(input: code, relayText: relay)
            code = ""
        } catch {
            self.error = String(localized: "Échec : \(describe(error)).")
        }
    }
}

/// Shown once the machine's hello is read, before the phone answers: the
/// relay, the machine and the mode. Any relay but the official one needs
/// an explicit extra step.
struct PairingConsentView: View {
    @EnvironmentObject private var model: Model
    @Environment(\.dismiss) private var dismiss
    let offer: PairingOffer
    @State private var trustRelay = false
    @State private var working = false
    @State private var error: String?

    private var host: String {
        let h = offer.relay.host ?? offer.relay.absoluteString
        return offer.relay.port.map { "\(h):\($0)" } ?? h
    }

    var body: some View {
        NavigationStack {
            Form {
                Section {
                    LabeledContent("Machine") {
                        Text(offer.label.isEmpty ? String(localized: "sans nom") : offer.label).bold()
                    }
                    LabeledContent("Mode") {
                        Text(offer.mode == .approve ? "Validation" : "Signature").bold()
                    }
                    Text(offer.mode == .approve
                         ? "L’ordinateur garde sa clé SSH et signe lui-même, une fois que cet iPhone a validé."
                         : "Cet iPhone signera les connexions SSH de cette machine avec sa propre clé.")
                        .font(.footnote).foregroundStyle(.secondary)
                } header: {
                    Text("Appairer cet iPhone ?")
                } footer: {
                    Text("Le nom est celui que la machine se donne : vérifiez qu’il s’agit bien de la machine devant vous.")
                }

                Section {
                    LabeledContent("Relais") {
                        Text(host).font(.system(.body, design: .monospaced)).textSelection(.enabled)
                    }
                    if offer.isOfficialRelay {
                        Label("Relais officiel de Clavix", systemImage: "checkmark.shield.fill")
                            .foregroundStyle(Color.accentColor)
                    } else {
                        VStack(alignment: .leading, spacing: 8) {
                            Label("Ce n’est pas le relais officiel de Clavix.", systemImage: "exclamationmark.triangle.fill")
                                .font(.subheadline.weight(.semibold))
                            Text("Ce relais verra quand cet iPhone est sollicité et pourra lui envoyer des notifications. N’acceptez que s’il est le vôtre ou celui de votre équipe. Si quelqu’un vous a envoyé ce code ou ce QR code, refusez.")
                                .font(.footnote)
                            Toggle("Je connais ce relais et je lui fais confiance", isOn: $trustRelay)
                                .font(.footnote.weight(.semibold))
                        }
                        .padding(12)
                        .background(Color.orange.opacity(0.15), in: RoundedRectangle(cornerRadius: 12))
                    }
                }

                Section {
                    Button {
                        Task { await accept() }
                    } label: {
                        HStack {
                            Text("Appairer").bold()
                            if working { Spacer(); ProgressView() }
                        }
                    }
                    .disabled(working || !(offer.isOfficialRelay || trustRelay))
                } footer: {
                    VStack(alignment: .leading, spacing: 6) {
                        if let error {
                            Label(error, systemImage: "exclamationmark.triangle.fill").foregroundStyle(.red)
                        }
                        Text("Six chiffres s’afficheront ensuite, ici et sur la machine : ils doivent être les mêmes.")
                    }
                }
            }
            .navigationTitle("Nouvelle machine")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar { Button("Annuler") { model.pairingSheet = nil; dismiss() }.disabled(working) }
            .interactiveDismissDisabled(working)
        }
    }

    private func accept() async {
        working = true
        error = nil
        defer { working = false }
        do {
            try await model.accept(offer)
        } catch {
            self.error = String(localized: "Échec : \(describe(error)).")
        }
    }
}

struct Step: View {
    let number: Int
    let text: LocalizedStringKey

    var body: some View {
        HStack(spacing: 12) {
            Text("\(number)")
                .font(.subheadline.weight(.bold))
                .foregroundStyle(.background)
                .frame(width: 26, height: 26)
                .background(Circle().fill(Color.accentColor))
            Text(text)
        }
    }
}

struct CommandBox: View {
    let text: String
    @State private var copied = false

    var body: some View {
        HStack {
            Text(text)
                .font(.system(.callout, design: .monospaced))
                .textSelection(.enabled)
            Spacer()
            Button {
                UIPasteboard.general.string = text
                copied = true
            } label: {
                Image(systemName: copied ? "checkmark" : "doc.on.doc")
            }
            .buttonStyle(.borderless)
            .accessibilityLabel("Copier la commande")
        }
        .padding(10)
        .background(Color(.tertiarySystemFill), in: RoundedRectangle(cornerRadius: 8))
    }
}

/// The digits of a pairing just answered. Until the user says the machine
/// shows the same ones, the pairing accepts no request; once confirmed,
/// what comes next for its mode.
struct PairedView: View {
    @EnvironmentObject private var model: Model
    @Environment(\.dismiss) private var dismiss
    let record: PairingRecord
    @State private var working = false

    var body: some View {
        NavigationStack {
            Form {
                Section {
                    VStack(spacing: 8) {
                        Image(systemName: record.confirmed ? "checkmark.seal.fill" : "questionmark.diamond")
                            .font(.system(size: 44))
                            .foregroundStyle(Color.accentColor)
                        Text(record.fingerprint)
                            .font(.system(size: 44, weight: .semibold, design: .monospaced))
                            .accessibilityLabel(record.fingerprint.map { String($0) }.joined(separator: " "))
                    }
                    .frame(maxWidth: .infinity)
                    .padding(.vertical, 8)
                } header: {
                    Text("Chiffres de vérification")
                } footer: {
                    Text(record.confirmed
                         ? "Confirmés. Confirmez-les aussi sur la machine."
                         : "La machine affiche six chiffres. Comparez-les : s’ils diffèrent, quelqu’un s’est placé entre les deux. Refusez alors ici et sur la machine.")
                }
                if !record.confirmed {
                    Section {
                        Button {
                            run { await model.confirm(record) }
                        } label: {
                            Label("Ce sont les mêmes chiffres", systemImage: "checkmark")
                                .font(.headline)
                                .frame(maxWidth: .infinity)
                                .padding(.vertical, 6)
                        }
                        .buttonStyle(.borderedProminent)
                        .listRowInsets(EdgeInsets(top: 8, leading: 16, bottom: 4, trailing: 16))
                        Button(role: .destructive) {
                            run {
                                await model.reject(record)
                                dismiss()
                            }
                        } label: {
                            Text("Les chiffres diffèrent").frame(maxWidth: .infinity)
                        }
                        .buttonStyle(.bordered)
                        .listRowInsets(EdgeInsets(top: 4, leading: 16, bottom: 8, trailing: 16))
                    } footer: {
                        Text("Tant que vous n’avez pas confirmé, cette machine ne peut rien demander à cet iPhone.")
                    }
                    .disabled(working)
                } else if record.mode == .approve {
                    Section {
                        Label("Validation seulement", systemImage: "checkmark.shield")
                            .font(.headline)
                        Text("L’ordinateur garde ses clés et signe lui-même, une fois que cet iPhone a validé. Rien à installer sur les serveurs.")
                            .font(.callout)
                            .foregroundStyle(.secondary)
                    }
                } else {
                    Section {
                        if let line = model.publicKeyLine { PublicKeyView(line: line) }
                    } header: {
                        Text("Clé à installer sur les serveurs")
                    } footer: {
                        Text("Ajoutez cette ligne au fichier authorized_keys de chaque compte que cet iPhone doit ouvrir.")
                    }
                }
            }
            .navigationTitle(record.label.isEmpty ? "Appairage" : "Appairage avec \(record.label)")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                if record.confirmed {
                    Button("Terminé") { model.pairingSheet = nil; dismiss() }.bold()
                } else {
                    // Left for later: the pairing stays unconfirmed, and
                    // its card offers to compare the digits again.
                    Button("Plus tard") { model.pairingSheet = nil; dismiss() }.disabled(working)
                }
            }
            .interactiveDismissDisabled(!record.confirmed)
        }
    }

    private func run(_ work: @escaping () async -> Void) {
        working = true
        Task {
            await work()
            working = false
        }
    }
}

struct PublicKeyView: View {
    let line: String
    @State private var copied = false

    var body: some View {
        // The whole line, never truncated: it is what goes in authorized_keys.
        Text(line)
            .font(.system(.caption, design: .monospaced))
            .textSelection(.enabled)
            .fixedSize(horizontal: false, vertical: true)
        HStack {
            Button {
                UIPasteboard.general.string = line
                withAnimation { copied = true }
                Task {
                    try? await Task.sleep(for: .seconds(2))
                    withAnimation { copied = false }
                }
            } label: {
                Label(copied ? "Copiée" : "Copier", systemImage: copied ? "checkmark" : "doc.on.doc")
            }
            .buttonStyle(.bordered)
            .sensoryFeedback(.success, trigger: copied) { _, new in new }
            .accessibilityHint(copied ? "Clé copiée dans le presse-papiers" : "")
            Spacer()
            ShareLink(item: line) { Label("Partager", systemImage: "square.and.arrow.up") }
                .buttonStyle(.bordered)
        }
    }
}

// ---- requests ----

struct RequestsView: View {
    @EnvironmentObject private var model: Model
    @EnvironmentObject private var subscriptions: Subscriptions
    @State private var showPlans = false

    var body: some View {
        List {
            if RelaySubscription.shouldPrompt(status: subscriptions.status, pairings: model.pairings,
                                              notRequired: model.notRequired) {
                Section { SubscriptionBanner(showPlans: $showPlans) }
                    .listRowBackground(Color.red)
            }
            // Requests first: under a long list of machines they were off screen.
            // With none, the "searching" / "nothing pending" block takes their place.
            ForEach(model.requests) { r in
                Section { RequestCard(request: r) }
            }
            // No spinner on every opening: the read usually answers within a
            // second, and a request announced by a notification is already
            // here. Only a slow read (Model.slowChecking) says it is looking.
            if model.requests.isEmpty {
                Section {
                    VStack(spacing: 12) {
                        Image(systemName: "checkmark.shield")
                            .font(.system(size: 48, weight: .light))
                            .foregroundStyle(Color.accentColor)
                        Text("Aucune demande en attente").font(.headline)
                        if model.slowChecking {
                            HStack(spacing: 8) {
                                ProgressView()
                                Text("Vérification auprès du relais…")
                            }
                            .font(.callout)
                            .foregroundStyle(.secondary)
                        } else {
                            Text("Les demandes de vos machines apparaîtront ici, et ne passeront qu’avec le verrou de cet iPhone.")
                                .font(.callout)
                                .foregroundStyle(.secondary)
                                .multilineTextAlignment(.center)
                        }
                    }
                    .frame(maxWidth: .infinity)
                    .padding(.vertical, 24)
                }
                .listRowBackground(Color.clear)
            }
            Section {
                ForEach(model.pairings) { p in
                    // An unconfirmed card has its own button, « Voir les
                    // chiffres »: a link around it would take its taps.
                    if p.confirmed {
                        NavigationLink { MachineView(pairing: p) } label: { MachineCard(pairing: p) }
                    } else {
                        MachineCard(pairing: p)
                    }
                }
            }
        }
        .listSectionSpacing(.compact)
        .refreshable { model.start() }
        .navigationDestination(isPresented: $showPlans) { SubscriptionView() }
    }
}

struct MachineCard: View {
    @EnvironmentObject private var model: Model
    let pairing: PairingRecord

    private var state: MachineState { model.state(of: pairing) }
    private var waiting: Int { model.requests.filter { $0.record.id == pairing.id }.count }
    private var stateText: String {
        if !pairing.confirmed { return String(localized: "À confirmer : comparez les chiffres") }
        if !state.text.isEmpty { return state.text }
        // Singular and plural are in the catalog.
        return waiting == 0 ? String(localized: "Prêt") : String(localized: "\(waiting) demandes en attente")
    }
    private var dotColor: Color { !pairing.confirmed ? .orange : state.isError ? .red : .green }

    var body: some View {
        HStack(alignment: .top, spacing: 12) {
            // Two shapes and two colours, told apart at a glance: a laptop
            // for Clavix desktop, a terminal prompt for the key-less agent.
            Image(systemName: pairing.mode == .approve ? "laptopcomputer" : "apple.terminal.fill")
                .font(.title3)
                .foregroundStyle(.white)
                .frame(width: 36, height: 36)
                .background(pairing.mode == .approve ? Color.accentColor : Color.indigo,
                            in: RoundedRectangle(cornerRadius: 9))
                .accessibilityHidden(true)
            VStack(alignment: .leading, spacing: 4) {
                Text(pairing.label.isEmpty ? String(localized: "Machine sans nom") : pairing.label).font(.headline)
                Text(pairing.mode == .approve ? "Clavix — validation des signatures" : "clavix-agent — signature par cet iPhone")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                HStack(alignment: .firstTextBaseline, spacing: 6) {
                    Circle()
                        .fill(dotColor)
                        .frame(width: 8, height: 8)
                    Text(stateText)
                        .font(.subheadline)
                        .foregroundStyle(state.isError && pairing.confirmed ? .red : .secondary)
                }
                if let issue = model.entitlementIssue(of: pairing) {
                    Label(issue, systemImage: "exclamationmark.triangle.fill")
                        .font(.footnote)
                        .foregroundStyle(.red)
                }
                if !pairing.confirmed {
                    Button("Voir les chiffres") { model.pairingSheet = .digits(pairing) }
                        .buttonStyle(.bordered)
                        .controlSize(.small)
                }
            }
        }
        .padding(.vertical, 4)
    }
}

struct RequestCard: View {
    @EnvironmentObject private var model: Model
    let request: PendingRequest
    @State private var newName = ""
    @State private var error: String?

    private var view: VerifiedRequest { request.view }
    private var dest: Hop { view.destination }
    private var known: String? { model.name(of: dest.fingerprint) }
    /// The name the machine gives a host this iPhone never approved: shown
    /// as the machine's word, never as a verified name.
    private var hint: String? { known == nil ? view.hints[dest.fingerprint] : nil }
    private var user: String { view.user ?? String(localized: "(utilisateur illisible)") }
    private var busy: Bool { model.busy.contains(request.id) }
    private var remaining: Double { max(0, Double(request.entry.exp) - model.now.timeIntervalSince1970) }

    /// The destination, laid out so that a long name wraps after a
    /// separator and is never hyphenated: with the device in English the
    /// text engine cut "example" as "exam-ple", a hyphen the name does not
    /// have, on the one line the user reads before approving. Word joiners
    /// keep each label whole, zero-width spaces allow a break after
    /// "@", ".", "-" and "_". Display only: nothing is derived from it.
    static func unhyphenated(_ text: String) -> String {
        var out = ""
        var previous: Character?
        for c in text {
            if let p = previous {
                if "@.-_".contains(p) {
                    out.append("\u{200B}")
                } else if !p.isWhitespace && !c.isWhitespace {
                    out.append("\u{2060}")
                }
            }
            out.append(c)
            previous = c
        }
        return out
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack(alignment: .center, spacing: 12) {
                Image(systemName: known == nil ? "questionmark.diamond.fill" : "server.rack")
                    .font(.title2)
                    .foregroundStyle(known == nil ? Color.orange : Color.accentColor)
                    .frame(width: 36)
                VStack(alignment: .leading, spacing: 2) {
                    Text(request.record.mode == .approve
                         ? "Connexion SSH depuis Clavix — \(Model.machineName(request.record))"
                         : "Connexion SSH — \(Model.machineName(request.record))")
                        .font(.caption).foregroundStyle(.secondary)
                    Text(verbatim: Self.unhyphenated("\(user)@\(known ?? hint ?? String(localized: " hôte inconnu"))"))
                        .font(.title3.weight(.semibold))
                        // Never truncated: the whole name is what gets approved.
                        .fixedSize(horizontal: false, vertical: true)
                    if hint != nil {
                        Text("Nom indiqué par la machine, non vérifié")
                            .font(.caption).foregroundStyle(.orange)
                    }
                }
                Spacer()
                Countdown(remaining: remaining)
            }

            Text(dest.fingerprint)
                .font(.system(.caption2, design: .monospaced))
                .foregroundStyle(.secondary)
                .textSelection(.enabled)

            if let key = view.requesterKey {
                VStack(alignment: .leading, spacing: 2) {
                    Label("Clé : \(key.name ?? String(localized: "sans nom")) (\(key.type))", systemImage: "key.horizontal")
                    Text(key.fingerprint).font(.system(.caption2, design: .monospaced))
                    Text("Indiquée par l’ordinateur, qui signera lui-même après votre validation.")
                        .foregroundStyle(.secondary)
                }
                .font(.footnote)
            }

            if known == nil { unknownHost }

            VStack(alignment: .leading, spacing: 4) {
                ForEach(Array(view.hops.dropLast().enumerated()), id: \.offset) { _, hop in
                    Label("Via l’agent transféré à \(hopName(hop))",
                          systemImage: "arrow.triangle.branch")
                }
                Label("\(callerText), sur \(view.agent ?? String(localized: "machine sans nom")) — non vérifié", systemImage: "terminal")
                    .foregroundStyle(.secondary)
            }
            .font(.footnote)

            if let error {
                Label(error, systemImage: "exclamationmark.triangle.fill").font(.footnote).foregroundStyle(.red)
            }

            HStack(spacing: 12) {
                Button(role: .destructive) {
                    run { try await model.deny(request) }
                } label: {
                    // Unknown host: the approve title is long, so "Refuser"
                    // keeps its natural width and leaves it the room.
                    Text("Refuser").lineLimit(1).frame(maxWidth: known == nil ? nil : .infinity)
                }
                .buttonStyle(.bordered)
                Button {
                    run { try await model.approve(request, newName: newName) }
                } label: {
                    // Explicit icon and colour: left to the button style, the
                    // symbol took the tint and vanished into the background.
                    HStack(spacing: 6) {
                        Image(systemName: "lock.open.fill")
                        Text(approveTitle).lineLimit(1).minimumScaleFactor(0.8)
                    }
                    .foregroundStyle(.white)
                    .frame(maxWidth: .infinity)
                }
                .buttonStyle(.borderedProminent)
            }
            .controlSize(.large)
            .disabled(busy)
        }
        .padding(.vertical, 6)
    }

    private var approveTitle: String {
        if request.record.mode == .approve {
            return known == nil ? String(localized: "Valider et retenir") : String(localized: "Valider")
        }
        return known == nil ? String(localized: "Approuver et retenir") : String(localized: "Approuver")
    }

    private func hopName(_ hop: Hop) -> String {
        if let name = model.name(of: hop.fingerprint) { return name }
        if let hint = view.hints[hop.fingerprint] { return String(localized: "\(hint) (nom non vérifié, \(hop.fingerprint))") }
        return String(localized: "hôte inconnu \(hop.fingerprint)")
    }

    private var callerText: String {
        guard let c = view.caller, c.name != nil || c.pid != nil else { return String(localized: "Demandé par un processus inconnu") }
        let who = c.name ?? String(localized: "un processus")
        // The pid as plain digits: a localized number would be grouped.
        guard let pid = c.pid else { return String(localized: "Demandé par \(who)") }
        return String(localized: "Demandé par \(who) (pid \(String(pid)))")
    }

    @ViewBuilder private var unknownHost: some View {
        VStack(alignment: .leading, spacing: 8) {
            Label("Cet iPhone n’a jamais approuvé ce serveur.", systemImage: "exclamationmark.triangle.fill")
                .font(.subheadline.weight(.semibold))
            Text("Vérifiez l’empreinte ci-dessus avant de continuer. Si vous approuvez, ce serveur sera retenu sous le nom que vous lui donnez.")
                .font(.footnote)
            if let hint = view.hints[dest.fingerprint] {
                // Offered, never filled in: taking the machine's word stays a gesture.
                HStack {
                    Text("Nom indiqué par la machine (non vérifié) : \(RequestCard.unhyphenated(hint))").font(.footnote).foregroundStyle(.secondary)
                    Spacer()
                    Button("Utiliser") { newName = String(hint.prefix(64)) }.buttonStyle(.bordered).controlSize(.small)
                }
            }
            TextField("Nom à retenir pour ce serveur", text: $newName)
                .textInputAutocapitalization(.never)
                .autocorrectionDisabled()
                .textFieldStyle(.roundedBorder)
        }
        .padding(12)
        .background(Color.orange.opacity(0.15), in: RoundedRectangle(cornerRadius: 12))
    }

    private func run(_ work: @escaping () async throws -> Void) {
        error = nil
        Task {
            do { try await work() } catch { self.error = String(localized: "Échec : \(describe(error)).") }
        }
    }
}

/// Seconds left before the request expires. The ring is drawn against
/// the agent's default expiry, 90 s.
struct Countdown: View {
    let remaining: Double
    private var fraction: Double { min(1, remaining / 90) }

    var body: some View {
        ZStack {
            Circle().stroke(Color(.tertiarySystemFill), lineWidth: 4)
            Circle()
                .trim(from: 0, to: fraction)
                .stroke(remaining < 15 ? Color.red : Color.accentColor, style: StrokeStyle(lineWidth: 4, lineCap: .round))
                .rotationEffect(.degrees(-90))
                .animation(.linear(duration: 1), value: fraction)
            Text("\(Int(remaining.rounded(.up)))")
                .font(.caption.weight(.semibold))
                .monospacedDigit()
        }
        .frame(width: 40, height: 40)
        .accessibilityLabel("\(Int(remaining.rounded(.up))) secondes restantes")
    }
}

// ---- settings ----
