// The notification extension: runs when the relay's push arrives, before
// it is shown. The push carries nothing of the request; the extension
// reads it from the relay with this iPhone's channel keys, checks it as
// the app does, and
// - puts it in the inbox (Inbox.swift), where the app finds it the
//   moment it opens, without waiting for the network;
// - replaces the push's generic text with what is asked: who, which
//   server, from which machine.
//
// It only reads. Nothing is signed or answered here: the keys that
// approve need Face ID, and are used by the app alone. A request that
// fails the checks is left to the app, which refuses it. When anything
// goes wrong (no network, keys unreadable, time out) the push is shown
// as it came.

import ClavixCore
import Foundation
import UserNotifications

final class NotificationService: UNNotificationServiceExtension {
    private let lock = NSLock()
    private var handler: ((UNNotificationContent) -> Void)?
    private var content: UNMutableNotificationContent?
    private var work: Task<Void, Never>?

    override func didReceive(_ request: UNNotificationRequest,
                             withContentHandler contentHandler: @escaping (UNNotificationContent) -> Void) {
        guard let content = request.content.mutableCopy() as? UNMutableNotificationContent else {
            contentHandler(request.content)
            return
        }
        lock.lock()
        handler = contentHandler
        self.content = content
        lock.unlock()
        let group = request.content.threadIdentifier
        work = Task { [weak self] in
            let found = await Reader.read(group: group)
            self?.deliver(found)
        }
    }

    /// iOS is about to give up on us: show what we have.
    override func serviceExtensionTimeWillExpire() {
        work?.cancel()
        deliver([])
    }

    private func deliver(_ found: [Found]) {
        lock.lock()
        guard let handler, let content else { lock.unlock(); return }
        self.handler = nil
        lock.unlock()
        Wording.fill(content, with: found)
        handler(content)
    }
}

/// A request read and checked, with what the notification says of it.
struct Found {
    let user: String
    let host: String
    let machine: String
    let mode: PairingMode
}

enum Reader {
    /// The requests waiting on the machine whose push group is `group`
    /// (every active machine when none matches), checked, and added to
    /// the inbox.
    static func read(group: String) async -> [Found] {
        guard let identity = try? Keys.existingIdentity() else { return [] }
        let active = Keys.pairings.filter(\.isActive)
        let matched = active.filter { PushGroup.of(ch: $0.ch) == group }
        let names = HostNames.load()
        var found: [Found] = []
        var items: [InboxItem] = []
        for p in matched.isEmpty ? active : matched {
            if Task.isCancelled { break }
            guard let blob = p.mode == .sign ? Keys.sshKeyBlob : Keys.approveKeyBlob else { continue }
            let ctx = SignerContext(record: p, me: identity, keyBlob: blob)
            guard let entries = try? await ctx.relay.firstRequests(hedge: 2, timeout: 8).requests else { continue }
            let now = Date().timeIntervalSince1970
            for entry in entries {
                guard case .success(let view) = Signer.read(ctx, entry, now: now) else { continue }
                items.append(InboxItem(pairing: p.ch + p.signer, id: entry.id, exp: entry.exp, msg: entry.msg))
                let fp = view.destination.fingerprint
                let host = names[fp] ?? view.hints[fp].map { String(localized: "\($0) (nom non vérifié)") }
                    ?? String(localized: "hôte inconnu")
                found.append(Found(user: view.user ?? "?", host: host,
                                   machine: p.label.isEmpty ? String(localized: "machine sans nom") : p.label, mode: p.mode))
            }
        }
        Inbox.add(items)
        return found
    }
}

enum Wording {
    /// The body of the relay's push (relay.py, APNS_ALERT).
    private static let relayBody = "Une demande de signature attend"

    static func fill(_ content: UNMutableNotificationContent, with found: [Found]) {
        guard let first = found.first else {
            // The push's own text stays. The relay writes it in French:
            // the same words, in the device's language.
            if content.body == relayBody { content.body = String(localized: "Une demande de signature attend") }
            return
        }
        if found.count == 1 {
            content.title = "\(first.user)@\(first.host)"
            content.subtitle = String(localized: "Depuis \(first.machine)")
            content.body = first.mode == .approve
                ? String(localized: "Touchez pour valider la connexion avec Face ID.")
                : String(localized: "Touchez pour approuver la connexion avec Face ID.")
        } else {
            content.title = String(localized: "\(found.count) connexions en attente")
            content.subtitle = ""
            content.body = found.prefix(4).map { String(localized: "\($0.user)@\($0.host), depuis \($0.machine)") }
                .joined(separator: "\n")
        }
    }
}
