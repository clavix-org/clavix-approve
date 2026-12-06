// What the notification extension hands the app, in keychain items both
// can read (see Keys.swift):
// - the inbox: the requests the extension read from the relay when the
//   push came, so that the app shows them the moment it opens, before its
//   own read of the relay answers. They stay encrypted as the relay gave
//   them: the app checks each one again before showing it.
// - the host names: the names the user gave to servers, kept by the app
//   in its own file, copied here for the extension's text.

import ClavixCore
import Foundation

struct InboxItem: Codable, Equatable {
    /// `PairingRecord.id` of the machine that sent it.
    let pairing: String
    let id: String
    let exp: Int
    let msg: String

    var entry: RequestEntry { RequestEntry(id: id, exp: exp, msg: msg) }
}

enum Inbox {
    private static let account = "inbox"
    /// The relay keeps at most 8 live requests per channel: room for a few machines.
    static let limit = 32

    /// Adds requests read by the extension; expired ones are dropped.
    static func add(_ items: [InboxItem], now: Double = Date().timeIntervalSince1970) {
        guard !items.isEmpty else { return }
        var all = read().filter { Double($0.exp) > now }
        for item in items where !all.contains(where: { $0.pairing == item.pairing && $0.id == item.id }) {
            all.append(item)
        }
        guard let data = try? JSONEncoder().encode(Array(all.suffix(limit))) else { return }
        try? Keychain.write(account, data)
    }

    /// Everything waiting and not expired; the inbox is emptied.
    static func take(now: Double = Date().timeIntervalSince1970) -> [InboxItem] {
        let all = read()
        if !all.isEmpty { Keychain.delete(account) }
        return all.filter { Double($0.exp) > now }
    }

    private static func read() -> [InboxItem] {
        Keychain.read(account).flatMap { try? JSONDecoder().decode([InboxItem].self, from: $0) } ?? []
    }
}

enum HostNames {
    private static let account = "host-names"

    /// Host key fingerprint → name chosen on this device.
    static func load() -> [String: String] {
        Keychain.read(account).flatMap { try? JSONDecoder().decode([String: String].self, from: $0) } ?? [:]
    }

    static func save(_ names: [String: String]) {
        guard names != load(), let data = try? JSONEncoder().encode(names) else { return }
        try? Keychain.write(account, data)
    }
}
