// Client of the relay's HTTP API, signer side, as in web/lib/relay.js.
// See PROTOCOL.md, "Relay API".

import CryptoKit
import Foundation

public struct RelayError: Error, CustomStringConvertible {
    /// HTTP status, or 0 when the relay was not reached or did not answer JSON.
    public let status: Int
    public let message: String
    /// The call outlived its bound: a connection that died, not a refusal.
    public var timedOut = false
    /// The `error` field of the relay's JSON answer, when it gave one
    /// (`machine_limit`, `subscription_required`, …).
    public var code: String? = nil
    /// Its `state` field (`expired`, `revoked` with `subscription_required`).
    public var state: String? = nil
    /// Its `limit` field (machines per subscription, with `machine_limit`).
    public var limit: Int? = nil
    /// Its `reason` field (why, with `invalid_transaction`).
    public var reason: String? = nil

    public var description: String { message }

    /// 4xx other than "slow down": our pairing is gone or the call is wrong.
    public var isFatal: Bool { status >= 400 && status < 500 && status != 429 }
}

/// One entry of the relay's request list.
public struct RequestEntry: Equatable, Sendable {
    public let id: String
    public let exp: Int
    public let msg: String

    public init(id: String, exp: Int, msg: String) {
        (self.id, self.exp, self.msg) = (id, exp, msg)
    }
}

/// Calls to one URL are spaced out: the reverse proxy in front of the
/// relay throttles a client per address and per exact URL (5 a second on
/// the hosted relay), and bans one that insists. Each URL has its own
/// spacing: calls to different machines (each its own channel, so its own
/// URLs) leave together. A single queue for every call made the last of
/// ten machines wait some 4 s for its first read.
actor Pacer {
    static let shared = Pacer()
    static let gap: TimeInterval = 0.35
    private var next: [String: Date] = [:]

    /// `key`: the URL without its query.
    func slot(_ key: String) async {
        // A call already given up (the app restarted its watch) takes no
        // slot: it would only delay the calls that replace it.
        if Task.isCancelled { return }
        let now = Date()
        if next.count > 256 { next = next.filter { $0.value > now } }
        let at = max(now, next[key] ?? .distantPast)
        next[key] = at.addingTimeInterval(Self.gap)
        let delay = at.timeIntervalSince(now)
        if delay > 0 { try? await Task.sleep(nanoseconds: UInt64(delay * 1e9)) }
    }
}

/// The connections to the relays. iOS suspends the app in the background,
/// and the connections it held die meanwhile without the app being told: a
/// call sent on one of them after coming back hangs until its timeout, or
/// fails at once. `renew()` drops them all, so the next call opens a fresh
/// connection.
public final class RelaySession: @unchecked Sendable {
    public static let shared = RelaySession()
    private let lock = NSLock()
    private var session = RelaySession.make()

    static func make() -> URLSession {
        let config = URLSessionConfiguration.ephemeral
        config.requestCachePolicy = .reloadIgnoringLocalAndRemoteCacheData
        return URLSession(configuration: config)
    }

    public var current: URLSession {
        lock.lock()
        defer { lock.unlock() }
        return session
    }

    /// Cancels the calls in flight and forgets every connection.
    public func renew() {
        lock.lock()
        defer { lock.unlock() }
        session.invalidateAndCancel()
        session = RelaySession.make()
    }
}

public struct RelayClient: Sendable {
    public let base: URL
    public let ch: String
    let token: String
    /// nil: the shared `RelaySession`, as it is when each call is made.
    let session: URLSession?

    public init(base: URL, ch: String, token: String, session: URLSession? = nil) {
        self.base = base
        self.ch = ch
        self.token = token
        self.session = session
    }

    func call(_ method: String, _ path: String, body: [String: Any]? = nil, timeout: TimeInterval = 30) async throws -> [String: Any]? {
        var url = base.absoluteString
        while url.hasSuffix("/") { url.removeLast() }
        guard let target = URL(string: "\(url)/api/ch/\(ch)/\(path)") else {
            throw RelayError(status: 0, message: "bad relay address")
        }
        await Pacer.shared.slot((target.host ?? "") + target.path)
        var req = URLRequest(url: target, cachePolicy: .reloadIgnoringLocalAndRemoteCacheData, timeoutInterval: timeout)
        req.httpMethod = method
        req.setValue("Bearer \(token)", forHTTPHeaderField: "Authorization")
        if let body {
            req.setValue("application/json", forHTTPHeaderField: "Content-Type")
            req.httpBody = try JSONSerialization.data(withJSONObject: body)
        }
        let (data, response): (Data, URLResponse)
        do {
            (data, response) = try await (session ?? RelaySession.shared.current).data(for: req)
        } catch {
            throw RelayError(status: 0, message: "relay unreachable (\(error.localizedDescription))",
                             timedOut: (error as? URLError)?.code == .timedOut)
        }
        let status = (response as? HTTPURLResponse)?.statusCode ?? 0
        if status == 204 { return nil }
        // A proxy in front may answer with its own HTML error page.
        guard (200..<300).contains(status) else {
            let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any]
            let code = obj?["error"] as? String
            throw RelayError(status: status, message: "relay answered HTTP \(status)" + (code.map { " (\($0))" } ?? ""),
                             code: code, state: obj?["state"] as? String, limit: Self.integer(obj?["limit"]),
                             reason: obj?["reason"] as? String)
        }
        guard let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else {
            throw RelayError(status: status, message: "relay answer is not JSON")
        }
        return obj
    }

    private func state(_ obj: [String: Any]?) -> String { obj?["state"] as? String ?? "" }

    /// A JSON number, not a boolean (both are NSNumber).
    static func integer(_ value: Any?) -> Int? {
        guard let n = value as? NSNumber, CFGetTypeID(n) != CFBooleanGetTypeID() else { return nil }
        return n.intValue
    }

    // ---- pairing (the token is the one derived from the pairing secret) ----

    public func hello() async throws -> String {
        guard let hello = try await call("GET", "pair")?["hello"] as? String else {
            throw RelayError(status: 0, message: "no pairing waits on this code")
        }
        return hello
    }

    public func pair(signer: String, signerAuth: String, msg: String) async throws -> String {
        state(try await call("POST", "pair", body: ["signer": signer, "signer_auth": signerAuth, "msg": msg]))
    }

    /// The agent's nonce, once it has read our answer (the token is the
    /// signer's own, just enrolled). With `wait`, a long-poll; nil: not yet.
    public func reveal(wait: Int = 0) async throws -> Data? {
        let query = wait > 0 ? "?wait=\(wait)" : ""
        guard let text = try await call("GET", "pair/reveal\(query)", timeout: TimeInterval(wait + 10))?["nonce"] as? String else {
            return nil
        }
        return try Data(b64u: text)
    }

    // ---- normal operation (the token is the signer's own) ----

    /// Register this device's push token. `sandbox` for a development build.
    public func subscribeAPNs(deviceToken: Data, sandbox: Bool) async throws -> String {
        state(try await call("POST", "subscription", body: ["apns": deviceToken.hex, "sandbox": sandbox]))
    }

    /// Pending requests. With `wait`, the relay holds the call until the
    /// pending set differs from `known` (ids we already hold).
    public func requests(wait: Int = 0, known: [String] = [], timeout: TimeInterval? = nil) async throws -> [RequestEntry] {
        let query = wait > 0 ? "?wait=\(wait)&known=\(known.joined(separator: ","))" : ""
        // A connection that died while the phone slept must not hang: the
        // call is bounded a little past its wait.
        let list = try await call("GET", "requests\(query)", timeout: timeout ?? TimeInterval(wait + 10))?["requests"] as? [Any] ?? []
        return list.compactMap { item in
            guard let e = item as? [String: Any], let id = e["id"] as? String, let msg = e["msg"] as? String,
                  let exp = e["exp"] as? NSNumber, CFGetTypeID(exp) != CFBooleanGetTypeID() else { return nil }
            return RequestEntry(id: id, exp: exp.intValue, msg: msg)
        }
    }

    /// Pending requests, read at once when the app comes to the front. A
    /// connection opened just then sometimes stays silent for seconds (the
    /// phone's network still waking up): rather than wait for it, a second
    /// read on a connection of its own leaves after `hedge` seconds, and
    /// the first answer wins. Each read is bounded by `timeout`.
    /// `bySecond`: the second read answered first.
    public func firstRequests(hedge: TimeInterval = 1.5, timeout: TimeInterval = 4) async throws
        -> (requests: [RequestEntry], bySecond: Bool) {
        let (base, ch, token) = (self.base, self.ch, self.token)
        let read = try await Hedge.race(after: hedge) {
            try await self.requests(timeout: timeout)
        } second: {
            let own = RelaySession.make()
            defer { own.invalidateAndCancel() }
            return try await RelayClient(base: base, ch: ch, token: token, session: own).requests(timeout: timeout)
        }
        return (read.value, read.bySecond)
    }

    public func respond(id: String, msg: String) async throws -> String {
        state(try await call("POST", "responses/\(id)", body: ["msg": msg]))
    }

    /// Hand the hosted relay the App Store's signed transaction of this
    /// device's subscription (`Transaction.jwsRepresentation`). A relay
    /// that does not check subscriptions answers `required: false` without
    /// reading it. Refusals are `RelayError`s: `402` code
    /// `subscription_required` (state `expired` or `revoked`), `403` code
    /// `machine_limit` (with `limit`) or `invalid_transaction` (with
    /// `reason`), `401`, `400`.
    public func postEntitlement(signer: String, jws: String) async throws -> EntitlementGrant {
        let obj = try await call("POST", "dev/\(signer)/entitlement", body: ["jws": jws])
        // Unix seconds, or null when the relay does not check.
        let expires = Self.integer(obj?["expires"]).map { Date(timeIntervalSince1970: TimeInterval($0)) }
        var required = true
        if let b = obj?["required"] as? NSNumber, CFGetTypeID(b) == CFBooleanGetTypeID() { required = b.boolValue }
        return EntitlementGrant(expires: expires, required: required)
    }

    /// Delete this device's pairing on the relay. True when this call did
    /// it, false when the relay no longer knew it (already revoked).
    public func revoke() async throws -> Bool {
        do {
            return state(try await call("POST", "revoke", body: [:])) == "revoked"
        } catch let e as RelayError where e.status == 401 {
            return false
        }
    }
}

/// Two tries at the same call: the second leaves `delay` seconds after the
/// first unless the first answered by then. The first answer wins and the
/// other try is cancelled. A failed try waits for the other one, except a
/// refusal (`RelayError.isFatal`), which ends both at once; when both
/// fail, the last error is thrown.
public enum Hedge {
    public static func race<T: Sendable>(
        after delay: TimeInterval,
        first: @escaping @Sendable () async throws -> T,
        second: @escaping @Sendable () async throws -> T
    ) async throws -> (value: T, bySecond: Bool) {
        @Sendable func attempt(_ op: @Sendable () async throws -> T) async -> Result<T, Error> {
            do { return .success(try await op()) } catch { return .failure(error) }
        }
        return try await withThrowingTaskGroup(of: (Result<T, Error>, Bool).self) { group in
            group.addTask { (await attempt(first), false) }
            group.addTask {
                try await Task.sleep(nanoseconds: UInt64(max(0, delay) * 1e9))
                return (await attempt(second), true)
            }
            var last: Error = CancellationError()
            while let (result, bySecond) = try await group.next() {
                switch result {
                case .success(let value):
                    group.cancelAll()
                    return (value, bySecond)
                case .failure(let error):
                    last = error
                    if (error as? RelayError)?.isFatal == true || Task.isCancelled {
                        group.cancelAll()
                        throw error
                    }
                }
            }
            throw last
        }
    }
}

/// The notification group of a channel, as the relay sends it in
/// `apns-collapse-id` and `thread-id` (relay.py, `apns_group`): it tells
/// the notification extension which machine woke the phone, without the
/// push naming the channel.
public enum PushGroup {
    public static func of(ch: String) -> String {
        let digest = SHA256.hash(data: Data("clavix-approve/apns-group\u{0}".utf8) + Data(ch.utf8))
        return String(digest.map { String(format: "%02x", $0) }.joined().prefix(32))
    }
}
