// The subscription to the hosted relay, as far as it can be decided
// without StoreKit: which purchase is in force, what the app shows of it,
// which pairings must receive its proof, and what the relay's answer to
// that proof means. The app maps StoreKit's transactions to `SubscriptionPurchase`
// and keeps every StoreKit call to itself.
//
// Only the hosted relay (`RelayAddress.official`) asks for a
// subscription. A machine paired through any other relay never needs one,
// and the app never mentions it for them.

import Foundation

public enum RelaySubscription {
    public static let monthly = "org.clavix.approve.personal.monthly"
    public static let yearly = "org.clavix.approve.personal.yearly"
    /// The pro plans: the same service, for more machines.
    public static let proMonthly = "org.clavix.approve.pro.monthly"
    public static let proYearly = "org.clavix.approve.pro.yearly"
    /// Every plan, in one subscription group, the pro plans ranked above
    /// the personal ones.
    public static let productIDs = [monthly, yearly, proMonthly, proYearly]
    /// Machines a personal subscription covers on the hosted relay, until
    /// the relay says otherwise: it enforces it and answers
    /// `403 {"error":"machine_limit","limit":10}` past it.
    public static let machineLimit = 10
    /// Machines a pro subscription covers.
    public static let proMachineLimit = 50

    public static func isPro(_ productID: String) -> Bool {
        productID == proMonthly || productID == proYearly
    }

    /// Machines the plan `productID` covers (nil: no subscription, hence
    /// what the personal plan would cover).
    public static func machines(for productID: String?) -> Int {
        productID.map(isPro) == true ? proMachineLimit : machineLimit
    }

    /// Whether this pairing goes through the hosted relay, hence needs the
    /// subscription.
    public static func needed(by record: PairingRecord) -> Bool {
        RelayAddress.isOfficial(record.relay)
    }

    /// The pairings that count against the machine limit: confirmed, on
    /// the hosted relay, and not known to be on a relay that answered
    /// `required: false` (`notRequired` holds `EntitlementSync.key`s).
    public static func covered(_ pairings: [PairingRecord], notRequired: Set<String> = []) -> [PairingRecord] {
        pairings.filter { $0.isActive && needed(by: $0) && !notRequired.contains(EntitlementSync.key($0)) }
    }

    /// Whether the main screen should say a subscription is required: the
    /// status is known, nothing is in force, and a machine is paired on the
    /// hosted relay whose relay did not say it checks no subscription.
    /// `status` is nil until StoreKit has answered.
    public static func shouldPrompt(status: SubscriptionStatus?, pairings: [PairingRecord],
                                    notRequired: Set<String> = []) -> Bool {
        guard let status, !status.isActive else { return false }
        return pairings.contains { needed(by: $0) && !notRequired.contains(EntitlementSync.key($0)) }
    }

    /// The purchase whose proof the relay must hold: among the
    /// subscriptions in force, a pro plan before a personal one (right
    /// after an upgrade both may be listed), then the one that runs
    /// longest; or nil.
    public static func current(_ purchases: [SubscriptionPurchase], now: Date) -> SubscriptionPurchase? {
        func rank(_ p: SubscriptionPurchase) -> (Int, Date, UInt64) {
            (isPro(p.productID) ? 1 : 0, p.expires ?? .distantPast, p.transactionID)
        }
        return purchases
            .filter { productIDs.contains($0.productID) && $0.inForce(now: now) }
            .max { rank($0) < rank($1) }
    }

    /// What the app shows. `purchases` holds StoreKit's current
    /// entitlements and the latest transaction of each plan, verified.
    public static func status(_ purchases: [SubscriptionPurchase], now: Date) -> SubscriptionStatus {
        let ours = purchases.filter { productIDs.contains($0.productID) }
        if let p = current(ours, now: now) {
            // In the billing grace period StoreKit still lists the
            // subscription though its period is over: in force, no end shown.
            let until = p.expires.flatMap { $0 > now ? $0 : nil }
            return p.isTrial ? .trial(until: until) : .active(until: until)
        }
        guard !ours.isEmpty else { return .never }
        let ended = ours.compactMap { $0.revoked ?? $0.expires }.max()
        return .expired(since: ended)
    }
}

/// A verified App Store transaction of one of the plans, as the app reads
/// it from StoreKit.
public struct SubscriptionPurchase: Equatable, Sendable {
    public let productID: String
    public let transactionID: UInt64
    public let expires: Date?
    public let revoked: Date?
    /// Bought through the introductory offer: the free trial.
    public let isTrial: Bool
    /// Listed by StoreKit's current entitlements, rather than only as the
    /// latest transaction of its plan.
    public let entitled: Bool
    /// The App Store's signed transaction, as the relay checks it.
    public let jws: String

    public init(productID: String, transactionID: UInt64, expires: Date?, revoked: Date?,
                isTrial: Bool, entitled: Bool, jws: String) {
        (self.productID, self.transactionID, self.expires, self.revoked) = (productID, transactionID, expires, revoked)
        (self.isTrial, self.entitled, self.jws) = (isTrial, entitled, jws)
    }

    /// StoreKit's word, unless the transaction was revoked since: a
    /// refund, or Family Sharing withdrawn.
    public func inForce(now: Date) -> Bool {
        entitled && (revoked.map { $0 > now } ?? true)
    }
}

public enum SubscriptionStatus: Equatable, Sendable {
    /// Never subscribed on this Apple ID.
    case never
    /// The free trial, up to that date (nil: in force, end unknown).
    case trial(until: Date?)
    /// Paid, renewed up to that date (nil: in force, end unknown).
    case active(until: Date?)
    /// Subscribed before, no longer.
    case expired(since: Date?)

    public var isActive: Bool {
        switch self {
        case .trial, .active: return true
        case .never, .expired: return false
        }
    }
}

/// The relay's `200` to `POST …/dev/{dev}/entitlement`.
public struct EntitlementGrant: Equatable, Sendable {
    /// Up to when the relay serves this device (from Unix seconds); nil
    /// when it does not check subscriptions.
    public let expires: Date?
    /// False: this relay checks no subscription, the machine never needs one.
    public let required: Bool

    public init(expires: Date?, required: Bool) {
        (self.expires, self.required) = (expires, required)
    }
}

/// The relay's answer to `POST …/dev/{dev}/entitlement`.
public enum EntitlementOutcome: Equatable, Sendable {
    /// Recorded; the relay serves this device up to `expires`.
    case accepted(expires: Date?)
    /// `required: false`: this relay checks no subscription.
    case notRequired
    /// `402 subscription_required`: a genuine transaction, expired or revoked.
    case ended(revoked: Bool)
    /// `403 machine_limit`: this subscription already covers `limit`
    /// machines (nil: the relay did not say).
    case machineLimit(limit: Int?)
    /// `403 invalid_transaction`: the relay could not verify the proof, or
    /// will not take it (`reason`). A transaction signed by Xcode's
    /// StoreKit testing gets this, as does the empty probe
    /// (`EntitlementSync.pending`); so does a genuine one the relay is not
    /// configured for (a plan it does not know yet, a Sandbox purchase),
    /// which is why a real proof is sent again later (`EntitlementSync.isDue`).
    case invalidTransaction(reason: String?)
    /// Refused for good with this proof (400, 401, or a relay that does
    /// not know the call): not sent again before the proof changes.
    case refused(status: Int)
    /// Not reached, throttled, or a server error: sent again later.
    case failed

    public init(_ result: Result<EntitlementGrant, Error>) {
        switch result {
        case .success(let grant):
            self = grant.required ? .accepted(expires: grant.expires) : .notRequired
        case .failure(let error):
            guard let e = error as? RelayError, e.isFatal else { self = .failed; return }
            switch (e.status, e.code) {
            case (402, "subscription_required"): self = .ended(revoked: e.state == "revoked")
            case (403, "machine_limit"): self = .machineLimit(limit: e.limit)
            case (403, "invalid_transaction"): self = .invalidTransaction(reason: e.reason)
            default: self = .refused(status: e.status)
            }
        }
    }

    /// Whether the relay answered at all: everything but a failure. Which
    /// answers are sent again, and when, is `EntitlementSync.isDue`.
    public var isSettled: Bool { self != .failed }

    /// `invalid_transaction`, whatever the reason.
    public var isInvalidTransaction: Bool {
        if case .invalidTransaction = self { return true }
        return false
    }

    /// Whether the answer says the relay checks subscriptions (nil: it
    /// says nothing about it).
    public var requiresSubscription: Bool? {
        switch self {
        case .accepted, .ended, .machineLimit, .invalidTransaction: return true
        case .notRequired: return false
        case .refused, .failed: return nil
        }
    }
}

/// The last answer one pairing got, and for which transaction (nil: the
/// probe sent without a subscription, see `EntitlementSync.pending`).
public struct EntitlementDelivery: Equatable, Sendable {
    public let transactionID: UInt64?
    public let outcome: EntitlementOutcome
    /// When the relay gave that answer.
    public let at: Date
    /// How many times in a row it refused this proof as invalid: what
    /// spaces the next attempts out (`EntitlementSync.retryDelay`).
    public let refusals: Int

    public init(transactionID: UInt64?, outcome: EntitlementOutcome, at: Date = Date(), refusals: Int = 0) {
        (self.transactionID, self.outcome, self.at, self.refusals) = (transactionID, outcome, at, refusals)
    }
}

public enum EntitlementSync {
    /// The key of a pairing in `delivered`.
    public static func key(_ record: PairingRecord) -> String { record.ch + record.signer }

    /// The proof sent without a subscription.
    public static let probe = ""

    /// How long an `invalid_transaction` answer to a real proof stands
    /// before the proof is sent again: a minute after the first refusal,
    /// twice as long after each one that follows, an hour at most.
    public static func retryDelay(refusals: Int) -> TimeInterval {
        min(60 * pow(2, Double(min(max(refusals, 1), 12) - 1)), 3600)
    }

    /// Whether the proof `last` answered must be sent again, the
    /// transaction being the same. A failure always is. So is a real
    /// proof refused as invalid, once `retryDelay` has passed: the
    /// refusal can come from the relay's configuration (a plan it did not
    /// know yet) and go away without the proof changing, and until then
    /// the machine is not served. Every other answer is final until the
    /// subscription changes. The probe's `invalid_transaction` is the
    /// expected answer of a relay that checks: never sent again.
    public static func isDue(_ last: EntitlementDelivery, now: Date) -> Bool {
        switch last.outcome {
        case .failed:
            return true
        case .invalidTransaction where last.transactionID != nil:
            return now.timeIntervalSince(last.at) >= retryDelay(refusals: last.refusals)
        default:
            return false
        }
    }

    /// What to remember of the answer `outcome` to the proof of
    /// `transactionID`, after `previous`: the refusals as invalid of one
    /// proof are counted, so that they space out.
    public static func delivery(after previous: EntitlementDelivery?, transactionID: UInt64?,
                                outcome: EntitlementOutcome, now: Date) -> EntitlementDelivery {
        var refusals = 0
        if outcome.isInvalidTransaction {
            let repeated = previous.map { $0.transactionID == transactionID && $0.outcome.isInvalidTransaction } ?? false
            refusals = (repeated ? previous?.refusals ?? 0 : 0) + 1
        }
        return EntitlementDelivery(transactionID: transactionID, outcome: outcome, at: now, refusals: refusals)
    }

    /// The pairings to post to: confirmed, on the hosted relay, and without
    /// a final answer for `current` (`isDue`). A failed attempt is due
    /// again, as is, after a while, a proof refused as invalid; a new
    /// transaction (a renewal, another plan) is due everywhere.
    ///
    /// Without a subscription, a pairing never asked is due once, with the
    /// empty `probe`: a relay that checks no subscription answers
    /// `required: false` without reading the proof, and the app then never
    /// asks for one for that machine; a relay that checks answers
    /// `invalid_transaction`. A pairing that answered for an earlier
    /// subscription is not asked again before a new one.
    public static func pending(_ pairings: [PairingRecord], current: SubscriptionPurchase?,
                               delivered: [String: EntitlementDelivery], now: Date = Date()) -> [PairingRecord] {
        RelaySubscription.covered(pairings).filter { p in
            guard let last = delivered[key(p)] else { return true }
            if last.transactionID != current?.transactionID { return current != nil }
            return isDue(last, now: now)
        }
    }
}
