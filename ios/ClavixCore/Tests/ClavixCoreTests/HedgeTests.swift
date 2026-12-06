// The first read after the app comes back: a second try beside a silent one.

import Foundation
import XCTest
@testable import ClavixCore

final class HedgeTests: XCTestCase {
    func testFirstAnswerInTimeSendsNoSecondTry() async throws {
        let calls = Counter()
        let r = try await Hedge.race(after: 0.3) { 1 } second: { await calls.add(); return 2 }
        XCTAssertEqual(r.value, 1)
        XCTAssertFalse(r.bySecond)
        try await pause(0.5)
        let n = await calls.value
        XCTAssertEqual(n, 0)
    }

    func testSilentFirstTryIsOvertaken() async throws {
        let started = Date()
        let r = try await Hedge.race(after: 0.1) {
            try await pause(5); return 1
        } second: { 2 }
        XCTAssertEqual(r.value, 2)
        XCTAssertTrue(r.bySecond)
        // The silent try is cancelled, not waited for.
        XCTAssertLessThan(Date().timeIntervalSince(started), 2)
    }

    func testFailedFirstTryLeavesTheSecond() async throws {
        let r = try await Hedge.race(after: 0.1) { () async throws -> Int in
            throw RelayError(status: 0, message: "unreachable")
        } second: { 2 }
        XCTAssertEqual(r.value, 2)
        XCTAssertTrue(r.bySecond)
    }

    func testRefusalEndsBothTries() async throws {
        let started = Date()
        do {
            _ = try await Hedge.race(after: 0.1) { () async throws -> Int in
                throw RelayError(status: 401, message: "unauthorized")
            } second: { try await pause(5); return 2 }
            XCTFail("a refusal must be thrown")
        } catch let e as RelayError {
            XCTAssertEqual(e.status, 401)
        }
        XCTAssertLessThan(Date().timeIntervalSince(started), 2)
    }

    func testBothFailedThrowsTheLastError() async throws {
        do {
            _ = try await Hedge.race(after: 0.1) { () async throws -> Int in
                throw RelayError(status: 0, message: "first")
            } second: { () async throws -> Int in
                throw RelayError(status: 0, message: "second")
            }
            XCTFail("both failed")
        } catch let e as RelayError {
            XCTAssertEqual(e.message, "second")
        }
    }
}

private func pause(_ seconds: TimeInterval) async throws {
    try await Task.sleep(nanoseconds: UInt64(seconds * 1e9))
}

private actor Counter {
    var value = 0
    func add() { value += 1 }
}

final class PushGroupTests: XCTestCase {
    /// The same group as relay.py's apns_group("abc123").
    func testMatchesTheRelay() {
        XCTAssertEqual(PushGroup.of(ch: "abc123"), "74e297a37c8bb07c497c8ea78439246e")
    }
}

final class PacerTests: XCTestCase {
    /// Different URLs (different machines) do not wait for each other.
    func testDifferentURLsLeaveTogether() async {
        let pacer = Pacer()
        let started = Date()
        for i in 0..<10 { await pacer.slot("relay/api/ch/\(i)/requests") }
        XCTAssertLessThan(Date().timeIntervalSince(started), 0.2)
    }

    /// The same URL is still spaced out, for the proxy's per-URL limit.
    func testSameURLIsSpacedOut() async {
        let pacer = Pacer()
        let started = Date()
        for _ in 0..<3 { await pacer.slot("relay/api/ch/a/requests") }
        XCTAssertGreaterThanOrEqual(Date().timeIntervalSince(started), 2 * Pacer.gap - 0.05)
    }
}
