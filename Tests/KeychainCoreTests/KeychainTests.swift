import Core
import Testing
import Foundation
@testable import KeychainCore

struct KeychainTests {
    let service = "com.sshailer.tests", account = "t-\(UUID().uuidString)"

    @Test func roundTripOverwriteAndDelete() throws {
        defer { try? Keychain.delete(service: service, account: account) }
        #expect(try Keychain.get(service: service, account: account) == nil)

        _ = try Keychain.set(Secret("one"), service: service, account: account)
        #expect(try Keychain.get(service: service, account: account) == Secret("one"))
        #expect(Keychain.exists(service: service, account: account))

        _ = try Keychain.set(Secret("two"), service: service, account: account)
        #expect(try Keychain.get(service: service, account: account) == Secret("two"))

        try Keychain.delete(service: service, account: account)
        #expect(try Keychain.get(service: service, account: account) == nil)
    }

    @Test func userPresenceFallsBackWithoutAnAppleIdentity() throws {
        defer { try? Keychain.delete(service: service, account: account) }
        // Either path is a valid outcome; both must store a readable-for-this-process secret or
        // report the login-keychain fallback.
        let protection = try Keychain.set(Secret("x"), service: service, account: account, requireUserPresence: true)
        if protection == .loginKeychain {
            #expect(try Keychain.get(service: service, account: account) == Secret("x"))
        }
    }
}
