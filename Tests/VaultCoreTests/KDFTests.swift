import Testing
import Foundation
@testable import VaultCore

@Suite struct KDFTests {
    /// A KDF that is off by one byte makes every vault unreadable by any other implementation.
    @Test func rfc9106Vector() async {
        #expect(await VaultKDF.rfc9106VectorMatches())
    }

    @Test func deriveIsDeterministicAndSaltDependent() async throws {
        let password = Data("password".utf8)
        let a = try await VaultKDF.derive(password: password, salt: Data(repeating: 1, count: 16), parameters: .fast)
        let b = try await VaultKDF.derive(password: password, salt: Data(repeating: 1, count: 16), parameters: .fast)
        let c = try await VaultKDF.derive(password: password, salt: Data(repeating: 2, count: 16), parameters: .fast)
        #expect(a.count == 32)
        #expect(a == b)
        #expect(a != c)
    }

    @Test func parametersRoundTripThroughCodable() throws {
        let data = try PropertyListEncoder().encode(KDFParameters.balanced)
        #expect(try PropertyListDecoder().decode(KDFParameters.self, from: data) == .balanced)
    }
}
