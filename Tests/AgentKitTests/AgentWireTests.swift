import CryptoKit
import Foundation
import Core
import Testing
@testable import AgentKit

@Suite struct AgentWireTests {
    /// Vectors from RFC 4251 §5; a wrong mpint makes every signature the agent produces unverifiable.
    @Test func mpintVectors() {
        func mpint(_ hex: String) -> String {
            var data = Data()
            data.appendSSHMPInt(Data(hex: hex))
            return data.hex
        }
        #expect(mpint("") == "00000000")
        #expect(mpint("01") == "0000000101")
        #expect(mpint("ff") == "0000000200ff")  // a set high bit needs a leading zero
        #expect(mpint("0080") == "000000020080")
        #expect(mpint("0000000000000000000000000000" + "01") == "0000000101")
    }

    /// Signs through the software key and verifies with CryptoKit's public half: the same check a server runs.
    @Test(arguments: [Data(), Data("agent self-check".utf8), Data(repeating: 0xff, count: 300)])
    func signatureVerifies(payload: Data) throws {
        let identity = try P256Identity.inMemory(comment: "test")
        let blob = identity.publicKeyBlob
        #expect(blob.sshAlgorithmName == "ecdsa-sha2-nistp256")
        var answer = SSHWireReader(try identity.signature(for: payload, flags: 0))
        #expect(try answer.string() == Data("ecdsa-sha2-nistp256".utf8))
        var fields = SSHWireReader(try answer.string())
        let signature = try P256.Signing.ECDSASignature(rawRepresentation: fixed32(try fields.string()) + fixed32(try fields.string()))
        let publicKey = try P256.Signing.PublicKey(x963Representation: blob.suffix(65))
        #expect(publicKey.isValidSignature(signature, for: SHA256.hash(data: payload)))
    }

    /// mpint drops leading zeros and may add one; CryptoKit wants the fixed 32-byte half.
    private func fixed32(_ integer: Data) -> Data {
        let bytes = Data(integer.drop { $0 == 0 })
        return Data(repeating: 0, count: 32 - bytes.count) + bytes
    }
}

extension Data {
    init(hex: String) {
        self.init()
        var index = hex.startIndex
        while index < hex.endIndex {
            let next = hex.index(index, offsetBy: 2)
            append(UInt8(hex[index..<next], radix: 16)!)
            index = next
        }
    }

    var hex: String { map { String(format: "%02x", $0) }.joined() }
}
