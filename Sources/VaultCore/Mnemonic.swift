import CommonCrypto
import CryptoKit
import Foundation

/// BIP39 24-word recovery phrase: the second way to unlock a vault. 256 random bits plus an 8-bit
/// SHA256 checksum become 24 words; the words (and an optional 25th "passphrase" word) derive the
/// wrapping key with PBKDF2-HMAC-SHA512, exactly as BIP39 derives a wallet seed.
public enum Mnemonic {
    public enum Mistake: Error, Equatable {
        case wrongWordCount(Int)
        case unknownWord(String)
        case badChecksum
        case derivationFailed
    }

    public static let wordCount = 24
    /// 256 bits of entropy, 8 bits of checksum, 11 bits per word.
    private static let bitCount = 32 * 8 + 8

    /// A new phrase: 24 words separated by single spaces.
    public static func generate() -> String {
        let entropy = SymmetricKey(size: .bits256).withUnsafeBytes { Data($0) }
        precondition(entropy.count == 32)
        let checksum = Data(SHA256.hash(data: entropy)).first ?? 0
        let stream = entropy.flatMap(bitString) + bitString(checksum).prefix(8)
        return stride(from: 0, to: bitCount, by: 11)
            .map { BIP39Wordlist.english[index(stream[$0..<$0 + 11])] }
            .joined(separator: " ")
    }

    /// Checks word count, word list and checksum; returns the normalised words in order.
    public static func validated(_ phrase: String) throws -> [String] {
        let words = phrase.precomposedStringWithCanonicalMapping.lowercased()
            .split(whereSeparator: \.isWhitespace).map(String.init)
        guard words.count == wordCount else { throw Mistake.wrongWordCount(words.count) }
        var stream: [Bool] = []
        stream.reserveCapacity(bitCount)
        for word in words {
            guard let position = BIP39Wordlist.index(of: word) else { throw Mistake.unknownWord(word) }
            stream.append(contentsOf: stride(from: 10, through: 0, by: -1).map { (position >> $0) & 1 == 1 })
        }
        let entropy = data(stream[0..<256])
        let expected = Data(SHA256.hash(data: entropy)).first ?? 0
        guard byte(stream[256..<264]) == expected else { throw Mistake.badChecksum }
        return words
    }

    /// The BIP39 seed: PBKDF2-HMAC-SHA512 over the phrase, 2048 rounds, 64 bytes.
    public static func seed(phrase words: [String], passphrase: String = "") throws -> Data {
        let password = words.joined(separator: " ")
        let salt = "mnemonic" + passphrase
        var output = [UInt8](repeating: 0, count: 64)
        let status = password.withCString { passwordPointer in
            salt.withCString { saltPointer in
                CCKeyDerivationPBKDF(CCPBKDFAlgorithm(kCCPBKDF2), passwordPointer, strlen(passwordPointer),
                                     UnsafeRawPointer(saltPointer).assumingMemoryBound(to: UInt8.self), strlen(saltPointer),
                                     CCPseudoRandomAlgorithm(kCCPRFHmacAlgSHA512), 2048, &output, output.count)
            }
        }
        guard status == kCCSuccess else { throw Mistake.derivationFailed }
        return Data(output)
    }

    // MARK: - Helpers

    /// The 8 bits of `value`, most significant first.
    private static func bitString(_ value: UInt8) -> [Bool] {
        stride(from: 7, through: 0, by: -1).map { (value >> $0) & 1 == 1 }
    }

    private static func index(_ bits: ArraySlice<Bool>) -> Int {
        bits.reduce(0) { $0 << 1 | ($1 ? 1 : 0) }
    }

    private static func byte(_ bits: ArraySlice<Bool>) -> UInt8 {
        bits.reduce(UInt8(0)) { $0 << 1 | ($1 ? 1 : 0) }
    }

    /// Packs whole bytes; a remainder of fewer than 8 bits is dropped.
    private static func data(_ bits: ArraySlice<Bool>) -> Data {
        Data(stride(from: bits.startIndex, to: bits.endIndex, by: 8).map { byte(bits[$0..<Swift.min($0 + 8, bits.endIndex)]) })
    }
}
