import Core
import CryptoKit
import Foundation
import OpenSSL
import SwiftArgon2

// Key work that needs no network: inspect keys, generate them, and import PuTTY `.ppk` files by
// converting them to PKCS#8 PEM, which libssh2 reads directly.

public enum KeyOpsError: Error, CustomStringConvertible, Equatable {
    case unsupported(String)
    case malformed(String)
    case badPassphrase
    case crypto(String)
    case fileExists(String)

    public var description: String {
        switch self {
        case .unsupported(let what): return "unsupported key: \(what)"
        case .malformed(let what): return "malformed key: \(what)"
        case .badPassphrase: return "wrong passphrase"
        case .crypto(let detail): return "crypto error: \(detail)"
        case .fileExists(let path): return "already exists: \(path)"
        }
    }
}

public struct KeyInfo: Sendable, Equatable {
    public enum Kind: String, Sendable {
        case rsa, ed25519, ecdsa256, ecdsa384, ecdsa521
    }

    public var kind: Kind
    /// RSA modulus bits, the curve size, or 256 for Ed25519.
    public var bits: Int
    /// OpenSSH fingerprint, `SHA256:` plus unpadded base64.
    public var fingerprint: String
    public var comment: String
    public var isEncrypted: Bool
    /// `<algorithm> <base64 blob> <comment>`, the authorized_keys line.
    public var publicKeyLine: String

    public var summary: String { "\(kind.rawValue) \(bits)-bit \(fingerprint)" }
}

public enum KeyGeneration: String, CaseIterable, Sendable {
    case ed25519
    case rsa4096
    case ecdsa256

    public var label: String {
        switch self {
        case .ed25519: return "Ed25519"
        case .rsa4096: return "RSA 4096"
        case .ecdsa256: return "ECDSA P-256"
        }
    }

    public var defaultFileName: String {
        switch self {
        case .ed25519: return "id_ed25519"
        case .rsa4096: return "id_rsa"
        case .ecdsa256: return "id_ecdsa"
        }
    }
}

public enum SSHKey {
    // MARK: - Inspect

    /// Reads any supported key text: PEM or OpenSSH private key, PuTTY `.ppk`, or a public key line.
    /// `passphrase` is only needed to prove an encrypted key opens; nothing is returned from it.
    public static func inspect(_ data: Data, passphrase: Secret = .empty) throws -> KeyInfo {
        let text = String(decoding: data, as: UTF8.self)
        if text.hasPrefix("PuTTY-User-Key-File-") {
            let file = try PPKFile(text)
            return try KeyInfo(blob: file.publicBlob, comment: file.comment, isEncrypted: file.isEncrypted)
        }
        if text.contains("PRIVATE KEY-----") {
            let encrypted = text.contains("ENCRYPTED PRIVATE KEY") || text.contains("DEK-Info:")
            let key = try loadPrivateKey(data, passphrase: passphrase)
            defer { EVP_PKEY_free(key) }
            return try KeyInfo(blob: publicBlob(key), comment: "", isEncrypted: encrypted)
        }
        if let line = text.split(whereSeparator: \.isNewline).first(where: { !$0.isEmpty && !$0.hasPrefix("#") }) {
            let fields = line.split(separator: " ", omittingEmptySubsequences: true)
            if fields.count >= 2, fields[0].hasPrefix("ssh-") || fields[0].hasPrefix("ecdsa-"),
               let blob = Data(base64Encoded: String(fields[1])) {
                let comment = fields.count > 2 ? fields[2...].joined(separator: " ") : ""
                return try KeyInfo(blob: blob, comment: comment, isEncrypted: false)
            }
        }
        throw KeyOpsError.unsupported("not a PEM, OpenSSH, PuTTY or public key file")
    }

    // MARK: - Generate

    public static func generate(_ kind: KeyGeneration, comment: String, passphrase: Secret?) throws -> (privateKeyPEM: Data, publicKeyLine: String) {
        ERR_clear_error()
        let names = ["ed25519": "ED25519", "rsa4096": "RSA", "ecdsa256": "EC"]
        guard let ctx = EVP_PKEY_CTX_new_from_name(nil, names[kind.rawValue], nil) else { throw cryptoError() }
        defer { EVP_PKEY_CTX_free(ctx) }
        guard EVP_PKEY_keygen_init(ctx) > 0 else { throw cryptoError() }
        switch kind {
        case .rsa4096: guard EVP_PKEY_CTX_set_rsa_keygen_bits(ctx, 4096) > 0 else { throw cryptoError() }
        case .ecdsa256: guard EVP_PKEY_CTX_set_group_name(ctx, "P-256") > 0 else { throw cryptoError() }
        case .ed25519: break
        }
        var key: OpaquePointer?
        guard EVP_PKEY_generate(ctx, &key) > 0, let key else { throw cryptoError() }
        defer { EVP_PKEY_free(key) }
        let pem = try writePEM(key, passphrase: passphrase)
        let info = try KeyInfo(blob: publicBlob(key), comment: comment, isEncrypted: passphrase != nil)
        return (pem, info.publicKeyLine)
    }

    // MARK: - PuTTY .ppk import

    /// Converts a PuTTY key file (versions 2 and 3; RSA, ECDSA, Ed25519) into PKCS#8 PEM. An
    /// encrypted key is re-encrypted with the same passphrase, so the caller need not keep it.
    public static func convertPPK(_ ppk: Data, passphrase: Secret) async throws -> Data {
        let file = try PPKFile(String(decoding: ppk, as: UTF8.self))
        guard file.version == 2 || file.version == 3 else {
            throw KeyOpsError.unsupported("PuTTY key format version \(file.version)")
        }
        guard file.encryption == "none" || file.encryption == "aes256-cbc" else {
            throw KeyOpsError.unsupported("encryption \(file.encryption)")
        }
        let plaintext = file.version == 3 ? try await decryptV3(file, passphrase: passphrase)
                                          : try decryptV2(file, passphrase: passphrase)
        let key = try rebuildKey(algorithm: file.algorithm, privateBlob: plaintext, publicBlob: file.publicBlob)
        defer { EVP_PKEY_free(key) }
        return try writePEM(key, passphrase: file.isEncrypted ? passphrase : nil)
    }

    // MARK: - Files

    /// A private key file on disk.
    public struct FileKey: Identifiable, Sendable {
        public let url: URL
        public let info: KeyInfo
        public var id: URL { url }
        /// A PuTTY file: libssh2 cannot read it, convert it first.
        public var isPPK: Bool { url.pathExtension.lowercased() == "ppk" }
    }

    /// A PEM / OpenSSH private key or a PuTTY key file (a public key line is not).
    public static func isPrivateKey(_ data: Data) -> Bool {
        let head = String(decoding: data.prefix(64), as: UTF8.self)
        return head.contains("PRIVATE KEY-----") || head.hasPrefix("PuTTY-User-Key-File-")
    }

    /// Every private key directly inside `directory` (no recursion). An encrypted key is described by
    /// its `.pub` sibling, since its own public half needs the passphrase.
    /// shortcut: an encrypted key without a `.pub` sibling is not listed, upgrade when a key list without
    /// public halves is needed.
    public static func keys(in directory: URL) -> [FileKey] {
        let items = (try? FileManager.default.contentsOfDirectory(at: directory, includingPropertiesForKeys: [.isRegularFileKey])) ?? []
        return items.compactMap { url -> FileKey? in
            let isRegular = (try? url.resourceValues(forKeys: [.isRegularFileKey]))?.isRegularFile == true
            guard isRegular, let data = try? Data(contentsOf: url), isPrivateKey(data) else { return nil }
            do {
                return FileKey(url: url, info: try inspect(data))
            } catch KeyOpsError.badPassphrase {
                guard var info = (try? Data(contentsOf: URL(fileURLWithPath: url.path + ".pub"))).flatMap({ try? inspect($0) }) else { return nil }
                info.isEncrypted = true
                return FileKey(url: url, info: info)
            } catch {
                return nil
            }
        }
    }

    /// Writes a private key (0600) and its `.pub` next to it. Never replaces an existing private key.
    public static func write(privateKey pem: Data, publicKeyLine: String, to url: URL) throws {
        try FileManager.default.createDirectory(at: url.deletingLastPathComponent(), withIntermediateDirectories: true,
                                                attributes: [.posixPermissions: 0o700])
        let fd = open(url.path, O_WRONLY | O_CREAT | O_EXCL, 0o600)
        guard fd >= 0 else {
            if errno == EEXIST { throw KeyOpsError.fileExists(url.path) }
            throw KeyOpsError.crypto("writing \(url.lastPathComponent): \(String(cString: strerror(errno)))")
        }
        defer { close(fd) }
        try pem.withUnsafeBytes { buffer in
            var offset = 0
            while offset < buffer.count {
                let written = Darwin.write(fd, buffer.baseAddress!.advanced(by: offset), buffer.count - offset)
                guard written > 0 else { throw KeyOpsError.crypto("writing \(url.lastPathComponent): \(String(cString: strerror(errno)))") }
                offset += written
            }
        }
        // The public half carries no secret; a stale `.pub` of the same name belongs to a key that is gone.
        let pub = Data((publicKeyLine + "\n").utf8)
        let pubFD = open(url.path + ".pub", O_WRONLY | O_CREAT | O_TRUNC, 0o644)
        guard pubFD >= 0 else { throw KeyOpsError.crypto("writing \(url.lastPathComponent).pub: \(String(cString: strerror(errno)))") }
        defer { close(pubFD) }
        _ = pub.withUnsafeBytes { Darwin.write(pubFD, $0.baseAddress, $0.count) }
    }

    private static func decryptV3(_ file: PPKFile, passphrase: Secret) async throws -> Data {
        let material: Data
        if file.isEncrypted, let kdf = file.kdf {
            let params = Argon2Params(parallelism: kdf.parallelism, tagLength: 80, memorySize: kdf.memoryKiB,
                                      iterations: kdf.passes, variant: kdf.variant)
            guard let argon2 = try? Argon2(params: params) else { throw KeyOpsError.malformed("Argon2 parameters") }
            material = try await argon2.compute(password: Data(passphrase.value.utf8), salt: kdf.salt)
        } else {
            material = Data()
        }
        let plain = file.isEncrypted ? try decryptCBC(file.privateBlob, key: material.prefix(32), iv: material.dropFirst(32).prefix(16)) : file.privateBlob
        // Unencrypted files still carry a MAC, computed with an empty key.
        let macKey = file.isEncrypted ? material.suffix(32) : Data()
        let input = macInput(file, privateBlob: plain)
        // An unencrypted file uses a zero-length HMAC key; 64 zero bytes hash identically.
        let mac = Data(HMAC<SHA256>.authenticationCode(for: input, using: SymmetricKey(data: macKey.isEmpty ? Data(repeating: 0, count: 64) : macKey)))
        guard mac == file.mac else { throw KeyOpsError.badPassphrase }
        return plain
    }

    private static func decryptV2(_ file: PPKFile, passphrase: Secret) throws -> Data {
        let pass = file.isEncrypted ? Data(passphrase.value.utf8) : Data()
        let macKey = Data(Insecure.SHA1.hash(data: Data("putty-private-key-file-mac-key".utf8) + pass))
        let cipherKey = Data(Insecure.SHA1.hash(data: Data([0, 0, 0, 0]) + pass)) + Data(Insecure.SHA1.hash(data: Data([0, 0, 0, 1]) + pass))
        let plain = file.isEncrypted ? try decryptCBC(file.privateBlob, key: cipherKey.prefix(32), iv: Data(repeating: 0, count: 16)) : file.privateBlob
        let input = macInput(file, privateBlob: plain)
        let mac = Data(HMAC<Insecure.SHA1>.authenticationCode(for: input, using: SymmetricKey(data: macKey)))
        guard mac == file.mac else { throw KeyOpsError.badPassphrase }
        return plain
    }

    /// MAC preimage (putty.doc Appendix C.2): five strings, the private blob in plaintext.
    private static func macInput(_ file: PPKFile, privateBlob: Data) -> Data {
        var input = Data()
        input.appendSSHString(file.algorithm)
        input.appendSSHString(file.encryption)
        input.appendSSHString(file.comment)
        input.appendSSHString(file.publicBlob)
        input.appendSSHString(privateBlob)
        return input
    }

    private static func decryptCBC(_ input: Data, key: Data, iv: Data) throws -> Data {
        guard key.count == 32, iv.count == 16, input.count % 16 == 0 else { throw KeyOpsError.malformed("key material") }
        guard let cipher = EVP_CIPHER_fetch(nil, "AES-256-CBC", nil) else { throw cryptoError() }
        defer { EVP_CIPHER_free(cipher) }
        guard let ctx = EVP_CIPHER_CTX_new() else { throw cryptoError() }
        defer { EVP_CIPHER_CTX_free(ctx) }
        // PuTTY pads with random bytes to the block size, not PKCS#7: the caller parses from the front.
        var output = [UInt8](repeating: 0, count: input.count + 16)
        var outputLength: Int32 = 0
        var keyBytes = [UInt8](key), ivBytes = [UInt8](iv), inputBytes = [UInt8](input)
        let ok = EVP_DecryptInit_ex(ctx, cipher, nil, &keyBytes, &ivBytes) > 0
            && EVP_CIPHER_CTX_set_padding(ctx, 0) == 1
            && EVP_DecryptUpdate(ctx, &output, &outputLength, &inputBytes, Int32(input.count)) > 0
        guard ok else { throw cryptoError() }
        return Data(output[0..<Int(outputLength)])
    }

    /// Rebuilds the private key from the decrypted PuTTY private blob and proves it: the key's
    /// public half must equal the file's public blob, and it must sign something that half verifies.
    private static func rebuildKey(algorithm: String, privateBlob: Data, publicBlob: Data) throws -> OpaquePointer {
        var reader = SSHWireReader(privateBlob)
        defer { ERR_clear_error() }
        switch algorithm {
        case "ssh-rsa":
            // mpint d, p, q, q^-1 mod p. n and e come from the public blob. OpenSSL derives the CRT
            // values from the primes, so their order in the file does not matter.
            let d = try reader.string(), p = try reader.string(), q = try reader.string()
            var pubReader = SSHWireReader(publicBlob)
            _ = try pubReader.string()
            let e = try pubReader.string(), n = try pubReader.string()
            return try verified(rsaKey(n: n, e: e, d: d, factor1: p, factor2: q), publicBlob: publicBlob, "RSA private parts")
        case "ssh-ed25519":
            let exponent = try mpint(try reader.string())
            guard exponent.count == 32 else { throw KeyOpsError.malformed("Ed25519 private exponent") }
            let key = try keyFromData(type: "ED25519") { builder in
                exponent.withUnsafeBytes { _ = OSSL_PARAM_BLD_push_octet_string(builder, "priv", $0.baseAddress, $0.count) }
                return []
            }
            return try verified(key, publicBlob: publicBlob, "Ed25519 private exponent")
        case "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521":
            let exponent = try mpint(try reader.string())
            let group: StaticString
            switch algorithm {
            case "ecdsa-sha2-nistp256": group = "prime256v1"
            case "ecdsa-sha2-nistp384": group = "secp384r1"
            default: group = "secp521r1"
            }
            // Public blob: string algorithm, string curve, string point.
            var pubReader = SSHWireReader(publicBlob)
            _ = try pubReader.string()
            _ = try pubReader.string()
            let point = try pubReader.string()
            let key = try keyFromData(type: "EC") { builder in
                guard OSSL_PARAM_BLD_push_utf8_string(builder, "group", group.utf8Start, group.utf8CodeUnitCount) > 0,
                      point.withUnsafeBytes({ OSSL_PARAM_BLD_push_octet_string(builder, "pub", $0.baseAddress, $0.count) }) > 0 else { return [] }
                return try [pushBignum(builder, "priv", exponent)].compactMap { $0 }
            }
            return try verified(key, publicBlob: publicBlob, "ECDSA private exponent")
        default:
            throw KeyOpsError.unsupported("algorithm \(algorithm)")
        }
    }

    /// An mpint's value: unsigned big-endian without the 0x00 sign byte.
    private static func mpint(_ bytes: Data) throws -> Data {
        Data(bytes.drop { $0 == 0 })
    }

    private static func rsaKey(n: Data, e: Data, d: Data, factor1: Data, factor2: Data) throws -> OpaquePointer {
        try keyFromData(type: "RSA") { builder in
            // Lets OpenSSL compute the CRT values from the primes instead of trusting the file's.
            guard OSSL_PARAM_BLD_push_int(builder, "rsa-derive-from-pq", 1) > 0 else { throw cryptoError() }
            return try [pushBignum(builder, "n", n), pushBignum(builder, "e", e), pushBignum(builder, "d", d),
                        pushBignum(builder, "rsa-factor1", factor1), pushBignum(builder, "rsa-factor2", factor2)].compactMap { $0 }
        }
    }

    /// Frees `key` unless its public half matches the file and it signs something that half verifies.
    private static func verified(_ key: OpaquePointer, publicBlob expected: Data, _ what: String) throws -> OpaquePointer {
        do {
            guard try publicBlob(key) == expected, signsCorrectly(key) else { throw KeyOpsError.malformed(what) }
            return key
        } catch {
            EVP_PKEY_free(key)
            throw error
        }
    }

    // MARK: - OpenSSL helpers

    private static func loadPrivateKey(_ data: Data, passphrase: Secret) throws -> OpaquePointer {
        let encrypted = String(decoding: data.prefix(512), as: UTF8.self).contains("ENCRYPTED PRIVATE KEY")
            || String(decoding: data.prefix(512), as: UTF8.self).contains("DEK-Info:")
        ERR_clear_error()
        let box = Passphrase(passphrase.value)
        let key: OpaquePointer? = data.withUnsafeBytes { raw in
            guard let base = raw.baseAddress, let bio = BIO_new_mem_buf(base, Int32(data.count)) else { return nil }
            defer { BIO_free(bio) }
            var loaded: OpaquePointer?
            _ = PEM_read_bio_PrivateKey_ex(bio, &loaded, pemPassphrase, Unmanaged.passUnretained(box).toOpaque(), nil, nil)
            return loaded
        }
        guard let key else { throw encrypted ? KeyOpsError.badPassphrase : cryptoError() }
        return key
    }

    /// `build` returns the BIGNUMs it pushed; the builder only borrows them until `to_param`.
    private static func keyFromData(type: String, build: (OpaquePointer) throws -> [OpaquePointer]) throws -> OpaquePointer {
        guard let builder = OSSL_PARAM_BLD_new() else { throw cryptoError() }
        defer { OSSL_PARAM_BLD_free(builder) }
        let bignums = try build(builder)
        defer { bignums.forEach(BN_free) }
        guard let params = OSSL_PARAM_BLD_to_param(builder) else { throw cryptoError() }
        defer { OSSL_PARAM_free(params) }
        guard let ctx = EVP_PKEY_CTX_new_from_name(nil, type, nil) else { throw cryptoError() }
        defer { EVP_PKEY_CTX_free(ctx) }
        guard EVP_PKEY_fromdata_init(ctx) > 0 else { throw cryptoError() }
        // Handled failures inside OpenSSL stay queued; only errors from here on belong to us.
        ERR_clear_error()
        var key: OpaquePointer?
        // 7 = EVP_PKEY_KEYPAIR (parameters | public | private).
        guard EVP_PKEY_fromdata(ctx, &key, 7, params) > 0, let key else { throw cryptoError() }
        return key
    }

    /// `a` mod (m - 1), the CRT exponent; nil when `m` is not a positive integer.
    private static func mod(_ a: Data, minusOne m: Data) -> Data? {
        guard let aBN = bignum(a), let mBN = bignum(m), let ctx = BN_CTX_new(), let one = BN_new(),
              let rem = BN_new() else { return nil }
        defer {
            BN_free(aBN)
            BN_free(mBN)
            BN_free(rem)
            BN_free(one)
            BN_CTX_free(ctx)
        }
        guard BN_set_word(one, 1) == 1, BN_sub(mBN, mBN, one) == 1, BN_div(nil, rem, aBN, mBN, ctx) == 1 else { return nil }
        return bytes(rem)
    }

    private static func bignum(_ bytes: Data) -> OpaquePointer? {
        bytes.withUnsafeBytes { BN_bin2bn($0.baseAddress, Int32(bytes.count), nil) }
    }

    private static func bytes(_ bn: OpaquePointer) -> Data {
        var buffer = [UInt8](repeating: 0, count: Int((BN_num_bits(bn) + 7) / 8))
        if !buffer.isEmpty { BN_bn2bin(bn, &buffer) }
        return Data(buffer)
    }

    /// `name` must be a literal: the builder keeps the C string pointer until `to_param`.
    private static func pushBignum(_ builder: OpaquePointer, _ name: StaticString, _ bytes: Data?) throws -> OpaquePointer? {
        guard let bytes, let bn = bignum(bytes) else { return nil }
        guard OSSL_PARAM_BLD_push_BN(builder, name.utf8Start, bn) > 0 else {
            ERR_clear_error(); throw KeyOpsError.crypto("pushing \(name)")
        }
        return bn
    }

    /// SSH wire public key blob of an OpenSSL key.
    private static func publicBlob(_ key: OpaquePointer) throws -> Data {
        var blob = Data()
        if EVP_PKEY_is_a(key, "RSA") != 0 {
            guard let n = bignum(key, "n"), let e = bignum(key, "e") else { throw cryptoError() }
            blob.appendSSHString("ssh-rsa")
            blob.appendSSHMPInt(e)
            blob.appendSSHMPInt(n)
        } else if EVP_PKEY_is_a(key, "ED25519") != 0, let publicBytes = octetString(key, "pub") {
            blob.appendSSHString("ssh-ed25519")
            blob.appendSSHString(publicBytes)
        } else if EVP_PKEY_is_a(key, "EC") != 0, let publicBytes = octetString(key, "pub") {
            let curves = ["prime256v1": "nistp256", "secp384r1": "nistp384", "secp521r1": "nistp521"]
            guard let name = groupName(key), let curve = curves[name] else { throw KeyOpsError.unsupported("curve \(groupName(key) ?? "?")") }
            blob.appendSSHString("ecdsa-sha2-\(curve)")
            blob.appendSSHString(curve)
            blob.appendSSHString(publicBytes)
        } else {
            throw KeyOpsError.unsupported("key type")
        }
        return blob
    }

    private static func bignum(_ key: OpaquePointer, _ name: String) -> Data? {
        var bn: OpaquePointer?
        guard EVP_PKEY_get_bn_param(key, name, &bn) == 1, let bn else { return nil }
        defer { BN_free(bn) }
        var bytes = [UInt8](repeating: 0, count: Int((BN_num_bits(bn) + 7) / 8))
        if !bytes.isEmpty { BN_bn2bin(bn, &bytes) }
        return Data(bytes)
    }

    private static func octetString(_ key: OpaquePointer, _ name: String) -> Data? {
        var length = 0
        guard EVP_PKEY_get_octet_string_param(key, name, nil, 0, &length) == 1, length > 0 else { return nil }
        var bytes = [UInt8](repeating: 0, count: length)
        guard EVP_PKEY_get_octet_string_param(key, name, &bytes, length, &length) == 1 else { return nil }
        return Data(bytes.prefix(length))
    }

    private static func groupName(_ key: OpaquePointer) -> String? {
        var length = 0
        guard EVP_PKEY_get_group_name(key, nil, 0, &length) > 0, length > 0 else { return nil }
        var chars = [CChar](repeating: 0, count: length + 1)
        guard EVP_PKEY_get_group_name(key, &chars, chars.count, &length) > 0 else { return nil }
        return String(cString: chars)
    }

    private static func utf8String(_ key: OpaquePointer, _ name: String) -> String? {
        var length = 0
        guard EVP_PKEY_get_utf8_string_param(key, name, nil, 0, &length) == 1, length > 0 else { return nil }
        var chars = [CChar](repeating: 0, count: length)
        guard EVP_PKEY_get_utf8_string_param(key, name, &chars, length, &length) == 1 else { return nil }
        return String(cString: chars)
    }

    private static func writePEM(_ key: OpaquePointer, passphrase: Secret?) throws -> Data {
        guard let bio = BIO_new(BIO_s_mem()) else { throw cryptoError() }
        defer { BIO_free(bio) }
        let phrase = passphrase?.value ?? ""
        let written = phrase.withCString { pass in
            let cipher = phrase.isEmpty ? nil : EVP_aes_256_cbc()
            return PEM_write_bio_PKCS8PrivateKey(bio, key, cipher, pass, Int32(strlen(pass)), nil, nil)
        }
        guard written > 0 else { throw cryptoError() }
        var pointer: UnsafePointer<CChar>?
        let length = BIO_ctrl(bio, BIO_CTRL_INFO, 0, &pointer)
        guard let pointer, length > 0 else { throw cryptoError() }
        return Data(bytes: pointer, count: length)
    }

    /// Signs a fixed message and verifies it with the same key's public half.
    private static func signsCorrectly(_ key: OpaquePointer) -> Bool {
        let message = Data("SShailer key check".utf8)
        let digest = EVP_PKEY_is_a(key, "ED25519") != 0 ? nil : EVP_sha256()
        var signature = [UInt8](repeating: 0, count: 1024)
        var signatureLength = signature.count
        var verified = false
        message.withUnsafeBytes { bytes in
            guard let sign = EVP_MD_CTX_new(), let verify = EVP_MD_CTX_new() else { return }
            defer {
                EVP_MD_CTX_free(sign)
                EVP_MD_CTX_free(verify)
            }
            if EVP_DigestSignInit(sign, nil, digest, nil, key) > 0,
               EVP_DigestSign(sign, &signature, &signatureLength, bytes.baseAddress, bytes.count) > 0,
               EVP_DigestVerifyInit(verify, nil, digest, nil, key) > 0 {
                verified = EVP_DigestVerify(verify, signature, signatureLength, bytes.baseAddress, bytes.count) == 1
            }
        }
        return verified
    }

    /// Drains the OpenSSL error queue into one message.
    private static func cryptoError() -> KeyOpsError {
        var parts: [String] = []
        var code = ERR_get_error()
        while code != 0 {
            var buffer = [CChar](repeating: 0, count: 256)
            ERR_error_string_n(code, &buffer, buffer.count)
            parts.append(String(cString: buffer))
            code = ERR_get_error()
        }
        return .crypto(parts.isEmpty ? "OpenSSL call failed" : parts.joined(separator: "; "))
    }

}

private extension KeyInfo {
    init(blob: Data, comment: String, isEncrypted: Bool) throws {
        var reader = SSHWireReader(blob)
        let algorithm = String(decoding: try reader.string(), as: UTF8.self)
        switch algorithm {
        case "ssh-rsa":
            _ = try reader.string()
            let n = try reader.string()
            kind = .rsa
            bits = (n.first == 0 ? n.count - 1 : n.count) * 8
        case "ssh-ed25519":
            kind = .ed25519
            bits = 256
        case "ecdsa-sha2-nistp256":
            kind = .ecdsa256
            bits = 256
        case "ecdsa-sha2-nistp384":
            kind = .ecdsa384
            bits = 384
        case "ecdsa-sha2-nistp521":
            kind = .ecdsa521
            bits = 521
        default:
            throw KeyOpsError.unsupported("algorithm \(algorithm)")
        }
        fingerprint = "SHA256:" + Data(CryptoKit.SHA256.hash(data: blob)).base64EncodedString().replacingOccurrences(of: "=", with: "")
        self.comment = comment
        self.isEncrypted = isEncrypted
        publicKeyLine = "\(algorithm) \(blob.base64EncodedString())\(comment.isEmpty ? "" : " \(comment)")"
    }
}

private final class Passphrase {
    let utf8: [CChar]
    init(_ text: String) { utf8 = Array(text.utf8CString) }
}

private func pemPassphrase(_ buffer: UnsafeMutablePointer<CChar>?, _ size: Int32, _ writing: Int32, _ userdata: UnsafeMutableRawPointer?) -> Int32 {
    guard let buffer, let userdata else { return -1 }
    let phrase = Unmanaged<Passphrase>.fromOpaque(userdata).takeUnretainedValue().utf8
    guard phrase.count > 1 else { return 0 }
    let length = min(phrase.count - 1, Int(size) - 1)
    for index in 0..<length { buffer[index] = phrase[index] }
    buffer[length] = 0
    return Int32(length)
}

// MARK: - PuTTY key file (putty.doc appendix C)

private struct PPKFile {
    struct KDF {
        let variant: Argon2Variant
        let memoryKiB: UInt32
        let passes: UInt32
        let parallelism: UInt32
        let salt: Data
    }

    let version: Int
    let algorithm: String
    let encryption: String
    let comment: String
    let publicBlob: Data
    /// As stored: still encrypted when `isEncrypted`.
    let privateBlob: Data
    let mac: Data
    let kdf: KDF?

    var isEncrypted: Bool { encryption != "none" }

    init(_ text: String) throws {
        let lines = text.split(separator: "\n", omittingEmptySubsequences: false).map { $0.hasSuffix("\r") ? $0.dropLast() : $0 }
        var index = 0
        var header: [String: String] = [:]
        var publicLines = 0

        func field(_ name: String) -> String { header[name] ?? "" }
        func number(_ name: String) throws -> Int {
            guard let value = Int(field(name)) else { throw KeyOpsError.malformed("missing \(name)") }
            return value
        }
        func readBase64(_ count: Int) throws -> Data {
            guard index + count <= lines.count else { throw KeyOpsError.malformed("truncated body") }
            let joined = lines[index..<index + count].joined()
            index += count
            guard let data = Data(base64Encoded: joined) else { throw KeyOpsError.malformed("base64 body") }
            return data
        }

        guard let first = lines.first, first.hasPrefix("PuTTY-User-Key-File-"),
              let version = Int(first.dropFirst("PuTTY-User-Key-File-".count).prefix { $0.isNumber }) else {
            throw KeyOpsError.malformed("PuTTY header")
        }
        self.version = version
        index = 0
        while index < lines.count {
            let line = lines[index]
            index += 1
            guard let separator = line.firstIndex(of: ":") else { continue }
            header[String(line[..<separator])] = line[line.index(after: separator)...].trimmingCharacters(in: .whitespaces)
            if line.hasPrefix("Public-Lines:") { publicLines = try number("Public-Lines"); break }
        }
        guard let algorithmHeader = header["PuTTY-User-Key-File-\(version)"] else { throw KeyOpsError.malformed("PuTTY algorithm") }
        algorithm = algorithmHeader
        encryption = field("Encryption")
        comment = field("Comment")
        publicBlob = try readBase64(publicLines)

        var kdf: KDF? = nil
        while index < lines.count {
            let line = lines[index]
            index += 1
            guard let separator = line.firstIndex(of: ":") else { continue }
            let name = String(line[..<separator])
            header[name] = line[line.index(after: separator)...].trimmingCharacters(in: .whitespaces)
            if line.hasPrefix("Private-Lines:") { break }
        }
        let privateLines = try number("Private-Lines")
        privateBlob = try readBase64(privateLines)
        guard index < lines.count, lines[index].hasPrefix("Private-MAC:") else { throw KeyOpsError.malformed("Private-MAC") }
        let macText = lines[index].dropFirst("Private-MAC:".count).trimmingCharacters(in: .whitespaces)
        guard let mac = Data(hex: macText) else { throw KeyOpsError.malformed("Private-MAC") }
        self.mac = mac
        if encryption != "none", version >= 3 {
            let variants = ["Argon2d": Argon2Variant.argon2d, "Argon2i": .argon2i, "Argon2id": .argon2id]
            guard let variant = variants[field("Key-Derivation")] else { throw KeyOpsError.malformed("Key-Derivation") }
            kdf = KDF(variant: variant, memoryKiB: UInt32(try number("Argon2-Memory")), passes: UInt32(try number("Argon2-Passes")),
                      parallelism: UInt32(try number("Argon2-Parallelism")), salt: Data(hex: field("Argon2-Salt")) ?? Data())
        }
        self.kdf = kdf
    }
}

private extension Data {
    init?(hex: String) {
        let clean = hex.filter { !$0.isWhitespace }
        guard clean.count % 2 == 0 else { return nil }
        var bytes = [UInt8]()
        bytes.reserveCapacity(clean.count / 2)
        var cursor = clean.startIndex
        while cursor < clean.endIndex {
            let next = clean.index(cursor, offsetBy: 2)
            guard let byte = UInt8(clean[cursor..<next], radix: 16) else { return nil }
            bytes.append(byte)
            cursor = next
        }
        self = Data(bytes)
    }
}
