import Core
import CryptoKit
import Foundation

/// A `.ssvlt` file and its records while it is unlocked. Create or open one with the static methods;
/// dropping the instance locks it (the master key is zeroed). Not thread-safe: one actor at a time.
///
/// File layout: magic (8) | version (1) | flags, reserved 0 (1) | header length, big-endian (2) |
/// header (binary plist, plaintext) | payload (AES-256-GCM combined box over a binary plist of
/// `[VaultRecord]`, authenticated with the header bytes). The master key is random and never stored:
/// each wrapper (password or recovery phrase) holds a copy sealed under its own derived key.
/// Not thread safe: callers serialize access (the app keeps its vault on the main actor). `Sendable`
/// only lets the main actor await the Argon2 wrapper, which runs off the actor meanwhile.
public final class Vault: @unchecked Sendable {
    public let url: URL
    public private(set) var header: VaultHeader
    public private(set) var records: [VaultRecord] = []
    private let masterKey: SecureBytes
    private let encoder = PropertyListEncoder()
    private let decoder = PropertyListDecoder()

    private static let mnemonicKeyInfo = Data("SShailer vault mnemonic key".utf8)

    private init(url: URL, header: VaultHeader, records: [VaultRecord], masterKey: Data) {
        self.url = url
        self.header = header
        self.records = records
        self.masterKey = SecureBytes(masterKey)
    }

    // MARK: - Opening

    /// Creates a new vault file with the given wrappers (at least one) and saves it.
    public static func create(url: URL, name: String, password: Secret? = nil, mnemonic phrase: String? = nil,
                              kdf: KDFParameters = .balanced) async throws -> Vault {
        guard password != nil || phrase != nil else { throw VaultError.noWrapper }
        let vault = Vault(url: url, header: VaultHeader(name: name), records: [], masterKey: randomBytes(32))
        if let password { try await vault.add(password: password, kdf: kdf) }
        if let phrase { try vault.add(mnemonic: phrase) }
        try vault.save()
        return vault
    }

    /// Opens the vault with a password. Every password wrapper is tried (the newest first).
    public static func open(url: URL, password: Secret) async throws -> Vault {
        let (header, headerBytes, payload) = try read(url)
        guard header.wrappers.contains(where: { $0.type == .password }) else { throw VaultError.noWrapper }
        for wrapper in header.wrappers where wrapper.type == .password {
            let kek = try await VaultKDF.derive(password: Data(password.value.utf8), salt: wrapper.salt,
                                                parameters: wrapper.kdf ?? .balanced)
            if let masterKey = unwrap(wrapper, keyEncryptionKey: SymmetricKey(data: kek)) {
                return Vault(url: url, header: header, records: try decrypt(payload, masterKey: masterKey, headerBytes: headerBytes),
                             masterKey: masterKey)
            }
        }
        throw VaultError.wrongSecret
    }

    /// Opens the vault with its 24-word recovery phrase and optional 25th word.
    public static func open(url: URL, mnemonic phrase: String, passphrase: String = "") throws -> Vault {
        let (header, headerBytes, payload) = try read(url)
        guard header.wrappers.contains(where: { $0.type == .mnemonic }) else { throw VaultError.noWrapper }
        let seed = try Mnemonic.seed(phrase: Mnemonic.validated(phrase), passphrase: passphrase)
        for wrapper in header.wrappers where wrapper.type == .mnemonic {
            let kek = HKDF<SHA256>.deriveKey(inputKeyMaterial: SymmetricKey(data: seed), salt: wrapper.salt,
                                             info: mnemonicKeyInfo, outputByteCount: 32)
            if let masterKey = unwrap(wrapper, keyEncryptionKey: kek) {
                return Vault(url: url, header: header, records: try decrypt(payload, masterKey: masterKey, headerBytes: headerBytes),
                             masterKey: masterKey)
            }
        }
        throw VaultError.wrongSecret
    }

    /// Parses everything that is not secret. Any damage throws; nothing here can trap.
    private static func read(_ url: URL) throws -> (header: VaultHeader, headerBytes: Data, payload: Data) {
        let size = (try? url.resourceValues(forKeys: [.fileSizeKey]).fileSize) ?? 0
        guard size <= VaultInfo.maxFileBytes else { throw VaultError.tooLarge("file") }
        let bytes = (try? Data(contentsOf: url)) ?? Data()
        let magicCount = VaultInfo.formatMagic.count
        let prefix = magicCount + 4
        guard bytes.count >= prefix, Array(bytes.prefix(magicCount)) == VaultInfo.formatMagic else { throw VaultError.notAVault }
        let version = bytes[magicCount]
        guard version == VaultInfo.formatVersion else { throw VaultError.unsupportedVersion(version) }
        let headerLength = Int(bytes[prefix - 2]) << 8 | Int(bytes[prefix - 1])
        let headerEnd = prefix + headerLength
        guard bytes.count >= headerEnd else { throw VaultError.corrupted("header truncated") }
        let headerBytes = Data(bytes[prefix..<headerEnd])
        guard let header = try? PropertyListDecoder().decode(VaultHeader.self, from: headerBytes), !header.wrappers.isEmpty else {
            throw VaultError.corrupted("header")
        }
        return (header, headerBytes, Data(bytes[headerEnd...]))
    }

    /// Opens the payload; failing here with a verified master key means the file was tampered with or damaged.
    private static func decrypt(_ payload: Data, masterKey: Data, headerBytes: Data) throws -> [VaultRecord] {
        guard let box = try? AES.GCM.SealedBox(combined: payload),
              let plaintext = try? AES.GCM.open(box, using: SymmetricKey(data: masterKey), authenticating: headerBytes) else {
            throw VaultError.corrupted("payload")
        }
        guard let records = try? PropertyListDecoder().decode([VaultRecord].self, from: plaintext) else {
            throw VaultError.corrupted("records")
        }
        return records
    }

    /// Opens a wrapper; nil when the derived key does not match (GCM tag mismatch).
    private static func unwrap(_ wrapper: VaultWrapper, keyEncryptionKey: SymmetricKey) -> Data? {
        guard let nonce = try? AES.GCM.Nonce(data: wrapper.nonce),
              let box = try? AES.GCM.SealedBox(nonce: nonce, ciphertext: wrapper.wrappedMasterKey, tag: wrapper.tag) else { return nil }
        return try? AES.GCM.open(box, using: keyEncryptionKey)
    }

    private static func wrap(_ masterKey: Data, keyEncryptionKey: SymmetricKey) throws -> (nonce: Data, ciphertext: Data, tag: Data) {
        let box = try AES.GCM.seal(masterKey, using: keyEncryptionKey)
        return (Data(box.nonce), box.ciphertext, box.tag)
    }

    private static func randomBytes(_ count: Int) -> Data {
        SymmetricKey(size: .bits256).withUnsafeBytes { Data($0) }.prefix(count)
    }

    // MARK: - Wrappers

    /// Adds or replaces the password wrapper: Argon2id, then AES-GCM around the master key.
    public func add(password: Secret, kdf: KDFParameters = .balanced) async throws {
        let salt = Self.randomBytes(VaultKDF.saltLength)
        let kek = try await VaultKDF.derive(password: Data(password.value.utf8), salt: salt, parameters: kdf)
        let sealed = try Self.wrap(masterKey.data, keyEncryptionKey: SymmetricKey(data: kek))
        replace(VaultWrapper(type: .password, kdf: kdf, salt: salt, nonce: sealed.nonce,
                             wrappedMasterKey: sealed.ciphertext, tag: sealed.tag, createdAt: .now))
    }

    /// Adds or replaces the recovery-phrase wrapper (BIP39, 24 words, plus the optional 25th word).
    public func add(mnemonic phrase: String, passphrase: String = "") throws {
        let salt = Self.randomBytes(VaultKDF.saltLength)
        let seed = try Mnemonic.seed(phrase: Mnemonic.validated(phrase), passphrase: passphrase)
        let kek = HKDF<SHA256>.deriveKey(inputKeyMaterial: SymmetricKey(data: seed), salt: salt,
                                         info: Self.mnemonicKeyInfo, outputByteCount: 32)
        let sealed = try Self.wrap(masterKey.data, keyEncryptionKey: kek)
        replace(VaultWrapper(type: .mnemonic, kdf: nil, salt: salt, nonce: sealed.nonce,
                             wrappedMasterKey: sealed.ciphertext, tag: sealed.tag, createdAt: .now))
    }

    /// Removes a wrapper. The last one stays: without it the vault could never be opened again.
    public func revokeWrapper(_ type: VaultWrapper.Kind) throws {
        guard header.wrappers.contains(where: { $0.type == type }) else { throw VaultError.noWrapper }
        guard header.wrappers.count > 1 else { throw VaultError.lastWrapper }
        header.wrappers.removeAll { $0.type == type }
    }

    private func replace(_ wrapper: VaultWrapper) {
        header.wrappers.removeAll { $0.type == wrapper.type }
        header.wrappers.append(wrapper)
    }

    // MARK: - Records

    /// Inserts or replaces by id. The Lamport clock ticks once per write.
    public func upsert(_ record: VaultRecord) {
        var record = record
        header.clock += 1
        record.clock = header.clock
        record.updatedAt = .now
        record.deletedAt = nil
        if let index = records.firstIndex(where: { $0.id == record.id }) {
            records[index] = record
        } else {
            records.append(record)
        }
    }

    /// Marks the record deleted. The tombstone stays for `HostProfile.tombstoneRetention` so copies merge.
    public func delete(id: UUID) {
        guard let index = records.firstIndex(where: { $0.id == id }), records[index].deletedAt == nil else { return }
        header.clock += 1
        records[index].clock = header.clock
        records[index].updatedAt = .now
        records[index].deletedAt = .now
    }

    /// Union of both copies: per id the higher clock wins. Ties (same clock) go to the later
    /// `updatedAt`, then to the larger body, so every copy picks the same winner. Call `save()` after.
    public func merge(_ other: Vault) {
        header.clock = max(header.clock, other.header.clock) + 1
        for record in other.records {
            if let index = records.firstIndex(where: { $0.id == record.id }) {
                if loses(records[index], to: record) { records[index] = record }
            } else {
                records.append(record)
            }
        }
        purgeTombstones()
    }

    private func loses(_ mine: VaultRecord, to theirs: VaultRecord) -> Bool {
        if mine.clock != theirs.clock { return mine.clock < theirs.clock }
        if mine.updatedAt != theirs.updatedAt { return mine.updatedAt < theirs.updatedAt }
        return mine.body.lexicographicallyPrecedes(theirs.body)
    }

    /// Drops tombstones older than `HostProfile.tombstoneRetention`.
    public func purgeTombstones() {
        let cutoff = Date.now.addingTimeInterval(-HostProfile.tombstoneRetention)
        records.removeAll { ($0.deletedAt ?? .distantFuture) < cutoff }
    }

    public func liveRecords(_ kind: VaultRecord.Kind) -> [VaultRecord] {
        records.filter { $0.kind == kind && $0.deletedAt == nil }
    }

    public func upsert(_ host: VaultHost) throws {
        try upsert(VaultRecord(id: host.profile.id, kind: .host, clock: 0, updatedAt: .now, body: try encoder.encode(host)))
    }

    public func upsert(_ key: VaultKey) throws {
        try upsert(VaultRecord(id: key.id, kind: .key, clock: 0, updatedAt: .now, body: try encoder.encode(key)))
    }

    public func hosts() throws -> [VaultHost] {
        try liveRecords(.host).map { try decoder.decode(VaultHost.self, from: $0.body) }
    }

    public func keys() throws -> [VaultKey] {
        try liveRecords(.key).map { try decoder.decode(VaultKey.self, from: $0.body) }
    }

    // MARK: - Saving

    /// Writes the vault atomically (temp file → fsync → rename → fsync directory), keeps three rolling
    /// backups, then re-reads the file: a pulled USB stick fails here instead of losing the data silently.
    public func save() throws {
        header.updatedAt = .now
        header.recordCount = records.filter { $0.deletedAt == nil }.count
        let headerBytes = try encoder.encode(header)
        guard headerBytes.count <= Int(UInt16.max) else { throw VaultError.tooLarge("header") }
        let plaintext = try encoder.encode(records)
        guard plaintext.count <= VaultInfo.maxPayloadBytes else { throw VaultError.tooLarge("payload") }
        guard let payload = try AES.GCM.seal(plaintext, using: masterKey.key, authenticating: headerBytes).combined else {
            throw VaultError.corrupted("seal")
        }
        var file = Data(VaultInfo.formatMagic)
        file.append(VaultInfo.formatVersion)
        file.append(0) // flags, reserved
        file.append(UInt8(headerBytes.count >> 8))
        file.append(UInt8(headerBytes.count & 0xff))
        file.append(headerBytes)
        file.append(payload)
        rotateBackups()
        try AtomicFile.write(file, to: url)
        guard (try? Data(contentsOf: url)) == file else { throw VaultError.verificationFailed }
    }

    /// `<file>.1` is the previous version, `.2` the one before, `.3` the oldest kept. Best effort:
    /// a backup that cannot be written never blocks a save.
    private func rotateBackups() {
        let fm = FileManager.default
        let base = url.path
        guard fm.fileExists(atPath: base) else { return }
        try? fm.removeItem(atPath: base + ".3")
        try? fm.moveItem(atPath: base + ".2", toPath: base + ".3")
        try? fm.moveItem(atPath: base + ".1", toPath: base + ".2")
        try? fm.copyItem(atPath: base, toPath: base + ".1")
    }
}

/// The master key in one allocation that is zeroed when the vault locks.
/// shortcut: the `SymmetricKey` made for each seal/open is a copy CryptoKit does not zeroize; upgrade to a
/// Secure Enclave-wrapped key when a Developer ID exists.
private final class SecureBytes {
    private let pointer: UnsafeMutableRawPointer
    private let count: Int

    init(_ bytes: Data) {
        count = bytes.count
        pointer = .allocate(byteCount: count, alignment: 8)
        bytes.withUnsafeBytes { pointer.copyMemory(from: $0.baseAddress!, byteCount: count) }
    }

    deinit {
        memset_s(pointer, count, 0, count)
        pointer.deallocate()
    }

    var data: Data { Data(bytes: pointer, count: count) }
    var key: SymmetricKey { SymmetricKey(data: data) }
}
