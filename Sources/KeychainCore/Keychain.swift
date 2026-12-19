import Core
import Foundation
import Security

/// Where a Keychain write ended up.
public enum KeychainProtection: Sendable {
    /// Plain item in the user's login keychain. Reading it never prompts.
    case loginKeychain
    /// Item in the data-protection keychain guarded by Touch ID (or the login password).
    case userPresence
}

public enum KeychainError: Error, CustomStringConvertible, Equatable {
    case unexpectedStatus(OSStatus)
    case accessControlFailure(String)

    public var description: String {
        switch self {
        case .unexpectedStatus(let status):
            var message: Unmanaged<CFString>?
            SecCopyErrorMessageString(status, &message)
            return "Keychain error \(status): \(message?.takeRetainedValue() as String? ?? "")"
        case .accessControlFailure(let reason):
            return "Keychain access control unavailable: \(reason)"
        }
    }
}

/// Generic passwords in the Keychain. Items never leave this Mac
/// (`WhenUnlockedThisDeviceOnly`); the service/account pair is the only way to reach them.
public enum Keychain {
    /// Stores a secret under `service`/`account`, replacing any existing item.
    ///
    /// With `requireUserPresence` the item is guarded by Touch ID. That needs the data-protection
    /// keychain, which macOS only opens for apps with an Apple-issued identity (Developer ID /
    /// App Store). Ad-hoc builds get `errSecMissingEntitlement` and fall back to the login
    /// keychain, so the same call keeps working before and after signing is set up.
    public static func set(_ secret: Secret, service: String, account: String,
                           requireUserPresence: Bool = false) throws -> KeychainProtection {
        if requireUserPresence, let acl = userPresenceAccessControl() {
            do {
                try insert(secret, service: service, account: account, accessControl: acl, dataProtection: true)
                return .userPresence
            } catch KeychainError.unexpectedStatus(let status) where status == errSecMissingEntitlement {
                // Fall through to the login keychain.
            }
        }
        try insert(secret, service: service, account: account, accessControl: nil, dataProtection: false)
        return .loginKeychain
    }

    /// Reads a secret. `allowPrompt` = false returns nil instead of asking the user to authenticate.
    public static func get(service: String, account: String, allowPrompt: Bool = true) throws -> Secret? {
        var query = baseQuery(service: service, account: account)
        query[kSecReturnData as String] = true
        query[kSecMatchLimit as String] = kSecMatchLimitOne
        if !allowPrompt { query[kSecUseAuthenticationUI as String] = kSecUseAuthenticationUIFail }

        var result: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        switch status {
        case errSecSuccess:
            guard let data = result as? Data else { return nil }
            return Secret(String(decoding: data, as: UTF8.self))
        case errSecItemNotFound, errSecInteractionNotAllowed:
            return nil
        default:
            throw KeychainError.unexpectedStatus(status)
        }
    }

    /// True when an item exists. Never prompts.
    public static func exists(service: String, account: String) -> Bool {
        (try? get(service: service, account: account, allowPrompt: false)) != nil
    }

    public static func delete(service: String, account: String) throws {
        var query = baseQuery(service: service, account: account)
        query[kSecUseAuthenticationUI as String] = kSecUseAuthenticationUISkip
        // Data-protection items exist only with an Apple identity, and that store may refuse
        // even to be queried (-34018 or -50) without one. This attempt is best effort.
        query[kSecUseDataProtectionKeychain as String] = true
        SecItemDelete(query as CFDictionary)
        query[kSecUseDataProtectionKeychain as String] = false
        let status = SecItemDelete(query as CFDictionary)
        guard status == errSecSuccess || status == errSecItemNotFound else {
            throw KeychainError.unexpectedStatus(status)
        }
    }

    // MARK: - Helpers

    private static func baseQuery(service: String, account: String) -> [String: Any] {
        [kSecClass as String: kSecClassGenericPassword,
         kSecAttrService as String: service,
         kSecAttrAccount as String: account]
    }

    private static func insert(_ secret: Secret, service: String, account: String,
                               accessControl: SecAccessControl?, dataProtection: Bool) throws {
        var attributes = baseQuery(service: service, account: account)
        attributes[kSecUseDataProtectionKeychain as String] = dataProtection
        attributes[kSecValueData as String] = Data(secret.value.utf8)
        attributes[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
        if let accessControl { attributes[kSecAttrAccessControl as String] = accessControl }

        // An ACL item cannot be updated in place (the ACL is part of its identity), so replace.
        let status = SecItemAdd(attributes as CFDictionary, nil)
        if status == errSecDuplicateItem {
            try delete(service: service, account: account)
            let retry = SecItemAdd(attributes as CFDictionary, nil)
            guard retry == errSecSuccess else { throw KeychainError.unexpectedStatus(retry) }
            return
        }
        guard status == errSecSuccess else { throw KeychainError.unexpectedStatus(status) }
    }

    private static func userPresenceAccessControl() -> SecAccessControl? {
        var error: Unmanaged<CFError>?
        guard let acl = SecAccessControlCreateWithFlags(nil, kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
                                                         .userPresence, &error) else { return nil }
        return acl
    }
}
