import Foundation

/// A secret value that never renders itself in logs, dumps, or string interpolation.
/// Codable only for the encrypted vault payload; never write it to a plain file.
public struct Secret: Sendable, Hashable, Codable {
    public var value: String

    public init(_ value: String) { self.value = value }

    public init(from decoder: Decoder) throws {
        value = try decoder.container(keyedBy: CodingKeys.self).decodeIfPresent(String.self, forKey: .value) ?? ""
    }

    public static var empty: Secret { Secret("") }

    public var description: String { "••••••" }
    public var debugDescription: String { "Secret(••••••)" }
}
