import Foundation

/// A secret value that never renders itself in logs, dumps, or string interpolation.
public struct Secret: Sendable, Hashable {
    public var value: String

    public init(_ value: String) { self.value = value }

    public static var empty: Secret { Secret("") }

    public var description: String { "••••••" }
    public var debugDescription: String { "Secret(••••••)" }
}
