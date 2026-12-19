import AppKit
import Core
import SwiftTerm

/// A terminal colour scheme: 16 ANSI colours plus foreground, background and cursor.
struct TerminalTheme: Identifiable, Hashable {
    let name: String
    let foreground: String
    let background: String
    let cursor: String
    /// Normal black … white, then bright black … white, as "#rrggbb".
    let ansi: [String]

    var id: String { name }

    static let dark = TerminalTheme(
        name: "SShailer Dark",
        foreground: "#d7dce4", background: "#16181d", cursor: "#f2f5f9",
        ansi: ["#1f2329", "#e5544b", "#2fbf71", "#d9a03f", "#4aa3e0", "#b07ce8", "#3fc6c0", "#c5cbd4",
               "#5b6472", "#ff7b72", "#56d364", "#e3b341", "#79b8ff", "#d2a8ff", "#56d4dd", "#f2f5f9"])

    static let light = TerminalTheme(
        name: "SShailer Light",
        foreground: "#1f2328", background: "#ffffff", cursor: "#0969da",
        ansi: ["#1f2328", "#cf222e", "#116329", "#4d2d00", "#0969da", "#8250df", "#1b7c83", "#6e7781",
               "#57606a", "#a40e26", "#1a7f37", "#633c01", "#218bff", "#a475f9", "#3192aa", "#8c959f"])

    static let all: [TerminalTheme] = [.dark, .light]

    /// The named theme, or the dark one when the name is unknown.
    static func named(_ name: String) -> TerminalTheme {
        all.first { $0.name == name } ?? .dark
    }

    @MainActor
    func apply(to terminal: TerminalView) {
        terminal.installColors(ansi.compactMap { SwiftTerm.Color.parse($0) })
        terminal.nativeForegroundColor = NSColor(hex: foreground)
        terminal.nativeBackgroundColor = NSColor(hex: background)
        terminal.caretColor = NSColor(hex: cursor)
    }
}

extension NSColor {
    /// `#rrggbb` in the sRGB space; black for anything unparsable.
    convenience init(hex: String) {
        var value: UInt64 = 0
        let text = hex.hasPrefix("#") ? String(hex.dropFirst()) : hex
        Scanner(string: text).scanHexInt64(&value)
        self.init(srgbRed: CGFloat((value >> 16) & 0xff) / 255,
                  green: CGFloat((value >> 8) & 0xff) / 255,
                  blue: CGFloat(value & 0xff) / 255,
                  alpha: 1)
    }
}
