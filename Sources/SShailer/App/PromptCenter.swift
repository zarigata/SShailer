import Foundation
import Core
import Observation
import SwiftUI

/// One input field of a prompt (password, one-time code, passphrase, answer).
@Observable
final class PromptField: Identifiable {
    let id = UUID()
    let label: String
    /// Hidden while typing (passwords, one-time codes).
    let secure: Bool
    var value = ""

    init(label: String, secure: Bool) {
        self.label = label
        self.secure = secure
    }
}

/// A sheet the connection flow needs answered: password, passphrase, keyboard-interactive round, or
/// an unknown / changed host key.
struct Prompt: Identifiable {
    let id = UUID()
    var title: String
    var message: String
    var fields: [PromptField]
    var confirmLabel = "Continue"
    var cancelLabel = "Cancel"
}

/// Queues prompts and suspends the caller (`ask`) until the sheet is answered or dismissed.
@MainActor
@Observable
final class PromptCenter {
    /// The prompt on screen; observed by the window's `.sheet(item:)`.
    private(set) var current: Prompt?
    /// Test modes answer prompts here instead of showing a sheet; nil = cancelled.
    var autoAnswer: ((Prompt) -> [String]?)?
    private var continuation: CheckedContinuation<[String]?, Never>?
    private var queue: [(Prompt, CheckedContinuation<[String]?, Never>)] = []

    /// Binding for `.sheet(item:)`: clearing it cancels the prompt.
    var presentation: Binding<Prompt?> {
        Binding(get: { self.current }, set: { if $0 == nil { self.cancel() } })
    }

    /// Asks the user; returns one string per field, or nil when cancelled.
    func ask(title: String, message: String = "", fields: [PromptField], confirmLabel: String = "Continue") async -> [String]? {
        let prompt = Prompt(title: title, message: message, fields: fields, confirmLabel: confirmLabel)
        if let autoAnswer { return autoAnswer(prompt) }
        return await withCheckedContinuation { continuation in
            queue.append((prompt, continuation))
            showNext()
        }
    }

    func submit() {
        guard let prompt = current else { return }
        finish(returning: prompt.fields.map(\.value))
    }

    func cancel() {
        guard current != nil else { return }
        finish(returning: nil)
    }

    // MARK: - Helpers

    private func showNext() {
        guard current == nil, let (prompt, continuation) = queue.first else { return }
        queue.removeFirst()
        current = prompt
        self.continuation = continuation
    }

    private func finish(returning values: [String]?) {
        let continuation = self.continuation
        self.continuation = nil
        current = nil
        continuation?.resume(returning: values)
        showNext()
    }
}
