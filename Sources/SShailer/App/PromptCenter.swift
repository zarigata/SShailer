import Core
import Foundation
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

/// What a prompt returns: one string per field, plus the "save in Keychain" choice when offered.
struct PromptAnswer {
    var values: [String]
    var remember = false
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
    /// When set, the sheet shows a "save in Keychain" toggle with this label.
    var rememberLabel: String?
    var remember = false
}

/// Queues prompts and suspends the caller (`ask`) until the sheet is answered or dismissed.
@MainActor
@Observable
final class PromptCenter {
    /// The prompt on screen; observed by the window's `.sheet(item:)`.
    private(set) var current: Prompt?
    /// Test modes answer prompts here instead of showing a sheet; nil = cancelled.
    var autoAnswer: ((Prompt) -> [String]?)?
    private var continuation: CheckedContinuation<PromptAnswer?, Never>?
    private var queue: [(Prompt, CheckedContinuation<PromptAnswer?, Never>)] = []

    /// Binding for `.sheet(item:)`: clearing it cancels the prompt.
    var presentation: Binding<Prompt?> {
        Binding(get: { self.current }, set: { if $0 == nil { self.cancel() } })
    }

    /// Binding for the sheet's "save in Keychain" toggle.
    var remember: Binding<Bool> {
        Binding(get: { self.current?.remember ?? false }, set: { self.current?.remember = $0 })
    }

    /// Asks the user; returns one string per field, or nil when cancelled.
    func ask(title: String, message: String = "", fields: [PromptField], confirmLabel: String = "Continue") async -> [String]? {
        await askAnswer(title: title, message: message, fields: fields, confirmLabel: confirmLabel, rememberLabel: nil)?.values
    }

    /// Asks for one secret and whether to save it in the Keychain.
    func askSecret(title: String, message: String, label: String, rememberLabel: String) async -> (secret: Secret, remember: Bool)? {
        guard let answer = await askAnswer(title: title, message: message, fields: [PromptField(label: label, secure: true)],
                                           rememberLabel: rememberLabel),
              let value = answer.values.first else { return nil }
        return (Secret(value), answer.remember)
    }

    private func askAnswer(title: String, message: String, fields: [PromptField], confirmLabel: String = "Continue",
                           rememberLabel: String?) async -> PromptAnswer? {
        let prompt = Prompt(title: title, message: message, fields: fields, confirmLabel: confirmLabel, rememberLabel: rememberLabel)
        if let autoAnswer { return autoAnswer(prompt).map { PromptAnswer(values: $0) } }
        return await withCheckedContinuation { continuation in
            queue.append((prompt, continuation))
            showNext()
        }
    }

    func submit() {
        guard let prompt = current else { return }
        finish(returning: PromptAnswer(values: prompt.fields.map(\.value), remember: prompt.remember && prompt.rememberLabel != nil))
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

    private func finish(returning answer: PromptAnswer?) {
        let continuation = self.continuation
        self.continuation = nil
        current = nil
        continuation?.resume(returning: answer)
        showNext()
    }
}
