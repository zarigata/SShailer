import Core
import SwiftUI

/// Password / passphrase / keyboard-interactive / host-key prompt. One prompt at a time.
struct PromptSheet: View {
    @Environment(AppModel.self) private var model
    let prompt: Prompt

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            Text(prompt.title)
                .font(.headline)
            if !prompt.message.isEmpty {
                Text(prompt.message)
                    .font(.callout)
                    .textSelection(.enabled)
                    .fixedSize(horizontal: false, vertical: true)
            }
            ForEach(prompt.fields) { field in
                @Bindable var field = field
                HStack(spacing: 10) {
                    Text(field.label)
                        .frame(width: 140, alignment: .leading)
                    Group {
                        if field.secure {
                            SecureField(field.label, text: $field.value)
                        } else {
                            TextField(field.label, text: $field.value)
                        }
                    }
                    .textFieldStyle(.roundedBorder)
                    .onSubmit { model.prompts.submit() }
                }
            }
            if let rememberLabel = prompt.rememberLabel {
                Toggle(rememberLabel, isOn: model.prompts.remember)
            }
            HStack {
                Spacer()
                Button(prompt.cancelLabel) { model.prompts.cancel() }
                    .keyboardShortcut(.cancelAction)
                Button(prompt.confirmLabel) { model.prompts.submit() }
                    .keyboardShortcut(.defaultAction)
            }
        }
        .padding(22)
        .frame(width: 480)
        .interactiveDismissDisabled()
    }
}
