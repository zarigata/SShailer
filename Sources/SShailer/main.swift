import Foundation
import SSHCore
import VaultCore

// Temporary smoke-test entry point; replaced by the SwiftUI app in Phase 1.
print("libssh2", LibSSH2.version)
print("vault magic", VaultInfo.formatMagic, "v\(VaultInfo.formatVersion)")
