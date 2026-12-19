import Testing
@testable import VaultCore

@Test func magicIsStable() {
    #expect(VaultInfo.formatMagic == [0x53, 0x53, 0x48, 0x56, 0x4C, 0x54, 0x1A])
    #expect(VaultInfo.formatVersion == 1)
}
