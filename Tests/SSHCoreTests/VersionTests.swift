import Testing
@testable import SSHCore

@Test func linksExpectedLibssh2() {
    #expect(LibSSH2.version == "1.11.1")
}
