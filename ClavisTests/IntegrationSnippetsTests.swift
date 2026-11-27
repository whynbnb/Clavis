import XCTest
@testable import Clavis

final class IntegrationSnippetsTests: XCTestCase {
    private let socketPath = "/Users/test/Library/Application Support/Clavis/agent.sock"

    func testShellExportQuotesPathWithSpaces() {
        XCTAssertEqual(
            IntegrationSnippets.shellExport(socketPath: socketPath),
            "export SSH_AUTH_SOCK=\"/Users/test/Library/Application Support/Clavis/agent.sock\""
        )
    }

    func testLaunchctlCommandQuotesPathWithSpaces() {
        XCTAssertEqual(
            IntegrationSnippets.launchctl(socketPath: socketPath),
            "launchctl setenv SSH_AUTH_SOCK \"/Users/test/Library/Application Support/Clavis/agent.sock\""
        )
    }

    func testSSHConfigUsesIdentityAgentAndQuotedPath() {
        let config = IntegrationSnippets.sshConfig(socketPath: socketPath)
        XCTAssertTrue(config.contains("Host *"))
        XCTAssertTrue(config.contains("IdentityAgent \"\(socketPath)\""))
    }

    func testSSHConfigSupportsSpecificHost() {
        let config = IntegrationSnippets.sshConfig(socketPath: socketPath, host: "github.com")
        XCTAssertTrue(config.contains("Host github.com"))
        XCTAssertTrue(config.contains("IdentityAgent \"\(socketPath)\""))
    }
}
