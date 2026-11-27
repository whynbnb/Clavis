import Foundation

/// Sections of the integrations window. The values are also used as scroll
/// anchors so the "More" menu can open a specific section.
enum IntegrationSection: String, CaseIterable, Identifiable, Hashable, Sendable {
    case terminal
    case guiApps
    case sshConfig
    case apps
    case verify

    var id: String { rawValue }
}

/// Copyable snippets shown in the integrations window. Kept free of UI and
/// path state so they can be unit tested.
enum IntegrationSnippets {
    static func shellExport(socketPath: String) -> String {
        "export SSH_AUTH_SOCK=\"\(socketPath)\""
    }

    static func launchctl(socketPath: String) -> String {
        "launchctl setenv SSH_AUTH_SOCK \"\(socketPath)\""
    }

    static func sshConfig(socketPath: String, host: String = "*") -> String {
        """
        # ~/.ssh/config
        Host \(host)
            IdentityAgent "\(socketPath)"
        """
    }

    static let listKeys = "ssh-add -l"
    static let testGitHub = "ssh -T git@github.com"
}
