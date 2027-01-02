import AppKit
import Foundation
import Observation

/// Drives the visibility of the menu bar item and, in “quit after use” mode,
/// the lifetime of the interface process. The SSH agent itself lives in a
/// separate background process, so quitting here never interrupts signing.
@MainActor
@Observable
final class MenuBarState {
    static let shared = MenuBarState()

    /// Bound to `MenuBarExtra(isInserted:)`.
    var isInserted = true

    private(set) var mode: MenuBarMode = .always
    private(set) var duration: TimeInterval = 15
    private(set) var pendingCount = 0
    /// While the agent is locked, keep the icon visible as a reminder even in
    /// an auto-hiding mode. Controlled by Settings → Menu Bar.
    private(set) var keepsVisibleWhenLocked = true
    private(set) var isLocked = false
    /// The login Keychain is locked or a legacy keychain ACL still needs an
    /// explicit user authorization. No password prompt is shown for this; the
    /// icon/banner tell the user to trigger 认证 themselves.
    private(set) var authenticationRequired = false
    /// Both the background agent and the in-process fallback are unable to
    /// serve signing while the user expects an agent. The menu bar icon is
    /// forced visible so the failure and a way to quit are always reachable.
    private(set) var unavailable = false
    /// Any agent error that needs the user (failed background-agent
    /// replacement, login-item error, daemon error while a fallback serves).
    /// Errors outrank hidden menu-bar modes: normal operation stays hidden,
    /// but an error always reveals the icon until it is resolved.
    private(set) var hasError = false

    private var needsAttention: Bool { isLocked || authenticationRequired }
    private var pinnedByAttention: Bool {
        unavailable || hasError || (needsAttention && keepsVisibleWhenLocked)
    }

    /// True while the icon is being kept visible by a lock/auth reminder or an
    /// error. Closing windows must not silently terminate the UI in this state.
    var isPinnedByAttention: Bool { pinnedByAttention }

    /// The icon is shown when the current mode wants it, while the agent is
    /// locked / unauthenticated and the reminder setting is on, or whenever
    /// the agent is unavailable or has an error.
    var isVisible: Bool {
        Self.isVisible(
            inserted: isInserted,
            locked: isLocked,
            keepsVisibleWhenLocked: keepsVisibleWhenLocked,
            authenticationRequired: authenticationRequired,
            unavailable: unavailable,
            hasError: hasError
        )
    }

    nonisolated static func isVisible(
        inserted: Bool,
        locked: Bool,
        keepsVisibleWhenLocked: Bool,
        authenticationRequired: Bool = false,
        unavailable: Bool = false,
        hasError: Bool = false
    ) -> Bool {
        unavailable
            || hasError
            || inserted
            || ((locked || authenticationRequired) && keepsVisibleWhenLocked)
    }

    /// Supplied by AppModel: true when it is safe to terminate the UI process.
    @ObservationIgnored var canQuit: (() -> Bool)?

    @ObservationIgnored private var hideTask: Task<Void, Never>?
    @ObservationIgnored private var menuOpen = false

    private init() {}

    func configure(
        mode: MenuBarMode,
        duration: TimeInterval,
        keepsVisibleWhenLocked: Bool = true
    ) {
        let modeChanged = self.mode != mode
        let durationChanged = abs(self.duration - duration) > 0.01
        let reminderChanged = self.keepsVisibleWhenLocked != keepsVisibleWhenLocked
        self.mode = mode
        self.duration = min(max(duration, 5), 300)
        self.keepsVisibleWhenLocked = keepsVisibleWhenLocked
        if mode == .always {
            hideTask?.cancel()
            hideTask = nil
            isInserted = true
            return
        }
        if unavailable || hasError {
            hideTask?.cancel()
            hideTask = nil
            return
        }
        // Unrelated settings changes call configure() with identical values;
        // never reveal a currently hidden icon for them.
        guard modeChanged || durationChanged || reminderChanged else { return }
        // Changing the lock reminder while locked/unauthenticated takes effect
        // immediately; otherwise it is a no-op for visibility.
        if reminderChanged {
            if needsAttention {
                if pinnedByAttention {
                    hideTask?.cancel()
                    hideTask = nil
                } else if isInserted {
                    scheduleIdle()
                }
            }
            return
        }
        guard isInserted else { return }
        if Self.shouldScheduleIdle(
            modeChanged: modeChanged,
            durationChanged: durationChanged,
            isInserted: isInserted
        ) {
            scheduleIdle()
        }
    }

    /// Called by AppModel whenever the agent lock state changes.
    func setLocked(_ locked: Bool) {
        guard isLocked != locked else { return }
        isLocked = locked
        updateAttentionReminder()
    }

    /// Called by AppModel when the Keychain access probe changes.
    func setAuthenticationRequired(_ required: Bool) {
        guard authenticationRequired != required else { return }
        authenticationRequired = required
        updateAttentionReminder()
    }

    /// Called by AppModel when neither the background agent nor the in-process
    /// fallback can serve signing.
    func setUnavailable(_ unavailable: Bool) {
        guard self.unavailable != unavailable else { return }
        self.unavailable = unavailable
        updateAttentionReminder()
    }

    /// Called by AppModel for any agent error that should outrank hidden
    /// menu-bar modes while it remains unresolved.
    func setError(_ hasError: Bool) {
        guard self.hasError != hasError else { return }
        self.hasError = hasError
        updateAttentionReminder()
    }

    private func updateAttentionReminder() {
        if pinnedByAttention {
            // Pause any pending hide or auto-quit so the reminder cannot
            // disappear (or terminate the interface) while attention is needed.
            hideTask?.cancel()
            hideTask = nil
        } else {
            // Resume the normal auto-hide/auto-quit schedule after recovery.
            scheduleIdle()
        }
    }

    /// Pure decision used by `configure`; kept separate so the transition from
    /// “always” to an auto-hide mode is covered by a unit test.
    nonisolated static func shouldScheduleIdle(
        modeChanged: Bool,
        durationChanged: Bool,
        isInserted: Bool
    ) -> Bool {
        isInserted && (modeChanged || durationChanged)
    }

    /// Called for sign requests, menu bar interaction, settings changes and
    /// other events that deserve a visible icon.
    func noteActivity() {
        guard mode != .always else {
            isInserted = true
            return
        }
        reveal()
    }

    func updatePending(_ count: Int) {
        pendingCount = count
        if count > 0 {
            noteActivity()
        } else {
            scheduleIdle()
        }
    }

    func setMenuOpen(_ open: Bool) {
        menuOpen = open
        if open {
            noteActivity()
        } else {
            scheduleIdle()
        }
    }

    private func reveal() {
        hideTask?.cancel()
        isInserted = true
        scheduleIdle()
    }

    private func scheduleIdle() {
        hideTask?.cancel()
        guard mode != .always else { return }
        let seconds = duration
        let mode = mode
        hideTask = Task { [weak self] in
            try? await Task.sleep(nanoseconds: UInt64(seconds * 1_000_000_000))
            guard !Task.isCancelled, let self else { return }
            // The reminder owns visibility now; setLocked(false) /
            // setAuthenticationRequired(false) / setUnavailable(false)
            // resumes this schedule.
            guard !self.pinnedByAttention else { return }
            guard !self.menuOpen, self.pendingCount == 0 else {
                self.scheduleIdle()
                return
            }
            self.isInserted = false
            guard mode == .quitAfterUse else { return }
            guard self.canQuit?() ?? true else {
                // The background agent is not available, so quitting would
                // stop the only running agent. Keep the UI process alive and
                // re-check after the next idle interval.
                self.isInserted = true
                self.scheduleIdle()
                return
            }
            NSApp.terminate(nil)
        }
    }
}
