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

    /// Supplied by AppModel: true when it is safe to terminate the UI process.
    @ObservationIgnored var canQuit: (() -> Bool)?

    @ObservationIgnored private var hideTask: Task<Void, Never>?
    @ObservationIgnored private var menuOpen = false

    private init() {}

    func configure(mode: MenuBarMode, duration: TimeInterval) {
        let modeChanged = self.mode != mode
        let durationChanged = abs(self.duration - duration) > 0.01
        self.mode = mode
        self.duration = min(max(duration, 5), 300)
        if mode == .always {
            hideTask?.cancel()
            hideTask = nil
            isInserted = true
            return
        }
        // Modes 2/3 show a short status window on launch/activity. Keep an
        // already visible icon visible, but (re)arm the hide timer whenever the
        // mode or duration changes.
        guard !isInserted else {
            if Self.shouldScheduleIdle(
                modeChanged: modeChanged,
                durationChanged: durationChanged,
                isInserted: isInserted
            ) {
                scheduleIdle()
            }
            return
        }
        reveal()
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
