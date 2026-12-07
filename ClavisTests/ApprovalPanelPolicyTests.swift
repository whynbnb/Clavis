import XCTest
@testable import Clavis

@MainActor
final class ApprovalPanelPolicyTests: XCTestCase {
    private func makeModel(
        policy: KeyAccessPolicy,
        kind: KeyKind = .softwareEd25519,
        duration: TimeInterval = 300
    ) -> ApprovalPanelModel {
        let record = KeyRecord(
            name: "Test",
            kind: kind,
            publicKeyBlob: Data([0]),
            protection: kind == .yubikeyPIV ? .userPresence : .none,
            accessPolicy: policy
        )
        let client = ClientIdentity(
            pid: 1,
            uid: getuid(),
            executablePath: "/usr/bin/ssh",
            signingIdentifier: nil,
            teamIdentifier: nil
        )
        let request = SignRequest(
            record: record,
            client: client,
            data: Data("payload".utf8),
            flags: 0
        )
        return ApprovalPanelModel(request: request, timeout: 60, sessionGrantDuration: duration)
    }

    func testAskPolicyKeepsOneTimePrimaryAndTimedSecondary() {
        let model = makeModel(policy: .ask)
        XCTAssertEqual(model.primaryTitle, L10n.t("允许一次"))
        XCTAssertFalse(model.primaryRemembers)
        XCTAssertTrue(model.showsTimedButton)
        XCTAssertFalse(model.showsOnceButton)
        XCTAssertNil(model.policyHint)
    }

    func testSessionPolicyMakesReuseThePrimaryAction() {
        let model = makeModel(policy: .allowSession)
        XCTAssertEqual(model.primaryTitle, L10n.t("允许并复用（%@）", L10n.minutes(5)))
        XCTAssertTrue(model.primaryRemembers)
        XCTAssertFalse(model.showsTimedButton)
        XCTAssertTrue(model.showsOnceButton)
        XCTAssertEqual(model.policyHint, L10n.t("本次允许后，同一客户端在 %@内不再询问。", L10n.minutes(5)))
    }

    func testSessionPolicyWithoutDurationFallsBackToOnce() {
        let model = makeModel(policy: .allowSession, duration: 0)
        XCTAssertEqual(model.primaryTitle, L10n.t("允许一次"))
        XCTAssertFalse(model.primaryRemembers)
        XCTAssertFalse(model.showsOnceButton)
        XCTAssertFalse(model.showsTimedButton)
        XCTAssertEqual(model.policyHint, L10n.t("「会话复用」当前在设置中关闭；本次只会允许这一次。"))
    }

    func testUntilQuitPolicyUsesRunPrimaryAction() {
        let model = makeModel(policy: .allowUntilQuit, duration: 0)
        XCTAssertEqual(model.primaryTitle, L10n.t("允许（本次运行）"))
        XCTAssertTrue(model.primaryRemembers)
        XCTAssertFalse(model.showsTimedButton)
        XCTAssertTrue(model.showsOnceButton)
        XCTAssertEqual(model.policyHint, L10n.t("本次允许后，该客户端在后台 Agent 停止或锁定前不再询问。"))
    }

    func testPIVNeverOffersReuseEvenWithSilentPolicy() {
        let model = makeModel(policy: .allowSilent, kind: .yubikeyPIV)
        XCTAssertEqual(model.primaryTitle, L10n.t("允许一次"))
        XCTAssertFalse(model.primaryRemembers)
        XCTAssertFalse(model.showsOnceButton)
        XCTAssertFalse(model.showsTimedButton)
        XCTAssertEqual(model.policyHint, L10n.t("YubiKey 每次签名都需要 PIN；会话复用和不询问策略不会跳过此步骤。"))
    }

    func testClientLimitsStayBelowGlobalLimits() {
        XCTAssertLessThan(
            ApprovalCapacity.maxPendingPerClient,
            ApprovalCapacity.maxPendingPanels
        )
        XCTAssertLessThan(
            ApprovalCapacity.maxConcurrentPerClient,
            ApprovalCapacity.maxConcurrentRequests
        )
        XCTAssertTrue(ApprovalCapacity.isClientOverloaded(4, pending: true))
        XCTAssertFalse(ApprovalCapacity.isClientOverloaded(3, pending: true))
        XCTAssertTrue(ApprovalCapacity.isClientOverloaded(8, pending: false))
        XCTAssertFalse(ApprovalCapacity.isClientOverloaded(7, pending: false))
    }
}
