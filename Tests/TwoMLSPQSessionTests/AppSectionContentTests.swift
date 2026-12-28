import Foundation
import MLSCodec
import MLSCrypto
import MLSProfileRFC9420
import Testing

@testable import TwoMLSPQSession

@Suite("A handshake message in place of an application message")
struct AppSectionContentTests {
	enum Handshake: CaseIterable { case proposal, commit }

	@available(iOS 26, macOS 26, *)
	private func privateMessage(
		_ handshake: Handshake, from sender: TwoMLSSession
	) throws -> Data {
		let provider = SessionTestSupport.classicalProvider
		let signingKey = try sender.sendClassicalSigningKey()
		var group = try #require(sender.sendGroup).classical
		switch handshake {
		case .proposal:
			let sent = try group.proposeUpdate(
				provider, signingKey: signingKey, framing: .privateMessage)
			return try sent.message.mlsEncoded()
		case .commit:
			let sent = try group.commit(
				provider, proposals: [], signingKey: signingKey,
				randomness: .generate(provider),
				lifetimeCheck: .at(SessionTestSupport.now), framing: .privateMessage
			)
			return try sent.message.mlsEncoded()
		}
	}

	@available(iOS 26, macOS 26, *)
	@Test(
		"A message frame carrying one is rejected, and the real frame still decrypts",
		arguments: Handshake.allCases)
	func messageFrame(_ handshake: Handshake) throws {
		var (alice, bob) = try SessionTestSupport.establishedAndExchanged()
		_ = try alice.prepareToEncrypt()
		let frame = try alice.encrypt(Data("hello".utf8)).frame
		let real = try Frames.decodeMessageFrame(bob.openOrRaw(frame))
		let forged = Frames.encodeMessageFrame(
			staple: real.staple, proposal: real.proposal,
			app: try privateMessage(handshake, from: alice))

		#expect(throws: TwoMLSError.unprotectedContentNotApplication) {
			try bob.processIncoming(forged)
		}
		#expect(
			try bob.processIncomingDecrypted(frame).applicationMessage
				== Data("hello".utf8))
	}

	@available(iOS 26, macOS 26, *)
	@Test(
		"A pre-establishment staple carrying one is rejected, and a real one still decrypts",
		arguments: Handshake.allCases)
	func preEstablishmentStaple(_ handshake: Handshake) throws {
		var (alice, bob, _, _, _, _) = try SessionTestSupport.established()
		let forged = Frames.encodePreEstablishmentApp(
			try privateMessage(handshake, from: alice))

		#expect(throws: TwoMLSError.unprotectedContentNotApplication) {
			try bob.processIncoming(forged)
		}

		_ = try alice.prepareToEncrypt()
		var real = try #require(alice.sendGroup).classical
		let app = try real.protect(
			SessionTestSupport.classicalProvider, applicationData: Data("hello".utf8),
			signingKey: try alice.sendClassicalSigningKey())
		let staple = Frames.encodePreEstablishmentApp(
			try MLS.RFC9420.Message.privateMessage(app).mlsEncoded())
		guard case .preEstablishment(let message) = try bob.processIncoming(staple) else {
			Issue.record("expected .preEstablishment")
			return
		}
		#expect(message.applicationMessage == Data("hello".utf8))
	}

	@available(iOS 26, macOS 26, *)
	@Test func applicationMessageForAnotherGroupIsNotReportedAsHandshake() throws {
		var (_, bob, _, _, _, _) = try SessionTestSupport.established()
		var (stranger, _, _, _, _, _) = try SessionTestSupport.established()
		_ = try stranger.prepareToEncrypt()
		var other = try #require(stranger.sendGroup).classical
		let app = try other.protect(
			SessionTestSupport.classicalProvider, applicationData: Data("hello".utf8),
			signingKey: try stranger.sendClassicalSigningKey())
		let forged = Frames.encodePreEstablishmentApp(
			try MLS.RFC9420.Message.privateMessage(app).mlsEncoded())

		do {
			_ = try bob.processIncoming(forged)
			Issue.record("expected a throw")
		} catch MLS.RFC9420.GroupError.wrongGroup {
		} catch {
			Issue.record("unexpected \(error)")
		}
	}
}
