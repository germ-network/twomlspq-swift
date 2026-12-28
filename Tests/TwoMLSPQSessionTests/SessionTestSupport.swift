import Foundation
import MLSCodec
import MLSCombiner
import MLSCrypto
import MLSProfileRFC9420
import SecretBytes
import Testing
import TwoMLSPQCrypto

@testable import TwoMLSPQSession

/// Shared scaffolding for the session tests: identity generation and a
/// two-party establishment helper, mirroring `CombinerTestSupport`'s
/// `member(...)`/`establishedPair(...)` shape one layer up.
@available(iOS 26, macOS 26, *)
enum SessionTestSupport {
	static func creatorLeafIsAsFounded(_ group: MLS.RFC9420.Group) throws -> Bool {
		let creator = try #require(try group.leafNode(at: MLS.LeafIndex(value: 0)))
		guard case .keyPackage = creator.source else { return false }
		return true
	}

	/// Force-unwrapped deliberately, unlike the rest of this pass's
	/// `try #require(...)` conversions: this is a one-time, process-wide
	/// fixture that virtually every test in the target depends on (400+ call
	/// sites). If `.curve25519ChaCha` — a compile-time-constant, always-valid
	/// suite — ever failed to resolve here, every test would be broken
	/// anyway; crashing immediately at first access is more useful than
	/// threading `throws` through hundreds of unrelated call sites for a
	/// failure mode that, if it ever happened, would take down the whole
	/// suite regardless.
	static let classicalProvider: any MLS.CipherSuiteProvider = {
		SwiftCryptoProvider().cipherSuiteProvider(for: .curve25519ChaCha)!
	}()
	static let pqProvider = MLKEM768CipherSuiteProvider()

	/// A fixed host clock: every KeyPackage the tests mint spans 0..max, so
	/// any fixed time passes the lifetime check; tests that exercise
	/// lifetimes mint their own bounds around it.
	static let now = Date(timeIntervalSince1970: 1_800_000_000)

	/// `keyPackage` with its leaf lifetime replaced and both signatures
	/// redone under `signingKey`, so only the lifetime differs from a
	/// genuine KeyPackage.
	static func keyPackage(
		_ keyPackage: MLS.RFC9420.KeyPackage, notBefore: UInt64, notAfter: UInt64,
		signingKey: MLS.SignatureSecretKey, provider: any MLS.CipherSuiteProvider
	) throws -> MLS.RFC9420.KeyPackage {
		var result = keyPackage
		result.leafNode.source = .keyPackage(
			.init(notBefore: notBefore, notAfter: notAfter))
		result.leafNode.signature = try MLS.signWithLabel(
			provider, privateKey: signingKey, label: "LeafNodeTBS",
			content: try result.leafNode.toBeSigned(placement: .keyPackage))
		result.signature = try MLS.signWithLabel(
			provider, privateKey: signingKey, label: "KeyPackageTBS",
			content: try result.toBeSigned())
		return result
	}

	/// A KeyPackage encoding, minted with no extensions, spliced to carry the
	/// same extension type twice. `KeyPackage.encode` refuses duplicates, so
	/// the splice is by hand: it relies on the layout's tail being the empty
	/// extensions vector then a 64-byte Ed25519 signature (`0x40 0x40` varint
	/// prefix). Decoding fails before any signature check.
	static func keyPackageEncodingWithDuplicateExtensionType(
		_ encoded: Data
	) throws -> Data {
		let tail = 1 + 2 + 64
		let index = try #require(encoded.count >= tail ? encoded.count - tail : nil)
		try #require(Array(encoded[index...].prefix(3)) == [0x00, 0x40, 0x40])
		let entry: [UInt8] = [0xF0, 0x00, 0x00]
		var result = Data(encoded[..<index])
		result.append(UInt8(entry.count * 2))
		result.append(contentsOf: entry + entry)
		result.append(encoded[(index + 1)...])
		return result
	}

	static func identity(
		_ name: String, profile: SessionProfile = .deployedCompatible
	) throws -> TwoMLSIdentity {
		try TwoMLSIdentity.generate(
			clientID: Data(name.utf8), classicalProvider: classicalProvider,
			pqProvider: pqProvider,
			advertising: profile == .correct ? SessionProfile.recognized : [])
	}

	/// A principal minting either the frozen deployed-compatible profile
	/// (the suite default, matching the engine's own default) or, opted
	/// in, the correct profile.
	static func principal(
		_ name: String, profile: SessionProfile = .deployedCompatible
	) throws -> Principal {
		try Principal.generate(
			clientID: Data(name.utf8), classicalProvider: classicalProvider,
			pqProvider: pqProvider, advertisesCorrectProfile: profile == .correct)
	}

	/// Alice initiates to Bob's freshly-minted invitation, Bob receives. Bob
	/// is established immediately; Alice becomes established only once she
	/// processes Bob's first inbound frame (see `establishedAndExchanged`).
	/// Both identities are returned too — needed by tests that reach for a
	/// peer's own join credentials (e.g. the cross-party PSK binding proof);
	/// each is the fresh leaf bundle `Principal`/`Invitation` minted for
	/// this session (`session.identity`), not the principal itself.
	static func established(
		alice aliceName: String = "alice", bob bobName: String = "bob",
		profile: SessionProfile = .deployedCompatible
	)
		throws -> (
			alice: TwoMLSSession, bob: TwoMLSSession, aliceIdentity: TwoMLSIdentity,
			bobIdentity: TwoMLSIdentity, welcomeA: Data, welcomeB: Data
		)
	{
		let alicePrincipal = try principal(aliceName, profile: profile)
		let bobPrincipal = try principal(bobName, profile: profile)
		var (invitation, _) = try bobPrincipal.generateInvitation(lastResort: true)
		guard let theirCombinerKP = invitation.combinerKeyPackage else {
			throw TwoMLSError.invitationSpent
		}

		let initiated = try TwoMLSSession.initiate(
			principal: alicePrincipal, their: theirCombinerKP,
			now: SessionTestSupport.now)
		let spawnToken = classicalProvider.randomBytes(16)
		let received = try invitation.receive(
			welcome: initiated.welcome,
			theirClassicalKeyPackage: initiated.session.identity.keyPackage.classical,
			bootstrapKPCommitment: try initiated.session.bootstrapKPCommitment(),
			spawnToken: spawnToken, now: SessionTestSupport.now)

		return (
			alice: initiated.session, bob: received.session,
			aliceIdentity: initiated.session.identity,
			bobIdentity: received.session.identity, welcomeA: initiated.welcome,
			welcomeB: received.session.currentStaple
		)
	}

	/// `established()`, plus Bob's first frame (a no-op app message) delivered
	/// to Alice, so both sides are `isEstablished` — matching the reference's
	/// "initiator established only once it has received the acceptor's first
	/// frame" ordering.
	/// `established()`'s born-dedicated analogue — Bob receives
	/// under a fresh `newClientID`, so his session founds Group_B under a
	/// dedicated principal D distinct from the invitation identity, and owes
	/// the signed handoff envelope. `invitationClientID` is Bob's
	/// invitation identity's own clientID (== `bobName`, `TwoMLSIdentity.
	/// generate`'s `clientID` param passed straight through by
	/// `Principal.generateInvitation`) — the id `bob.leafKeys.recvClassical`
	/// still presents as `current` until the recv-leaf catch-up.
	static func establishedDedicated(
		alice aliceName: String = "alice", bob bobName: String = "bob",
		dedicatedClientID: Data = Data("bob-dedicated".utf8),
		profile: SessionProfile = .deployedCompatible
	) throws -> (
		alice: TwoMLSSession, bob: TwoMLSSession, aliceIdentity: TwoMLSIdentity,
		invitationClientID: Data, dedicatedClientID: Data
	) {
		let alicePrincipal = try principal(aliceName, profile: profile)
		let bobPrincipal = try principal(bobName, profile: profile)
		var (invitation, _) = try bobPrincipal.generateInvitation(lastResort: true)
		guard let theirCombinerKP = invitation.combinerKeyPackage else {
			throw TwoMLSError.invitationSpent
		}

		let initiated = try TwoMLSSession.initiate(
			principal: alicePrincipal, their: theirCombinerKP,
			now: SessionTestSupport.now)
		let spawnToken = classicalProvider.randomBytes(16)
		let received = try invitation.receive(
			welcome: initiated.welcome,
			theirClassicalKeyPackage: initiated.session.identity.keyPackage.classical,
			bootstrapKPCommitment: try initiated.session.bootstrapKPCommitment(),
			spawnToken: spawnToken, now: SessionTestSupport.now,
			newClientID: dedicatedClientID)

		return (
			alice: initiated.session, bob: received.session,
			aliceIdentity: initiated.session.identity,
			invitationClientID: Data(bobName.utf8), dedicatedClientID: dedicatedClientID
		)
	}

	/// `establishedDedicated()` taken through the install/standalone/approve
	/// dance: install the envelope, deliver the welcome standalone, and
	/// approve it — landing both parties established (not yet
	/// `isFullyEstablished`; no §A.3 bootstrap has run). Shared by
	/// `BornDedicatedTests` and any other suite needing a born-dedicated
	/// starting point.
	static func establishedDedicatedAndApproved(
		dedicatedClientID: Data = Data("bob-dedicated".utf8),
		profile: SessionProfile = .deployedCompatible
	) throws -> (
		alice: TwoMLSSession, bob: TwoMLSSession, invitationClientID: Data,
		dedicatedClientID: Data, envelope: Data
	) {
		var (alice, bob, _, invitationClientID, resolvedDedicatedClientID) =
			try establishedDedicated(
				dedicatedClientID: dedicatedClientID, profile: profile)
		let envelope = Data("fake-signed-handoff".utf8)
		_ = try bob.installEstablishmentEnvelope(envelope)
		let standalone = try #require(try bob.standaloneWelcome())
		let opened = try #require(try alice.openIncoming(standalone))
		guard case .pendingEstablishment = try alice.processIncoming(opened.frame) else {
			Issue.record("expected a pause on the un-approved 0x0B")
			throw TwoMLSError.notEstablished
		}
		let (envelopeBytes, welcomeBytes) = try Frames.decodeEstablishmentHandoff(
			bob.currentStaple)
		guard
			case .joined = try alice.processIncomingApproved(
				opened.frame,
				approvedEnvelopeDigest: try classicalProvider.hash(envelopeBytes),
				approvedWelcomeDigest: try classicalProvider.hash(welcomeBytes),
				expectedCreator: resolvedDedicatedClientID)
		else {
			Issue.record("expected .joined on the approved re-feed")
			throw TwoMLSError.notEstablished
		}
		return (
			alice: alice, bob: bob, invitationClientID: invitationClientID,
			dedicatedClientID: resolvedDedicatedClientID, envelope: envelope
		)
	}

	/// A pair driven through `rounds` full send → fold → commit rounds, plus,
	/// after each round, a checkpoint archive of the initiator and the
	/// acceptor's frame from that round. Restoring the initiator to an early
	/// checkpoint while the acceptor stays current-era is the behind-restore
	/// fixture the epoch-desync and addressed-to-invitation receive tests need.
	/// `bobSendEpochs[i]` is the acceptor send-group epoch `bobFrames[i]`'s app
	/// was protected at — the epoch the carried-epoch assertions compare to.
	static func behindRestoreFixture(rounds: Int = 6) throws -> (
		alice: TwoMLSSession, bob: TwoMLSSession,
		aliceCheckpoints: [SecretArchive], bobFrames: [Data],
		bobSendEpochs: [UInt64]
	) {
		var (alice, bob) = try establishedAndExchanged()
		var aliceCheckpoints: [SecretArchive] = []
		var bobFrames: [Data] = []
		var bobSendEpochs: [UInt64] = []
		for round in 0..<rounds {
			_ = try bob.prepareToEncrypt()
			let bobFrame = try bob.encrypt(Data("b\(round)".utf8)).frame
			bobFrames.append(bobFrame)
			bobSendEpochs.append(try #require(bob.sendGroup).classical.context.epoch)
			let saw = try alice.processIncomingDecrypted(bobFrame)
			_ = try alice.queueProposal(digest: saw.queuedProposal.digest)
			_ = try alice.prepareToEncrypt()
			let aliceFrame = try alice.encrypt(Data("a\(round)".utf8)).frame
			let folded = try bob.processIncomingDecrypted(aliceFrame)
			_ = try bob.queueProposal(digest: folded.queuedProposal.digest)
			aliceCheckpoints.append(try alice.makeSessionArchive(kind: .checkpoint))
		}
		return (alice, bob, aliceCheckpoints, bobFrames, bobSendEpochs)
	}

	/// Restore one session from a checkpoint (`SessionArchiveTests` covers the
	/// app-seal boundary a real caller crosses; these tests exercise the receive
	/// path off a restored session).
	static func restore(checkpoint: SecretArchive) throws -> TwoMLSSession {
		try TwoMLSSession.restore(
			core: nil, checkpoint: checkpoint,
			classicalProvider: classicalProvider, pqProvider: pqProvider)
	}

	static func establishedAndExchanged(
		alice aliceName: String = "alice", bob bobName: String = "bob",
		profile: SessionProfile = .deployedCompatible
	) throws -> (alice: TwoMLSSession, bob: TwoMLSSession) {
		var (alice, bob, _, _, _, _) = try established(
			alice: aliceName, bob: bobName, profile: profile)
		_ = try bob.prepareToEncrypt()
		let frame = try bob.encrypt(Data("bob-hello".utf8)).frame
		_ = try alice.processIncomingDecrypted(frame)
		return (alice: alice, bob: bob)
	}

	/// An own Update whose HPKE pair `session.recvGroup.classical` NEVER
	/// holds — no write-back to `session` at all, unlike
	/// `RotationTests.authorRotatingUpd`/`DeployedStateTests.
	/// handBuiltUnframedOwnOffer`, which both stage their fresh key into
	/// `leafKeys`. This is the shape the own-offer window's caller-supplied-
	/// `leafSecret` branch (`insertMigratedOwnUpdate`) actually exercises: a
	/// migrated session's snapshot never carries these pairs, so production
	/// resolution runs on the secret the window blob itself supplies, not on
	/// anything the group already has. Built entirely from public swift-mls
	/// API: a fresh X25519 pair, a self-signed `LeafNode(source: .update)`,
	/// framed and verified on a scratch `ProposalStore` so the caller gets
	/// both the wire bytes and the bare proposal/ref/secret needed for a
	/// `MigratedOwnOffer`.
	static func knownSecretOwnOffer(in session: TwoMLSSession) throws -> (
		framedMessage: Data, ref: Data, bareProposal: Data, leafSecret: SecretBytes,
		epoch: UInt64, groupID: Data, senderLeafIndex: UInt32
	) {
		let provider = classicalProvider
		let throwaway = try #require(session.recvGroup)
		var group = throwaway.classical
		let current = try TwoMLSSession.ownLeaf(of: group)
		let (hpkeSecret, hpkePublic) = try provider.hpkeGenerateKeyPair()
		var leaf = MLS.RFC9420.LeafNode(
			encryptionKey: hpkePublic, signatureKey: current.signatureKey,
			credential: current.credential, capabilities: current.capabilities,
			source: .update, extensions: current.extensions, signature: Data())
		let tbs = try leaf.toBeSigned(
			placement: .inGroup(
				groupID: group.context.groupID, leafIndex: group.myLeafIndex))
		leaf.signature = try MLS.signWithLabel(
			provider, privateKey: try session.recvClassicalSigningKey(),
			label: "LeafNodeTBS", content: tbs)
		// A throwaway `proposeUpdate` call, only to get a correctly-shaped
		// sender for the hand-built `FramedContent` below — its own Update
		// leaf/keys are discarded.
		let template = try group.proposeUpdate(
			provider,
			sign: MLS.RFC9420.signingClosure(
				provider, try session.recvClassicalSigningKey()),
			framing: .publicMessage
		).message
		guard case .publicMessage(let templatePub) = template else {
			throw TwoMLSError.malformedSideBandMessage
		}
		let content = MLS.RFC9420.FramedContent(
			groupID: group.context.groupID, epoch: group.context.epoch,
			sender: templatePub.content.sender, authenticatedData: Data(),
			content: .proposal(.update(leaf)))
		let pub = try MLS.RFC9420.protectPublic(
			provider, content: content, groupContext: group.context,
			confirmationTag: nil,
			signingKey: try session.recvClassicalSigningKey(),
			membershipKey: group.epoch.membershipKey)
		var scratch = MLS.RFC9420.ProposalStore()
		let verified = try group.verifying(provider, proposal: pub)
		let ref = try scratch.insert(verified, provider)
		let bare = try withDeployedWireConventions {
			try MLS.RFC9420.Proposal.update(leaf).mlsEncoded()
		}
		return (
			try MLS.RFC9420.Message.publicMessage(pub).mlsEncoded(), ref.data, bare,
			hpkeSecret.data, group.context.epoch, group.context.groupID,
			group.myLeafIndex.value
		)
	}

	/// Drives whatever PQ round the turn-holder (`initiator`) currently
	/// holds opens on its next send — an A.4 ratchet or an A.5 re-key,
	/// dispatched by the parked leg's own shape (`pqInflight`, since
	/// `pqPendingOutbound()` returns a header-sealed frame, not the raw
	/// tagged one) — through the responder's reply and the initiator's
	/// discharge, exactly as
	/// `ReciprocalCatchUpConformanceTests.driveOneA4Round` does for the
	/// A.4-only case. Returns the opening leg's own tag (`Frames.pqEKTag`
	/// or `Frames.pqRekeyUpdTag`), so a caller can assert which round
	/// actually opened.
	@discardableResult
	static func drivePQRound(
		initiator: inout TwoMLSSession, responder: inout TwoMLSSession,
		sourceLocation: SourceLocation = #_sourceLocation
	) throws -> UInt8 {
		_ = try initiator.prepareToEncrypt()
		_ = try initiator.encrypt(Data("pq-round-probe".utf8))
		let openFrame = try #require(
			initiator.pqPendingOutbound(), sourceLocation: sourceLocation)
		let tag: UInt8
		switch initiator.pqInflight {
		case .some(.initiating):
			tag = Frames.pqEKTag
			let ctFrame = try responder.pqRatchetRespond(openFrame).frame
			_ = try initiator.pqRatchetBind(ctFrame)
		case .some(.rekeyInitiated):
			tag = Frames.pqRekeyUpdTag
			let commitFrame = try responder.pqRekeyRespond(openFrame).frame
			_ = try initiator.pqRekeyApply(commitFrame)
		default:
			Issue.record(
				"drivePQRound: unexpected pqInflight \(String(describing: initiator.pqInflight))",
				sourceLocation: sourceLocation)
			throw TwoMLSError.sessionNotReady
		}
		let discharge = try initiator.prepareToEncrypt()
		#expect(discharge.didCommit, sourceLocation: sourceLocation)
		let boundFrame = try initiator.encrypt(Data("pq-round-discharge".utf8)).frame
		_ = try responder.processIncomingDecrypted(
			boundFrame, sourceLocation: sourceLocation)
		return tag
	}

	/// Frames `payload` as a real `§A.4` side-band leg with inner `tag` on
	/// `session`'s send-classical group — exactly as `stageRatchet` does, but
	/// with a caller-chosen payload, so a test can hand a peer a leg the
	/// engine itself would never mint (a malformed EK, or a leg from a side
	/// that is not supposed to be sending one yet).
	@available(iOS 26, macOS 26, *)
	static func mintPQLeg(from session: inout TwoMLSSession, tag: UInt8, payload: Data) throws
		-> Data
	{
		var send = try #require(session.sendGroup)
		let inner = Frames.encodePQLegContent(tag: tag, payload: payload)
		let pm = try send.classical.protect(
			session.classicalProvider, applicationData: inner,
			authenticatedData: Data(),
			signingKey: try session.sendClassicalSigningKey())
		session.sendGroup = send
		return Frames.encodePQLeg(
			tag: tag,
			messageBytes: try MLS.RFC9420.Message.privateMessage(pm).mlsEncoded())
	}
}

/// `processIncoming` now returns the 4-case `IncomingResult`
/// instead of a bare `DecryptResult` — this mechanically migrates the
/// hundreds of pre-existing call sites that only ever cared about the
/// everyday `0x03` app-frame path. Fails the test (via `Issue.record`, not a
/// thrown error) on any other case, since none of those call sites expect
/// one.
@available(iOS 26, macOS 26, *)
extension TwoMLSSession {
	mutating func processIncomingDecrypted(
		_ inbound: Data, sourceLocation: SourceLocation = #_sourceLocation
	) throws -> DecryptResult {
		switch try processIncoming(inbound) {
		case .decrypted(let result):
			return result
		case .joined, .pendingEstablishment, .ignored, .preEstablishment:
			Issue.record(
				"expected .decrypted, got a non-decrypted IncomingResult",
				sourceLocation: sourceLocation)
			throw TwoMLSError.notEstablished
		}
	}
}
