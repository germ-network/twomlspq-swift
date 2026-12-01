import Foundation
import MLSCodec
import MLSCombiner
import MLSCrypto
import MLSProfileRFC9420
import SecretBytes
import Testing
import TwoMLSPQCrypto

@testable import TwoMLSPQSession

/// §A.5 mechanical re-key (Chunk 1 — no credential rotation): a standalone
/// `updatePath` Commit′ on ONE PQ group, ending in the reused A.4/A.3 bind.
/// Cast by turn: INITIATOR = the turn-holder, COMMITTER = the peer; the
/// re-keyed group is the committer's send-PQ (= the initiator's recv-PQ
/// mirror). Reuses `RatchetTests.fullyEstablishedTurnOnBob()`, which lands
/// with the turn on Bob — so round 1 here is **Bob-initiated**, re-keying
/// Group_A.pq (`alice.sendGroup.pq` / `bob.recvGroup.pq`), the group Alice
/// founded — not Group_B.pq, which A.3's bind already advanced.
@Suite struct RekeyTests {
	/// Drive one full mechanical §A.5 round to completion: `initiator`
	/// proposes, `committer` folds + commits, `initiator` applies + owes the
	/// bind, and the ack rides `initiator`'s next classical commit —
	/// mirroring `RatchetTests`'s own bob-initiated round.
	@available(iOS 26, macOS 26, *)
	@discardableResult
	private func driveMechanicalRekeyRound(
		initiator: inout TwoMLSSession, committer: inout TwoMLSSession
	) throws -> Bool {
		let updFrame = try initiator.pqRekeyBegin().frame
		let commitFrame = try committer.pqRekeyRespond(updFrame).frame
		_ = try initiator.pqRekeyApply(commitFrame)
		let prepared = try initiator.prepareToEncrypt()
		let boundFrame = try initiator.encrypt(Data("rekey-bound".utf8)).frame
		_ = try committer.processIncomingDecrypted(boundFrame)
		return prepared.didCommit
	}

	// MARK: - The full mechanical round

	/// The full round: Bob proposes Upd′ into his recv mirror, Alice folds
	/// it into a Commit′ on her own send-PQ (the group actually re-keyed),
	/// Bob applies it and owes the bind, Bob discharges (already
	/// licensed), and Alice applies the ack — landing the re-keyed group
	/// at the same new epoch on both sides and passing the turn back to
	/// Alice. Also proves the round-trip: an app message still works each
	/// direction afterward.
	@available(iOS 26, macOS 26, *)
	@Test func mechanicalRekeyRoundAdvancesRekeyedGroupOnBothSidesAndReturnsTurn() throws {
		var (alice, bob) = try RatchetTests.fullyEstablishedTurnOnBob()
		#expect(bob.myPQTurn)
		#expect(!alice.myPQTurn)

		let rekeyedEpochBefore = try #require(alice.sendGroup?.pq?.context.epoch)
		#expect(bob.recvGroup?.pq?.context.epoch == rekeyedEpochBefore)

		// 1: Bob (initiator) proposes Upd′ into his recv mirror.
		let updFrame = try bob.pqRekeyBegin().frame
		// Opened via `alice` (the recipient).
		#expect(alice.openOrRaw(updFrame).first == Frames.pqRekeyUpdTag)
		guard case .rekeyInitiated = bob.pqInflight else {
			Issue.record("expected bob to hold .rekeyInitiated after pqRekeyBegin")
			return
		}
		// `pqPendingOutbound()` re-seals under a fresh nonce every call, so
		// compare the OPENED plaintexts, not the sealed bytes.
		#expect(
			alice.openOrRaw(try #require(bob.pqPendingOutbound()))
				== alice.openOrRaw(updFrame))

		// 2: Alice (committer) folds it into a Commit′ on her own send-PQ —
		// the group actually being re-keyed.
		let commitFrame = try alice.pqRekeyRespond(updFrame).frame
		// Opened via `bob` (the recipient).
		#expect(bob.openOrRaw(commitFrame).first == Frames.pqRekeyCommitTag)
		guard case .rekeyResponded = alice.pqInflight else {
			Issue.record("expected alice to hold .rekeyResponded after pqRekeyRespond")
			return
		}
		#expect(alice.owedBind == nil)
		#expect(alice.sendGroup?.pq?.context.epoch == rekeyedEpochBefore + 1)

		// 3: Bob applies the Commit′, exports `S` off the rekeyed mirror,
		// and owes the classical bind.
		_ = try bob.pqRekeyApply(commitFrame)
		#expect(bob.owedBind != nil)
		#expect(bob.pqInflight == nil)
		#expect(bob.pqPendingOutbound() == nil)
		#expect(bob.recvGroup?.pq?.context.epoch == rekeyedEpochBefore + 1)

		// A bind is now owed: a further `pqRekeyBegin` must refuse.
		#expect(throws: TwoMLSError.sessionNotReady) {
			try bob.pqRekeyBegin()
		}

		// 4: Bob discharges (already licensed by Alice's earlier "bound"
		// frame from the A.3 fixture) and Alice applies the
		// `0x05` ack — re-exporting `S` off her OWN rekeyed send-PQ (the
		// `.rekeyResponded` re-export arm).
		let prepared = try bob.prepareToEncrypt()
		#expect(prepared.didCommit)
		let boundFrame = try bob.encrypt(Data("bound".utf8)).frame
		let decrypted = try alice.processIncomingDecrypted(boundFrame)
		#expect(decrypted.applicationMessage == Data("bound".utf8))

		#expect(alice.myPQTurn)
		#expect(!bob.myPQTurn)
		#expect(alice.pqInflight == nil)
		#expect(alice.pqPendingOutbound() == nil)
		#expect(alice.sendGroup?.pq?.context.epoch == rekeyedEpochBefore + 1)
		#expect(bob.recvGroup?.pq?.context.epoch == rekeyedEpochBefore + 1)
		#expect(
			bob.sendGroup?.classical.context.epoch
				== alice.recvGroup?.classical.context.epoch)

		// 5: round-trip app messages both directions still work post-rekey.
		_ = try alice.prepareToEncrypt()
		let aliceMsg = try alice.encrypt(Data("post-rekey-alice".utf8)).frame
		let fromAlice = try bob.processIncomingDecrypted(aliceMsg)
		#expect(fromAlice.applicationMessage == Data("post-rekey-alice".utf8))

		_ = try bob.prepareToEncrypt()
		let bobMsg = try bob.encrypt(Data("post-rekey-bob".utf8)).frame
		let fromBob = try alice.processIncomingDecrypted(bobMsg)
		#expect(fromBob.applicationMessage == Data("post-rekey-bob".utf8))
	}

	// MARK: - Watermark lockstep (the A.5-specific correctness test)

	/// Two back-to-back mechanical rounds with roles swapped and no
	/// intervening peer PQ commit on either mirror: round 2's committer
	/// (Bob) must skip re-exporting the cross-party PSK off the group round
	/// 1's initiator (Bob) already consumed it from at that exact epoch —
	/// and round 2's initiator (Alice) must symmetrically skip her own
	/// pre-register off the group she herself already exported from as
	/// round 1's committer. Without the `lastCrossInjectedPQ`/
	/// `lastSendPQExported` watermarks gating those exports, either side
	/// would hit `ExporterTree.ExportError.componentSecretConsumed` — this
	/// pins the SKIP (consumed-leaf) half of that correctness property; the
	/// INJECT half — the watermark correctly firing a fresh export instead
	/// of skipping — is covered separately by
	/// `testInjectRoundCompletesWithLockstepWatermarks` and
	/// `testInjectConfigTamperedApplyThenGenuineRetrySucceeds`.
	@available(iOS 26, macOS 26, *)
	@Test func secondRoundWithSwappedRolesSkipsAlreadyConsumedCrossInjection() throws {
		var (alice, bob) = try RatchetTests.fullyEstablishedTurnOnBob()

		// Round 1: Bob initiates (re-keys Group_A.pq, alice's send-PQ).
		#expect(try driveMechanicalRekeyRound(initiator: &bob, committer: &alice))
		#expect(alice.myPQTurn)
		#expect(!bob.myPQTurn)

		// Round 1's `owePQBind` (inside bob's `pqRekeyApply`) committed onto
		// bob's OWN send-PQ (Group_B.pq), and bob's `pqRekeyApply` stamped
		// `lastCrossInjectedPQ` for HIS recv mirror (Group_A.pq, the group
		// just re-keyed) at its new epoch. `applyBind`'s re-export arm
		// stamped alice's `lastSendPQExported` for HER send-PQ (Group_A.pq,
		// the same group) at that same new epoch.
		let bobLastCrossInjectedAfterRound1 = bob.lastCrossInjectedPQ
		let aliceLastSendPQExportedAfterRound1 = alice.lastSendPQExported
		#expect(bobLastCrossInjectedAfterRound1 != nil)
		#expect(aliceLastSendPQExportedAfterRound1 != nil)

		// Round 2: roles swapped — Alice initiates, re-keying Group_B.pq
		// (bob's send-PQ). Bob (now committer) mirrors Group_A.pq as HIS
		// recv-PQ — untouched since round 1 — and Alice (now initiator)
		// reads her OWN Group_A.pq (her send-PQ) for the pre-register — also
		// untouched since round 1. Neither watermark has moved, so both
		// sides must skip re-exporting rather than throw
		// `componentSecretConsumed` on the already-consumed leaf.
		#expect(try driveMechanicalRekeyRound(initiator: &alice, committer: &bob))

		#expect(bob.lastCrossInjectedPQ == bobLastCrossInjectedAfterRound1)
		#expect(alice.lastSendPQExported == aliceLastSendPQExportedAfterRound1)

		// The round still completed via the updatePath alone: turn flips
		// back, and app traffic round-trips.
		#expect(bob.myPQTurn)
		#expect(!alice.myPQTurn)
		_ = try bob.prepareToEncrypt()
		let msg = try bob.encrypt(Data("post-round-2".utf8)).frame
		let decrypted = try alice.processIncomingDecrypted(msg)
		#expect(decrypted.applicationMessage == Data("post-round-2".utf8))
	}

	// MARK: - `pqRekeyBegin` guards

	@available(iOS 26, macOS 26, *)
	@Test func rekeyBeginGuardsRejectWrongState() throws {
		var (alice, bob) = try RatchetTests.fullyEstablishedTurnOnBob()

		// Not my turn: alice must not stage an Upd′.
		#expect(throws: TwoMLSError.sessionNotReady) {
			try alice.pqRekeyBegin()
		}
		#expect(alice.pendingSideBand == nil)

		// A different round is already in flight (an A.4 EK self-staged on
		// `encrypt`): `pqRekeyBegin` must not stage a second round on top.
		_ = try bob.prepareToEncrypt()
		_ = try bob.encrypt(Data("m".utf8))
		guard case .initiating = bob.pqInflight else {
			Issue.record("expected bob to hold .initiating after the A.4 self-drive")
			return
		}
		#expect(throws: TwoMLSError.sessionNotReady) {
			try bob.pqRekeyBegin()
		}
	}

	// MARK: - Mutation-verify

	/// A wire-tampered Commit′ is rejected as the non-fatal
	/// `.decryptionFailed` and burns no durable state: the initiator keeps
	/// `.rekeyInitiated` and the rekeyed group's epoch is untouched. The
	/// genuine Commit′ still applies cleanly afterward.
	@available(iOS 26, macOS 26, *)
	@Test func tamperedRekeyCommitThrowsAndBurnsNoState() throws {
		var (alice, bob) = try RatchetTests.fullyEstablishedTurnOnBob()
		let updFrame = try bob.pqRekeyBegin().frame
		let commitFrame = try alice.pqRekeyRespond(updFrame).frame

		// Tamper the OPENED inner Commit′ (its own MLS framing
		// signature is what this test pins breaking, `decryptionFailed`'s
		// `validating` catch) — not the outer header seal's bytes. The
		// reconstructed (now-raw) frame passes straight through
		// `pqRekeyApply`'s `openOrRaw`.
		var tampered = bob.openOrRaw(commitFrame)
		tampered[tampered.index(before: tampered.endIndex)] ^= 0xFF

		let recvPQEpochBefore = bob.recvGroup?.pq?.context.epoch
		#expect(throws: TwoMLSError.decryptionFailed) {
			try bob.pqRekeyApply(tampered)
		}
		#expect(bob.owedBind == nil)
		#expect(bob.recvGroup?.pq?.context.epoch == recvPQEpochBefore)
		guard case .rekeyInitiated = bob.pqInflight else {
			Issue.record(
				"expected bob to still hold .rekeyInitiated after a rejected apply")
			return
		}

		_ = try bob.pqRekeyApply(commitFrame)
		#expect(bob.owedBind != nil)
	}

	/// A `0x1B` carrying a commit behind the tag (rather than a proposal) is
	/// rejected before any `committing` — `verifying(proposal:)` itself
	/// refuses non-proposal content, remapped to `.decryptionFailed`
	/// — and the committer's own send-PQ epoch is untouched.
	@available(iOS 26, macOS 26, *)
	@Test func rekeyRespondRejectsCommitBehindTheTag() throws {
		let (fixtureAlice, bob) = try RatchetTests.fullyEstablishedTurnOnBob()
		var alice = fixtureAlice

		let sneakyPQ = try #require(bob.recvGroup?.pq)
		let transition = try sneakyPQ.committing(
			SessionTestSupport.pqProvider, proposals: [],
			signingKey: try bob.recvPQSigningKey(),
			randomness: try .generate(SessionTestSupport.pqProvider),
			lifetimeCheck: .at(SessionTestSupport.now),
			includePath: true, framing: .publicMessage)
		let commitBytes = try transition.takeOutput().message.mlsEncoded()
		let sneakyFrame = Frames.encodePQRekeyUpd(commitBytes)

		let sendPQEpochBefore = alice.sendGroup?.pq?.context.epoch
		#expect(throws: TwoMLSError.decryptionFailed) {
			try alice.pqRekeyRespond(sneakyFrame)
		}
		#expect(alice.sendGroup?.pq?.context.epoch == sendPQEpochBefore)
		#expect(alice.pqInflight == nil)
	}

	/// A Commit′ that folds the peer's Update AND an extra Add is rejected —
	/// `CommitEffects` has no public initializer (it is `internal` to
	/// swift-mls), so this drives a real over-broad commit through swift-mls
	/// rather than hand-building the effects value. The exact-id inline
	/// allow-list (`TwoPartyRules.validateInlineProposals`) now catches the
	/// smuggled `Add` before `validating` ever runs — A.5's expected set
	/// never includes `.add` — so this throws `.unexpectedProposal` rather
	/// than reaching the post-apply `.invalidRekeyEffects` shape check.
	@available(iOS 26, macOS 26, *)
	@Test func rekeyApplyRejectsCommitWithExtraAddEffect() throws {
		let (alice, fixtureBob) = try RatchetTests.fullyEstablishedTurnOnBob()
		var bob = fixtureBob
		let updFrame = try bob.pqRekeyBegin().frame

		let mallory = try SessionTestSupport.identity("mallory-rekey")
		// Opened via `alice` (the recipient).
		let updBytes = try Frames.decodePQRekeyUpd(alice.openOrRaw(updFrame))
		guard
			case .publicMessage(let updPub) = try MLS.RFC9420.Message(
				mlsEncoded: updBytes)
		else {
			Issue.record("expected a publicMessage-framed Upd′")
			return
		}
		let sendPQ = try #require(alice.sendGroup?.pq)
		let verified = try sendPQ.verifying(SessionTestSupport.pqProvider, proposal: updPub)
		var proposalStore = MLS.RFC9420.ProposalStore()
		let ref = try proposalStore.insert(verified, SessionTestSupport.pqProvider)

		let transition = try sendPQ.committing(
			SessionTestSupport.pqProvider,
			proposals: [.reference(ref), .proposal(.add(mallory.keyPackage.pq))],
			proposalStore: proposalStore, signingKey: try alice.sendPQSigningKey(),
			randomness: try .generate(SessionTestSupport.pqProvider),
			lifetimeCheck: .at(SessionTestSupport.now), includePath: true,
			framing: .publicMessage)
		let commitBytes = try transition.takeOutput().message.mlsEncoded()
		let badFrame = Frames.encodePQRekeyCommit(commitBytes)

		let recvPQEpochBefore = bob.recvGroup?.pq?.context.epoch
		#expect(throws: TwoMLSError.unexpectedProposal) {
			try bob.pqRekeyApply(badFrame)
		}
		#expect(bob.recvGroup?.pq?.context.epoch == recvPQEpochBefore)
		#expect(bob.owedBind == nil)
		guard case .rekeyInitiated = bob.pqInflight else {
			Issue.record(
				"expected bob to still hold .rekeyInitiated after a rejected apply")
			return
		}
	}

	// MARK: - PQ credential replacement to a non-canonical id is refused

	/// A `0x1B` Upd′ that replaces the proposer's PQ-leaf credential with an id
	/// NEITHER party has ever offered is refused by the committer's
	/// `pqRekeyRespond` — `.rekeyProposalRejected` — before any commit is
	/// spent: id-based catch-up is accepted (protocol doc §1/§3/D6, `+Rekey.swift` doc), but
	/// only onto a credential already canonical in `auth.theirs`
	/// (`validatePQLeafMove`, `CredentialAuthentication.swift`); the PQ arms
	/// still run no persisted `AuthCore.adjudicate` of their own, so an id this
	/// AS has never seen must not silently desync the PQ roster from the
	/// tracked identity. The committer's group is untouched, and a subsequent
	/// honest mechanical round still completes.
	@available(iOS 26, macOS 26, *)
	@Test func rekeyRejectsAnUnapprovedCredentialReplacementAtRespond() throws {
		var (alice, bob) = try RatchetTests.fullyEstablishedTurnOnBob()

		// Author a rotating Upd′ on Bob's recv-PQ mirror by hand: fresh
		// signature keypair + `mallory-never-approved`, ring-signed exactly
		// like `prepareToEncrypt(rotating:)`, so only the id-based gate
		// (`validatePQLeafMove`) — never a signature failure — is what has
		// to catch it.
		let (freshSigningKey, freshSignatureKey) = try TwoMLSIdentity.mintSignatureKeypair()
		var mirror = try #require(bob.recvGroup)
		var pq = try #require(mirror.pq)
		let (rotatingUpd, _) = try pq.proposeUpdate(
			SessionTestSupport.pqProvider,
			sign: MLS.RFC9420.signingClosure(
				SessionTestSupport.pqProvider,
				current: try bob.recvPQSigningKey(), new: freshSigningKey),
			framing: .publicMessage,
			newIdentity: MLS.RFC9420.NewSigningIdentity(
				credential: .basic(identity: Data("mallory-never-approved".utf8)),
				signatureKey: freshSignatureKey))
		mirror.pq = pq
		bob.recvGroup = mirror
		let forgedUpdFrame = Frames.encodePQRekeyUpd(try rotatingUpd.mlsEncoded())

		let sendPQEpochBefore = try #require(alice.sendGroup?.pq?.context.epoch)
		#expect(alice.auth.theirs.current == bob.identity.clientID)

		#expect(throws: TwoMLSError.rekeyProposalRejected) {
			try alice.pqRekeyRespond(forgedUpdFrame)
		}
		#expect(alice.pqInflight == nil)
		#expect(alice.pendingSideBand == nil)
		#expect(alice.sendGroup?.pq?.context.epoch == sendPQEpochBefore)

		// The peer's PQ leaf credential is untouched (still bob's founding
		// id): `auth.theirs` WAS consulted — `mallory-never-approved` isn't
		// canonical there, which is exactly why the move was refused — and
		// an honest round below proves the roster still converges cleanly.
		let sendPQ = try #require(alice.sendGroup?.pq)
		let peerEntry = try #require(
			sendPQ.tree.nonBlankLeaves().first { $0.index != sendPQ.myLeafIndex })
		let peerCredential = try MLS.RFC9420.LeafNode(
			mlsEncoded: peerEntry.record.encoded
		).credential
		#expect(try basicIdentifier(peerCredential) == bob.identity.clientID)

		// A subsequent honest mechanical §A.5 round still completes.
		let updFrame = try bob.pqRekeyBegin().frame
		let commitFrame = try alice.pqRekeyRespond(updFrame).frame
		_ = try bob.pqRekeyApply(commitFrame)
		#expect(bob.owedBind != nil)
		let prepared = try bob.prepareToEncrypt()
		#expect(prepared.didCommit)
		let boundFrame = try bob.encrypt(Data("bound".utf8)).frame
		let decrypted = try alice.processIncomingDecrypted(boundFrame)
		#expect(decrypted.didApplyRemoteCommit)
		#expect(alice.auth.theirs.current == bob.identity.clientID)
	}

	/// A `0x1B`/`0x1D` re-delivered after the round has fully closed (turn
	/// flipped, both sides' inflight/parked state spent) is refused as
	/// `.sessionNotReady` rather than reprocessed.
	@available(iOS 26, macOS 26, *)
	@Test func duplicateLegsAfterRoundClosedThrowSessionNotReady() throws {
		var (alice, bob) = try RatchetTests.fullyEstablishedTurnOnBob()
		let updFrame = try bob.pqRekeyBegin().frame
		let commitFrame = try alice.pqRekeyRespond(updFrame).frame
		_ = try bob.pqRekeyApply(commitFrame)
		let prepared = try bob.prepareToEncrypt()
		#expect(prepared.didCommit)
		let boundFrame = try bob.encrypt(Data("bound".utf8)).frame
		_ = try alice.processIncomingDecrypted(boundFrame)

		#expect(throws: TwoMLSError.sessionNotReady) {
			try alice.pqRekeyRespond(updFrame)
		}
		#expect(throws: TwoMLSError.sessionNotReady) {
			try bob.pqRekeyApply(commitFrame)
		}
	}

	// MARK: - Cross-PSK INJECT path

	/// Reach the §A.5 INJECT configuration. Pure A.5 alternation never
	/// injects: each round's committer exports the cross-party PSK off its
	/// OWN recv-PQ mirror, and that mirror only ever advances via this same
	/// session later playing initiator (`pqRekeyApply`'s post-round `S`
	/// export syncs `lastCrossInjectedPQ` to the exact epoch it just left
	/// the group at) — so the watermark and the mirror's live epoch never
	/// drift apart. An §A.4 ratchet round breaks that lockstep: its bind
	/// applies via `applyBind`'s held-`S` `.responding` arm, which exports
	/// nothing and stamps no watermark, yet still advances whichever mirror
	/// it targets. One such round (bob-initiated, advancing Group_B.pq)
	/// flips the turn to Alice without moving `bob.lastCrossInjectedPQ` —
	/// so when Alice then initiates an §A.5 round re-keying Group_B.pq,
	/// Bob's very first turn as an §A.5 committer finds his watermark for
	/// the OPPOSITE group (Group_A.pq, his fixed recv mirror) stale
	/// (`nil` vs. Group_A.pq's live epoch), and injects a fresh cross-party
	/// PSK into the Commit′ rather than skipping. Returns the pair plus
	/// Bob's resulting `0x1D` Commit′ — `pqRekeyApply` not yet called.
	@available(iOS 26, macOS 26, *)
	private func reachInjectConfig() throws -> (
		alice: TwoMLSSession, bob: TwoMLSSession, commitFrame: Data
	) {
		var (alice, bob) = try RatchetTests.fullyEstablishedTurnOnBob()

		_ = try bob.prepareToEncrypt()
		_ = try bob.encrypt(Data("m".utf8))
		let ekFrame = try #require(bob.pqPendingOutbound())
		let ctFrame = try alice.pqRatchetRespond(ekFrame).frame
		_ = try bob.pqRatchetBind(ctFrame)
		let preparedA4 = try bob.prepareToEncrypt()
		#expect(preparedA4.didCommit)
		let boundFrameA4 = try bob.encrypt(Data("bound-a4".utf8)).frame
		_ = try alice.processIncomingDecrypted(boundFrameA4)
		#expect(alice.myPQTurn)
		#expect(bob.lastCrossInjectedPQ == nil)

		let updFrame = try alice.pqRekeyBegin().frame
		let commitFrame = try bob.pqRekeyRespond(updFrame).frame
		return (alice: alice, bob: bob, commitFrame: commitFrame)
	}

	/// `commitFrame`'s proposal count, decoded at the deployed wire width (its
	/// injected PSK, when present, carries a `ComponentID`).
	/// `commitFrame` is header-sealed on exit; `opener` (the recipient)
	/// is the one whose receive window opens it.
	@available(iOS 26, macOS 26, *)
	private func rekeyCommitProposalCount(_ commitFrame: Data, opener: TwoMLSSession) throws
		-> Int
	{
		let commitBytes = try Frames.decodePQRekeyCommit(opener.openOrRaw(commitFrame))
		return try withDeployedWireConventions {
			guard
				case .publicMessage(let commitPub) = try MLS.RFC9420.Message(
					mlsEncoded: commitBytes),
				case .commit(let commit) = commitPub.content.content
			else {
				Issue.record("expected a publicMessage commit")
				return 0
			}
			return commit.proposals.count
		}
	}

	/// The inject config's Commit′ carries the reference plus the injected
	/// `0xFF02` PreSharedKey (2 proposals, vs. 1 for a skip round); applying
	/// it stamps `bob.lastCrossInjectedPQ` (the committer) and
	/// `alice.lastSendPQExported` (the initiator's pre-register) to the SAME
	/// epoch — Group_A.pq's live epoch, the opposite group both sides read
	/// off — in lockstep. The round still completes end to end
	/// (apply → bind → discharge → applyBind) and app traffic round-trips.
	@available(iOS 26, macOS 26, *)
	@Test func injectRoundCompletesWithLockstepWatermarks() throws {
		var (alice, bob, commitFrame) = try reachInjectConfig()

		#expect(try rekeyCommitProposalCount(commitFrame, opener: alice) == 2)

		let groupAEpoch = try #require(bob.recvGroup?.pq?.context.epoch)
		#expect(bob.lastCrossInjectedPQ == groupAEpoch)

		_ = try alice.pqRekeyApply(commitFrame)
		#expect(alice.lastSendPQExported == groupAEpoch)
		#expect(bob.lastCrossInjectedPQ == alice.lastSendPQExported)

		#expect(alice.owedBind != nil)
		let prepared = try alice.prepareToEncrypt()
		#expect(prepared.didCommit)
		let boundFrame = try alice.encrypt(Data("inject-bound".utf8)).frame
		_ = try bob.processIncomingDecrypted(boundFrame)

		#expect(bob.myPQTurn)
		#expect(!alice.myPQTurn)
		#expect(alice.pqInflight == nil)
		#expect(bob.pqInflight == nil)

		_ = try alice.prepareToEncrypt()
		let msg = try alice.encrypt(Data("post-inject".utf8)).frame
		let decrypted = try bob.processIncomingDecrypted(msg)
		#expect(decrypted.applicationMessage == Data("post-inject".utf8))
	}

	/// In the same inject config, a tampered Commit′ throws
	/// `.decryptionFailed` and leaves `alice.lastSendPQExported` and
	/// `alice.sendGroup.pq`'s epoch untouched — proving the pre-register's
	/// export ran against a throwaway copy, never written back to the real
	/// `sendGroup.pq`, and that the watermark stamp is deferred until after
	/// `apply` succeeds. The genuine Commit′ then applies cleanly: if the
	/// pre-register had instead written back to the real group, or
	/// `lastSendPQExported` had been stamped before `validating`, this retry
	/// would fail `componentSecretConsumed` on the already-burned leaf, or
	/// skip the pre-register the retry still needs.
	@available(iOS 26, macOS 26, *)
	@Test func injectConfigTamperedApplyThenGenuineRetrySucceeds() throws {
		var (alice, _, commitFrame) = try reachInjectConfig()
		#expect(try rekeyCommitProposalCount(commitFrame, opener: alice) == 2)

		#expect(alice.lastSendPQExported == nil)
		let sendGroupAEpochBefore = try #require(alice.sendGroup?.pq?.context.epoch)

		// Tamper the OPENED inner Commit′ (its own MLS framing
		// signature, `decryptionFailed`'s `validating` catch), not the outer
		// header seal's bytes. The reconstructed (now-raw) frame passes
		// straight through `pqRekeyApply`'s `openOrRaw`.
		var tampered = alice.openOrRaw(commitFrame)
		tampered[tampered.index(before: tampered.endIndex)] ^= 0xFF

		#expect(throws: TwoMLSError.decryptionFailed) {
			try alice.pqRekeyApply(tampered)
		}
		#expect(alice.lastSendPQExported == nil)
		#expect(alice.sendGroup?.pq?.context.epoch == sendGroupAEpochBefore)
		#expect(alice.owedBind == nil)
		guard case .rekeyInitiated = alice.pqInflight else {
			Issue.record(
				"expected alice to still hold .rekeyInitiated after a rejected apply"
			)
			return
		}

		_ = try alice.pqRekeyApply(commitFrame)
		#expect(alice.lastSendPQExported == sendGroupAEpochBefore)
		#expect(alice.owedBind != nil)
	}

	/// A committer that owes its establishment envelope refuses a valid
	/// `0x1B` Upd′ with `.establishmentEnvelopeRequired` before consuming
	/// anything: `sendGroup`, `recvGroup`, `pqInflight` and `pendingSideBand`
	/// are unchanged, and the same Upd′ is answered once nothing is owed.
	@available(iOS 26, macOS 26, *)
	@Test func rekeyRespondWhileOwedConsumesNothing() throws {
		var (alice, bob) = try RatchetTests.fullyEstablishedTurnOnBob()
		let updFrame = try bob.pqRekeyBegin().frame

		alice.owesEstablishmentEnvelope = true
		let recvBefore = try #require(alice.recvGroup).makeGroupEntry(kind: .checkpoint)
		let sendBefore = try #require(alice.sendGroup).makeGroupEntry(kind: .checkpoint)

		#expect(throws: TwoMLSError.establishmentEnvelopeRequired) {
			try alice.pqRekeyRespond(updFrame)
		}
		#expect(
			try #require(alice.recvGroup).makeGroupEntry(kind: .checkpoint)
				== recvBefore)
		#expect(
			try #require(alice.sendGroup).makeGroupEntry(kind: .checkpoint)
				== sendBefore)
		#expect(alice.pqInflight == nil)
		#expect(alice.pendingSideBand == nil)

		alice.owesEstablishmentEnvelope = false
		let commitFrame = try alice.pqRekeyRespond(updFrame).frame
		_ = try bob.pqRekeyApply(commitFrame)
	}

	/// A `pqRekeyApply` whose bind commit throws (here because the send-PQ
	/// signing key is unavailable) leaves the applier exactly as it was —
	/// `recvGroup`, `leafKeys`, `lastCrossInjectedPQ`, `pqInflight` and
	/// `stateSeq` — so once the key is back the same Commit′ applies, the bind
	/// is discharged, and the peer accepts it.
	@available(iOS 26, macOS 26, *)
	@Test func rekeyApplyFailureLeavesStateUntouchedAndRetryBinds() throws {
		var (alice, bob) = try RatchetTests.fullyEstablishedTurnOnBob()
		let updFrame = try bob.pqRekeyBegin().frame
		let commitFrame = try alice.pqRekeyRespond(updFrame).frame

		let signingKey = try #require(bob.leafKeys.sendPQ.current)
		bob.leafKeys.sendPQ.current = nil

		let preRecv = try #require(bob.recvGroup).makeGroupEntry(kind: .checkpoint)
		let preLeafKeys = LeafKeysArchive(bob.leafKeys, kind: .checkpoint)
		let preLastCrossInjectedPQ = bob.lastCrossInjectedPQ
		let preStateSeq = bob.stateSeq
		guard case .rekeyInitiated(let preUpdBytes) = bob.pqInflight else {
			Issue.record("expected bob to hold .rekeyInitiated before pqRekeyApply")
			return
		}

		#expect(throws: TwoMLSError.credentialUnknown) {
			try bob.pqRekeyApply(commitFrame)
		}
		#expect(try #require(bob.recvGroup).makeGroupEntry(kind: .checkpoint) == preRecv)
		#expect(LeafKeysArchive(bob.leafKeys, kind: .checkpoint) == preLeafKeys)
		#expect(bob.lastCrossInjectedPQ == preLastCrossInjectedPQ)
		#expect(bob.stateSeq == preStateSeq)
		#expect(bob.owedBind == nil)
		if case .rekeyInitiated(let nowUpdBytes) = bob.pqInflight {
			#expect(nowUpdBytes == preUpdBytes)
		} else {
			Issue.record(
				"expected bob to remain in .rekeyInitiated, got \(String(describing: bob.pqInflight))"
			)
		}

		bob.leafKeys.sendPQ.current = signingKey
		_ = try bob.pqRekeyApply(commitFrame)
		#expect(bob.owedBind != nil)

		let prepared = try bob.prepareToEncrypt()
		#expect(prepared.didCommit)
		let boundFrame = try bob.encrypt(Data("rekey-bound".utf8)).frame
		let decrypted = try alice.processIncomingDecrypted(boundFrame)
		#expect(decrypted.applicationMessage == Data("rekey-bound".utf8))
		#expect(alice.myPQTurn)
	}
}
