import Foundation
import MLSCodec
import MLSCombiner
import MLSCrypto
import MLSProfileRFC9420
import SecretBytes
import Testing
import TwoMLSPQCrypto

@testable import TwoMLSPQSession

/// §A.4: the lightweight ML-KEM EK/CT ratchet, self-driven off `pqTurnMine`
/// and reusing the A.3 bootstrap's bind (`owePQBind`). After the §A.3 bootstrap completes, the turn
/// is Bob's (`BootstrapTests` asserts `bob.myPQTurn`), so round 1 here is
/// **Bob-initiated**, ratcheting Group_B.pq (`bob.sendGroup.pq` /
/// `alice.recvGroup.pq`) 1 -> 2 — not Group_A.pq, which the A.3 bind already
/// moved.
@Suite struct RatchetTests {
	private func rawBytes(_ secret: SecretBytes) -> Data { secret.withUnsafeBytes { Data($0) } }

	/// `SessionTestSupport.establishedAndExchanged()` plus the full §A.3
	/// bootstrap-and-bind round (mirroring `BootstrapTests`'s own sequence),
	/// landing on a fully-established pair with the turn on Bob. `static` and
	/// non-`private` so `RekeyTests` can reuse it as its own §A.5 starting
	/// fixture.
	@available(iOS 26, macOS 26, *)
	static func fullyEstablishedTurnOnBob(
		profile: SessionProfile = .deployedCompatible
	) throws -> (
		alice: TwoMLSSession, bob: TwoMLSSession
	) {
		var (alice, bob) = try SessionTestSupport.establishedAndExchanged(profile: profile)
		let kpFrame = try alice.pqBootstrapBegin().frame
		let welcomeFrame = try bob.pqBootstrapRespond(kpFrame, now: SessionTestSupport.now)
			.frame
		_ = try alice.pqBootstrapJoin(welcomeFrame)

		_ = try alice.prepareToEncrypt()
		let boundFrame = try alice.encrypt(Data("bound".utf8)).frame
		_ = try bob.processIncomingDecrypted(boundFrame)

		#expect(bob.myPQTurn)
		#expect(!alice.myPQTurn)
		return (alice, bob)
	}

	// MARK: - The full Bob-initiated round

	/// The full A.4 round: Bob self-stages an EK, Alice responds with a CT
	/// (holding `S`), Bob binds (owing the PQ commit into Group_B.pq), Bob
	/// discharges (licensed by Alice's earlier inbound frame), and Alice
	/// applies the bind — landing Group_B.pq at epoch 2 on both sides and
	/// passing the turn back to Alice.
	@available(iOS 26, macOS 26, *)
	@Test func bobInitiatedRatchetRoundAdvancesGroupBPQAndReturnsTurn() throws {
		var (alice, bob) = try Self.fullyEstablishedTurnOnBob()

		#expect(bob.sendGroup?.pq?.context.epoch == 1)
		#expect(alice.recvGroup?.pq?.context.epoch == 1)

		// 1: Bob self-stages an EK.
		_ = try bob.prepareToEncrypt()
		_ = try bob.encrypt(Data("m".utf8))
		let ekFrame = try #require(bob.pqPendingOutbound())
		// Opened via `alice` (the recipient — A.4 legs seal under the
		// classical family, so the same "other peer" rule applies).
		let (ekTag, _) = try Frames.decodePQLeg(alice.openOrRaw(ekFrame))
		#expect(ekTag == Frames.pqEKTag)
		guard case .initiating = bob.pqInflight else {
			Issue.record("expected bob to hold `.initiating` after self-staging")
			return
		}

		// 2: Alice responds with a CT, holding `S`.
		let ctFrame = try alice.pqRatchetRespond(ekFrame).frame
		// Opened via `bob` (the recipient).
		let (ctTag, _) = try Frames.decodePQLeg(bob.openOrRaw(ctFrame))
		#expect(ctTag == Frames.pqCTTag)
		// `pqPendingOutbound()` re-seals under a fresh nonce every call, so
		// compare the OPENED plaintexts, not the sealed bytes.
		let alicePendingOutbound = try #require(alice.pqPendingOutbound())
		#expect(bob.openOrRaw(alicePendingOutbound) == bob.openOrRaw(ctFrame))
		guard case .responding = alice.pqInflight else {
			Issue.record("expected alice to hold `.responding` after sealing")
			return
		}

		// 3: Bob binds — owes the PQ commit into Group_B.pq, immediately
		// applied to his own local copy.
		_ = try bob.pqRatchetBind(ctFrame)
		#expect(bob.owedBind != nil)
		#expect(bob.pqPendingOutbound() == nil)
		#expect(bob.sendGroup?.pq?.context.epoch == 2)

		// 4: Bob discharges (already licensed by Alice's earlier "bound"
		// frame) and Alice applies the `0x05` staple.
		let prepared = try bob.prepareToEncrypt()
		#expect(prepared.didCommit)
		let boundFrame = try bob.encrypt(Data("bound".utf8)).frame

		let decrypted = try alice.processIncomingDecrypted(boundFrame)
		#expect(decrypted.applicationMessage == Data("bound".utf8))

		#expect(alice.myPQTurn)
		#expect(bob.sendGroup?.pq?.context.epoch == 2)
		#expect(alice.recvGroup?.pq?.context.epoch == 2)
		// Group_B.classical starts at epoch 1 (its founding create-commit) and
		// the discharge is its first commit since — 1 -> 2, mirroring the A.3
		// bind's own epoch step on Group_A.classical.
		#expect(bob.sendGroup?.classical.context.epoch == 2)
		#expect(alice.recvGroup?.classical.context.epoch == 2)
	}

	// MARK: - Side-band retention

	/// Once the round genuinely completes — Bob's discharge commit applied
	/// on Alice's side too (`0x05`, via `applyBind`) — both parties' parked
	/// side-band leg is gone: `pqPendingOutbound()` returns `nil` on BOTH
	/// sides, not just the discharging one. Bob's own leg is cleared at his
	/// own `pqRatchetBind`; Alice's (the CT she parked at
	/// `pqRatchetRespond`) is cleared only once she applies Bob's bind
	/// staple — a site the full-round test above never asserts on Alice's
	/// side.
	@available(iOS 26, macOS 26, *)
	@Test func sideBandFallsSilentOnBothSidesAfterRatchetRoundCompletes() throws {
		var (alice, bob) = try Self.fullyEstablishedTurnOnBob()

		_ = try bob.prepareToEncrypt()
		_ = try bob.encrypt(Data("m".utf8))
		let ekFrame = try #require(bob.pqPendingOutbound())
		let ctFrame = try alice.pqRatchetRespond(ekFrame).frame
		#expect(alice.pqPendingOutbound() != nil)

		_ = try bob.pqRatchetBind(ctFrame)
		#expect(bob.pqPendingOutbound() == nil)

		let prepared = try bob.prepareToEncrypt()
		#expect(prepared.didCommit)
		let boundFrame = try bob.encrypt(Data("bound".utf8)).frame
		_ = try alice.processIncomingDecrypted(boundFrame)

		#expect(alice.pqPendingOutbound() == nil)
		#expect(bob.pqPendingOutbound() == nil)
		#expect(alice.pqInflight == nil)
		#expect(bob.pqInflight == nil)
	}

	// MARK: - Mutation-verify

	/// The exporter both sides derive off Group_B.pq's shared epoch state
	/// (Bob's own copy, Alice's mirror) must agree — the whole seal/open
	/// exchange depends on it.
	@available(iOS 26, macOS 26, *)
	@Test func crossPartyCtSealPSKMatchesOnGroupBPQMirror() throws {
		let (alice, bob) = try Self.fullyEstablishedTurnOnBob()

		let bobPSK = try CTSeal.ctSealPSK(
			group: try #require(bob.sendGroup?.pq),
			pqProvider: SessionTestSupport.pqProvider)
		let alicePSK = try CTSeal.ctSealPSK(
			group: try #require(alice.recvGroup?.pq),
			pqProvider: SessionTestSupport.pqProvider)
		#expect(rawBytes(bobPSK) == rawBytes(alicePSK))
	}

	/// A wire-tampered CT leg is rejected as the non-fatal `.decryptionFailed`
	/// and burns no durable state: Bob keeps his `.initiating` ephemeral and
	/// the genuine CT still binds afterward. Note the MLS layer authenticates
	/// the whole leg, so a byte-flip is caught at `unprotect` (remapped to
	/// `.decryptionFailed`) before it can reach `CTSeal.open` — the CT-seal's
	/// OWN explicit reject, for a mis-sealed / wrong-`ctSealPSK` CT that only a
	/// validly-framing responder could produce, is pinned in `CTSealTests`.
	@available(iOS 26, macOS 26, *)
	@Test func wireTamperedCTIsRejectedAndDoesNotBurnState() throws {
		var (alice, bob) = try Self.fullyEstablishedTurnOnBob()

		_ = try bob.prepareToEncrypt()
		_ = try bob.encrypt(Data("m".utf8))
		let ekFrame = try #require(bob.pqPendingOutbound())
		let ctFrame = try alice.pqRatchetRespond(ekFrame).frame

		// Tamper the OPENED inner leg (its last byte is part of the
		// INNER MLS `PrivateMessage`'s own AEAD tag, `unprotect`'s
		// tamper-detection — the property this test is actually pinning),
		// not the outer header seal's bytes — flipping a byte there would
		// just fail the header AEAD instead, a different (and here
		// indistinguishable-from-garbage) rejection. The reconstructed
		// (now-raw) frame passes straight through `pqRatchetBind`'s
		// `openOrRaw` (an unsealable blob is returned as-is).
		var tampered = bob.openOrRaw(ctFrame)
		tampered[tampered.index(before: tampered.endIndex)] ^= 0xFF

		#expect(throws: TwoMLSError.decryptionFailed) {
			try bob.pqRatchetBind(tampered)
		}
		#expect(bob.owedBind == nil)
		#expect(bob.sendGroup?.pq?.context.epoch == 1)
		guard case .initiating = bob.pqInflight else {
			Issue.record(
				"expected bob to still hold `.initiating` after a rejected bind")
			return
		}

		// The genuine CT still binds cleanly afterward.
		_ = try bob.pqRatchetBind(ctFrame)
		#expect(bob.owedBind != nil)
		#expect(bob.sendGroup?.pq?.context.epoch == 2)
	}

	/// An EK leg framed at an epoch strictly below the responder's live
	/// classical epoch is rejected by the floor, not processed — a replay
	/// of Bob's ROUND-1 EK after the round's own bind has advanced Group_B's
	/// classical epoch.
	@available(iOS 26, macOS 26, *)
	@Test func replayedEKBelowEpochFloorThrowsStaleFrame() throws {
		var (alice, bob) = try Self.fullyEstablishedTurnOnBob()

		_ = try bob.prepareToEncrypt()
		_ = try bob.encrypt(Data("m".utf8))
		let staleEKFrame = try #require(bob.pqPendingOutbound())

		let ctFrame = try alice.pqRatchetRespond(staleEKFrame).frame
		_ = try bob.pqRatchetBind(ctFrame)
		let prepared = try bob.prepareToEncrypt()
		#expect(prepared.didCommit)
		let boundFrame = try bob.encrypt(Data("bound".utf8)).frame
		_ = try alice.processIncomingDecrypted(boundFrame)

		// Group_B's classical epoch (alice's mirror) has now advanced past
		// the epoch `staleEKFrame` was framed at.
		#expect(throws: TwoMLSError.staleFrame) {
			try alice.pqRatchetRespond(staleEKFrame)
		}
	}

	/// The self-drive gate: `encrypt` stages no new EK when it isn't my
	/// turn, and does not overwrite an already-parked side-band leg when it
	/// is.
	@available(iOS 26, macOS 26, *)
	@Test func selfDriveGateSkipsWhenNotMyTurnOrSideBandBusy() throws {
		var (alice, bob) = try Self.fullyEstablishedTurnOnBob()

		// Not alice's turn: her own send path must not self-stage an EK.
		_ = try alice.prepareToEncrypt()
		_ = try alice.encrypt(Data("alice-not-turn".utf8))
		#expect(alice.pqPendingOutbound() == nil)

		// Bob's turn, but a side-band leg is already parked: a further
		// `encrypt` must not stage a second round on top of it.
		_ = try bob.prepareToEncrypt()
		_ = try bob.encrypt(Data("m".utf8))
		let firstEK = try #require(bob.pqPendingOutbound())

		_ = try bob.prepareToEncrypt()
		_ = try bob.encrypt(Data("m2".utf8))
		// `pqPendingOutbound()` re-seals under a fresh nonce every call, so
		// compare the OPENED plaintexts (via `alice`, the recipient), not
		// the sealed bytes.
		let secondEK = try #require(bob.pqPendingOutbound())
		#expect(alice.openOrRaw(secondEK) == alice.openOrRaw(firstEK))
	}

	// MARK: - Responder gating and atomicity

	/// The state a refused or failed `pqRatchetRespond` must leave untouched.
	@available(iOS 26, macOS 26, *)
	private struct RespondSnapshot {
		let recv: GroupEntry
		let send: GroupEntry
		let stateSeq: UInt64

		init(_ session: TwoMLSSession) throws {
			recv = try #require(session.recvGroup).makeGroupEntry(kind: .checkpoint)
			send = try #require(session.sendGroup).makeGroupEntry(kind: .checkpoint)
			stateSeq = session.stateSeq
		}

		func expectUnchanged(_ session: TwoMLSSession) throws {
			let now = try RespondSnapshot(session)
			#expect(now.recv == recv)
			#expect(now.send == send)
			#expect(now.stateSeq == stateSeq)
			#expect(session.pqInflight == nil)
			#expect(session.pendingSideBand == nil)
		}
	}

	/// A responder that owes its establishment envelope refuses a valid `0x17`
	/// EK with `.establishmentEnvelopeRequired` before decrypting it:
	/// `recvGroup`, `sendGroup`, `pqInflight` and `pendingSideBand` are
	/// unchanged, and the same EK is answered once nothing is owed.
	@available(iOS 26, macOS 26, *)
	@Test func ratchetRespondWhileOwedConsumesNothing() throws {
		var (alice, bob) = try Self.fullyEstablishedTurnOnBob()
		_ = try bob.prepareToEncrypt()
		_ = try bob.encrypt(Data("m".utf8))
		let ekFrame = try #require(bob.pqPendingOutbound())

		alice.owesEstablishmentEnvelope = true
		let snapshot = try RespondSnapshot(alice)

		#expect(throws: TwoMLSError.establishmentEnvelopeRequired) {
			try alice.pqRatchetRespond(ekFrame)
		}
		try snapshot.expectUnchanged(alice)

		alice.owesEstablishmentEnvelope = false
		let ctFrame = try alice.pqRatchetRespond(ekFrame).frame
		_ = try bob.pqRatchetBind(ctFrame)
	}

	/// A `pqRatchetRespond` that throws after decrypting the EK, here because
	/// the send-classical signing key is unavailable, writes nothing back:
	/// `recvGroup`, `sendGroup`, `pqInflight`, `pendingSideBand` and `stateSeq`
	/// are unchanged. Once the key is back, the same EK is answered and the
	/// round binds.
	@available(iOS 26, macOS 26, *)
	@Test func ratchetRespondFailureAfterDecryptWritesNothingBack() throws {
		var (alice, bob) = try Self.fullyEstablishedTurnOnBob()
		_ = try bob.prepareToEncrypt()
		_ = try bob.encrypt(Data("m".utf8))
		let ekFrame = try #require(bob.pqPendingOutbound())

		let signingKey = try #require(alice.leafKeys.sendClassical.current)
		alice.leafKeys.sendClassical.current = nil
		let snapshot = try RespondSnapshot(alice)

		#expect(throws: TwoMLSError.credentialUnknown) {
			try alice.pqRatchetRespond(ekFrame)
		}
		try snapshot.expectUnchanged(alice)

		alice.leafKeys.sendClassical.current = signingKey
		let ctFrame = try alice.pqRatchetRespond(ekFrame).frame
		_ = try bob.pqRatchetBind(ctFrame)
	}

	// `TwoMLSSessionTestHooks` is `#if DEBUG` in Sources, so this test must be
	// too, or `swift test -c release` fails to build.
	#if DEBUG
		/// A fault injected just before `pqRatchetRespond`'s write-back, after
		/// every throwing step that precedes it, leaves `recvGroup`, `sendGroup`,
		/// `pqInflight`, `pendingSideBand` and `stateSeq` unchanged, and a
		/// retry of the same EK then succeeds.
		@available(iOS 26, macOS 26, *)
		@Test func ratchetRespondFaultBeforeWriteBackLeavesStateUntouched() throws {
			var (alice, bob) = try Self.fullyEstablishedTurnOnBob()
			_ = try bob.prepareToEncrypt()
			_ = try bob.encrypt(Data("m".utf8))
			let ekFrame = try #require(bob.pqPendingOutbound())
			let snapshot = try RespondSnapshot(alice)

			try TwoMLSSessionTestHooks.withIsolatedFaults {
				TwoMLSSessionTestHooks.armFault("pqRatchetRespond.beforeWriteBack")
				#expect(throws: InjectedTestFault.self) {
					try alice.pqRatchetRespond(ekFrame)
				}
			}
			try snapshot.expectUnchanged(alice)

			let ctFrame = try alice.pqRatchetRespond(ekFrame).frame
			_ = try bob.pqRatchetBind(ctFrame)
		}
	#endif

	/// Malformed peer EKs: wrong lengths, and a right-length key the ML-KEM
	/// backend rejects only when encapsulating.
	static let malformedEKs: [Data] = [
		Data(),
		Data(repeating: 0x42, count: 16),
		Data(repeating: 0x42, count: 1183),
		Data(repeating: 0x42, count: 1185),
		Data(repeating: 0xFF, count: 1184),
	]

	/// A peer EK that the ML-KEM backend rejects surfaces from
	/// `pqRatchetRespond` as the non-fatal `.decryptionFailed`, never as a raw
	/// backend error, and leaves the responder's state untouched.
	@available(iOS 26, macOS 26, *)
	@Test(arguments: malformedEKs)
	func ratchetRespondMalformedEKThrowsDecryptionFailed(ek: Data) throws {
		var (alice, bob) = try Self.fullyEstablishedTurnOnBob()
		let ekFrame = try SessionTestSupport.mintPQLeg(
			from: &bob, tag: Frames.pqEKTag, payload: ek)
		let snapshot = try RespondSnapshot(alice)

		#expect(throws: TwoMLSError.decryptionFailed) {
			try alice.pqRatchetRespond(ekFrame)
		}
		try snapshot.expectUnchanged(alice)
	}

	// MARK: - Bind atomicity

	/// The state a failed `pqRatchetBind` must leave untouched.
	@available(iOS 26, macOS 26, *)
	private struct BindSnapshot {
		let recv: GroupEntry
		let send: GroupEntry
		let stateSeq: UInt64
		let pendingSideBand: Data
		let ek: Data

		init(_ session: TwoMLSSession) throws {
			recv = try #require(session.recvGroup).makeGroupEntry(kind: .checkpoint)
			send = try #require(session.sendGroup).makeGroupEntry(kind: .checkpoint)
			stateSeq = session.stateSeq
			pendingSideBand = try #require(session.pendingSideBand)
			#expect(session.owedBind == nil)
			guard case .initiating(let eph) = session.pqInflight else {
				throw TwoMLSError.sessionNotReady
			}
			ek = eph.ek
		}

		func expectUnchanged(_ session: TwoMLSSession) throws {
			let nowRecv = try #require(session.recvGroup).makeGroupEntry(
				kind: .checkpoint)
			let nowSend = try #require(session.sendGroup).makeGroupEntry(
				kind: .checkpoint)
			#expect(nowRecv == recv)
			#expect(nowSend == send)
			#expect(session.stateSeq == stateSeq)
			#expect(session.pendingSideBand == pendingSideBand)
			#expect(session.owedBind == nil)
			if case .initiating(let eph) = session.pqInflight {
				#expect(eph.ek == ek)
			} else {
				Issue.record(
					"expected pqInflight to remain .initiating, got \(String(describing: session.pqInflight))"
				)
			}
		}
	}

	/// A `pqRatchetBind` whose bind commit throws (here because the send-PQ
	/// signing key is unavailable) leaves the initiator exactly as it was —
	/// groups, `pqInflight`, `pendingSideBand`, `owedBind` and `stateSeq` —
	/// and once the key is back the same CT binds and the bind is discharged
	/// to the peer.
	@available(iOS 26, macOS 26, *)
	@Test func ratchetBindFailureLeavesStateUntouchedAndRetryBinds() throws {
		var (alice, bob) = try Self.fullyEstablishedTurnOnBob()
		_ = try bob.prepareToEncrypt()
		_ = try bob.encrypt(Data("m".utf8))
		let ekFrame = try #require(bob.pqPendingOutbound())
		let ctFrame = try alice.pqRatchetRespond(ekFrame).frame

		let signingKey = try #require(bob.leafKeys.sendPQ.current)
		bob.leafKeys.sendPQ.current = nil
		let snapshot = try BindSnapshot(bob)

		#expect(throws: TwoMLSError.credentialUnknown) {
			try bob.pqRatchetBind(ctFrame)
		}
		try snapshot.expectUnchanged(bob)

		bob.leafKeys.sendPQ.current = signingKey
		_ = try bob.pqRatchetBind(ctFrame)
		#expect(bob.owedBind != nil)

		let prepared = try bob.prepareToEncrypt()
		#expect(prepared.didCommit)
		let boundFrame = try bob.encrypt(Data("bound".utf8)).frame
		let decrypted = try alice.processIncomingDecrypted(boundFrame)
		#expect(decrypted.applicationMessage == Data("bound".utf8))
		#expect(alice.myPQTurn)
	}

	#if DEBUG
		/// A fault injected at the end of `pqRatchetBind`, after every
		/// state change it makes, leaves the initiator exactly as it was, and
		/// a retry of the same CT then binds.
		@available(iOS 26, macOS 26, *)
		@Test func ratchetBindFaultBeforeWriteBackLeavesStateUntouched() throws {
			var (alice, bob) = try Self.fullyEstablishedTurnOnBob()
			_ = try bob.prepareToEncrypt()
			_ = try bob.encrypt(Data("m".utf8))
			let ekFrame = try #require(bob.pqPendingOutbound())
			let ctFrame = try alice.pqRatchetRespond(ekFrame).frame
			let snapshot = try BindSnapshot(bob)

			try TwoMLSSessionTestHooks.withIsolatedFaults {
				TwoMLSSessionTestHooks.armFault("pqRatchetBind.beforeWriteBack")
				#expect(throws: InjectedTestFault.self) {
					try bob.pqRatchetBind(ctFrame)
				}
			}
			try snapshot.expectUnchanged(bob)

			_ = try bob.pqRatchetBind(ctFrame)
			#expect(bob.owedBind != nil)
		}
	#endif
}
