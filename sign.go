package mldsa

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"sync"

	"github.com/C18519898242/threshold-mldsa/internal/fips204"
	"github.com/C18519898242/threshold-mldsa/internal/ring"
	"github.com/cloudflare/circl/sign/mldsa/mldsa44"
	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
)

const (
	signRound1CommitW    uint8 = 31
	signRound2RevealW    uint8 = 32
	signRound3Respond    uint8 = 33
	signRound1DomainByte uint8 = 1 // §7.4 round domain byte bound into comWForSlot

	msgModePure       uint8 = 0x00
	msgModeExternalMu uint8 = 0x01
)

// SignSession drives strict per-key sequential 3-of-3 signing with atomic Consumed state (§7, §8).
type SignSession interface {
	StartBatch() (RoundMessage, error)
	AdvanceRound2(r1 [2]RoundMessage) (RoundMessage, error)
	// ReplayRound2 copies the exact opening for the specified batch while
	// still Opened under the original lease. Hosts must fence actual sends.
	ReplayRound2(batch uint32) (RoundMessage, error)
	AdvanceRound3(r2 [2]RoundMessage) (RoundMessage, error)
	Finalize(r3 [2]RoundMessage) (sig []byte, retry bool, err error)
	// CleanupErr reports a failed terminal release independently of Finalize.
	// It is stable after termination. Do not re-sign on a cleanup error.
	CleanupErr() error
	SuspectEvents() []SuspectEvidence
	Zeroize()
}

type slotMask struct {
	y1     ring.IntVec
	y2     ring.IntVec
	delta1 [][ring.N]float64
	delta2 [][ring.N]float64
	w      ring.Vec
	salt   [32]byte
}

func (m *slotMask) zeroizeSecrets() {
	clear(m.salt[:])
	ring.ZeroizeIntVec(m.y1)
	ring.ZeroizeIntVec(m.y2)
	for i := range m.delta1 {
		clear(m.delta1[i][:])
	}
	for i := range m.delta2 {
		clear(m.delta2[i][:])
	}
}

type batchStep uint8

const (
	batchIdle batchStep = iota
	batchR1Committed
	batchR2Opened
	batchResponded
)

type signSession struct {
	muLock sync.Mutex

	share     *KeyShare
	params    ProfileParams
	guard     SessionGuard
	matA      ring.Mat
	circlPK44 *mldsa44.PublicKey // populated in Pure mode for MLDSA44
	circlPK65 *mldsa65.PublicKey // populated in Pure mode for MLDSA65*

	sessionID   [32]byte
	msgMode     uint8
	msg         []byte
	ctx         []byte
	mu          [64]byte
	signCtx     []byte
	frameHeader []byte

	batch      uint32
	step       batchStep
	done       bool
	exhausted  bool
	keyContext [32]byte
	pathBytes  []byte
	leaseToken uint64 // zero means no locally held lease
	cleanupErr error
	opening    RoundMessage

	slots       []slotMask     // length = ParallelSlots
	comW        [][3][64]byte  // [slot][partyIdx]
	echoComHash [64]byte       // per-batch EchoComHash
	wAgg        []ring.Vec     // [slot]
	w0          []ring.IntVec  // [slot]
	w1          []ring.Vec     // [slot]
	cTilde      [][]byte       // [slot]
	cBall       []ring.IntPoly // [slot]
	peerW       [][3]ring.Vec  // [slot][partyIdx]
	myAccepted  []bool         // [slot]
	myZ1        []ring.IntVec  // [slot]
	myZ2        []ring.IntVec  // [slot]

	suspects []SuspectEvidence
}

// NewPureSignSession constructs a pure ML-DSA 3-of-3 signing session (§7.1, §8).
// Validates len(ctx) <= 255 (ErrContextTooLong) and non-nil shared guard (ErrMissingGuard)
// prior to sampling any nonce or emitting Round 1 commitments (R3-01, M1-P2-01).
func NewPureSignSession(share *KeyShare, sessionID [32]byte, msg, ctx []byte, guard SessionGuard) (SignSession, error) {
	return activeProtocol().newPureSignSession(share, sessionID, msg, ctx, guard)
}

func (v protocol) newPureSignSession(share *KeyShare, sessionID [32]byte, msg, ctx []byte, guard SessionGuard) (SignSession, error) {
	if len(ctx) > 255 {
		return nil, ErrContextTooLong
	}
	if share == nil {
		return nil, fmt.Errorf("%w: nil KeyShare", ErrInvalidMessage)
	}
	mu, err := fips204.ComputeMu(share.TR, msg, ctx)
	if err != nil {
		return nil, ErrContextTooLong
	}
	s, err := v.newBaseSignSession(share, sessionID, msgModePure, mu, guard)
	if err != nil {
		return nil, err
	}
	s.msg = append([]byte(nil), msg...)
	s.ctx = append([]byte(nil), ctx...)

	switch s.params.Profile {
	case MLDSA44:
		var pkCircl mldsa44.PublicKey
		if err := pkCircl.UnmarshalBinary(share.PK); err != nil {
			return nil, fmt.Errorf("%w: invalid ML-DSA-44 PK in KeyShare: %v", ErrInvalidMessage, err)
		}
		s.circlPK44 = &pkCircl
	case MLDSA65Default, MLDSA65ExportCompat:
		var pkCircl mldsa65.PublicKey
		if err := pkCircl.UnmarshalBinary(share.PK); err != nil {
			return nil, fmt.Errorf("%w: invalid ML-DSA-65 PK in KeyShare: %v", ErrInvalidMessage, err)
		}
		s.circlPK65 = &pkCircl
	default:
		return nil, ErrUnsupportedParameterSet
	}
	return s, nil
}

// NewExternalMuSignSession constructs an external-mu 3-of-3 signing session (§7.1, §8).
// Validates len(mu) == 64 (ErrInvalidMuLength) and non-nil shared guard (ErrMissingGuard)
// prior to sampling any nonce or emitting Round 1 commitments.
func NewExternalMuSignSession(share *KeyShare, sessionID [32]byte, mu []byte, guard SessionGuard) (SignSession, error) {
	return activeProtocol().newExternalMuSignSession(share, sessionID, mu, guard)
}

func (v protocol) newExternalMuSignSession(share *KeyShare, sessionID [32]byte, mu []byte, guard SessionGuard) (SignSession, error) {
	if len(mu) != 64 {
		return nil, ErrInvalidMuLength
	}
	var muArr [64]byte
	copy(muArr[:], mu)
	return v.newBaseSignSession(share, sessionID, msgModeExternalMu, muArr, guard)
}

func (v protocol) newBaseSignSession(share *KeyShare, sessionID [32]byte, msgMode uint8, mu [64]byte, guard SessionGuard) (*signSession, error) {
	if share == nil || !share.PartyID.Valid() {
		return nil, fmt.Errorf("%w: nil or invalid KeyShare", ErrInvalidMessage)
	}
	if guard == nil {
		return nil, ErrMissingGuard
	}
	params, pathBytes, _, err := validateKeyShareForUse(share, false)
	if err != nil {
		return nil, err
	}
	sc := params.scheme

	signCtx, header, err := v.bind(params)
	if err != nil {
		return nil, err
	}
	signCtx = append(signCtx, share.KeyContext[:]...)
	signCtx = append(signCtx, pathBytes...)
	signCtx = append(signCtx, share.PKHash[:]...)
	signCtx = append(signCtx, orderedPartyIDsBytes...)
	signCtx = append(signCtx, msgMode)
	signCtx = append(signCtx, mu[:]...)
	signCtx = append(signCtx, sessionID[:]...)

	slotsCount := int(params.ParallelSlots)
	cTildes := make([][]byte, slotsCount)
	for i := range cTildes {
		cTildes[i] = make([]byte, sc.CTildeSize)
	}
	return &signSession{
		share:       share,
		params:      params,
		guard:       guard,
		keyContext:  share.KeyContext,
		pathBytes:   bytes.Clone(pathBytes),
		matA:        sc.ExpandA(share.Rho),
		sessionID:   sessionID,
		msgMode:     msgMode,
		mu:          mu,
		signCtx:     signCtx,
		frameHeader: header,
		slots:       make([]slotMask, slotsCount),
		comW:        make([][3][64]byte, slotsCount),
		wAgg:        make([]ring.Vec, slotsCount),
		w0:          make([]ring.IntVec, slotsCount),
		w1:          make([]ring.Vec, slotsCount),
		cTilde:      cTildes,
		cBall:       make([]ring.IntPoly, slotsCount),
		peerW:       make([][3]ring.Vec, slotsCount),
		myAccepted:  make([]bool, slotsCount),
		myZ1:        make([]ring.IntVec, slotsCount),
		myZ2:        make([]ring.IntVec, slotsCount),
	}, nil
}

func (s *signSession) Zeroize() {
	s.muLock.Lock()
	defer s.muLock.Unlock()
	s.abortLocked()
}

func (s *signSession) CleanupErr() error {
	s.muLock.Lock()
	defer s.muLock.Unlock()
	return s.cleanupErr
}

func (s *signSession) checkLeaseLocked() error {
	if err := s.guard.CheckKeyLease(s.keyContext, s.pathBytes, s.sessionID, s.leaseToken); err != nil {
		s.abortLocked()
		return err
	}
	return nil
}

func (s *signSession) releaseLeaseLocked() {
	if s.leaseToken == 0 {
		return
	}
	err := s.guard.ReleaseKeyLease(s.keyContext, s.pathBytes, s.sessionID, s.leaseToken)
	s.leaseToken = 0
	if err != nil {
		s.cleanupErr = fmt.Errorf("%w: %w", ErrLeaseReleaseFailed, err)
	}
}

func (s *signSession) clearOpeningLocked() {
	clear(s.opening.Payload)
	s.opening = RoundMessage{}
}

func (s *signSession) abortLocked() {
	s.zeroizeBatchLocked()
	s.releaseLeaseLocked()
	s.done = true
}

func (s *signSession) doneErr() error {
	if s.exhausted {
		return ErrMaxBatchesExhausted
	}
	return ErrSessionTerminated
}

func (s *signSession) zeroizeBatchLocked() {
	s.clearOpeningLocked()
	for i := range s.slots {
		s.slots[i].zeroizeSecrets()
		ring.ZeroizeIntVec(s.myZ1[i])
		ring.ZeroizeIntVec(s.myZ2[i])
		s.myAccepted[i] = false
	}
}

func (s *signSession) SuspectEvents() []SuspectEvidence {
	s.muLock.Lock()
	defer s.muLock.Unlock()
	out := make([]SuspectEvidence, len(s.suspects))
	copy(out, s.suspects)
	return out
}

func (s *signSession) comWForSlot(batch, slot uint32, party PartyID, salt, packedW []byte) (com [64]byte) {
	var hdr [10]byte
	binary.BigEndian.PutUint32(hdr[0:4], batch)
	binary.BigEndian.PutUint32(hdr[4:8], slot)
	hdr[8] = signRound1DomainByte
	hdr[9] = byte(party)
	shake256Fixed(
		com[:],
		s.signDomain("sign-r1"),
		s.signCtx,
		hdr[:],
		salt,
		packedW,
	)
	return com
}

func randUniformOpenZeroOneFrom(r io.Reader) (float64, error) {
	var b [8]byte
	for {
		if _, err := io.ReadFull(r, b[:]); err != nil {
			return 0, err
		}
		v := binary.LittleEndian.Uint64(b[:]) >> 11 // 53 bits in [0, 2^53)
		if v != 0 {
			return float64(v) / float64(uint64(1)<<53), nil
		}
	}
}

func sampleDrop2MaskFrom(r io.Reader, k, l int, nu, rPrime uint32) (sm slotMask, err error) {
	dim := (l + k) * ring.N // 2048 (ML-DSA-44) or 2816 (ML-DSA-65)
	totalG := dim + 2       // 2050 or 2818 (Drop-2 scaling)
	g := make([]float64, totalG)
	defer clear(g)
	var normSq float64

	for i := 0; i < totalG; i += 2 {
		u1, err := randUniformOpenZeroOneFrom(r)
		if err != nil {
			return slotMask{}, err
		}
		u2, err := randUniformOpenZeroOneFrom(r)
		if err != nil {
			return slotMask{}, err
		}
		mag := math.Sqrt(-2.0 * math.Log(u1))
		theta := 2.0 * math.Pi * u2
		g0 := mag * math.Cos(theta)
		g1 := mag * math.Sin(theta)
		g[i] = g0
		g[i+1] = g1
		normSq += g0*g0 + g1*g1
	}

	sm = slotMask{
		y1:     make(ring.IntVec, l),
		y2:     make(ring.IntVec, k),
		delta1: make([][ring.N]float64, l),
		delta2: make([][ring.N]float64, k),
	}

	invNorm := 1.0 / math.Sqrt(normSq)
	scale1 := float64(nu) * float64(rPrime) * invNorm
	scale2 := float64(rPrime) * invNorm

	idx := 0
	for a := 0; a < l; a++ {
		for u := 0; u < ring.N; u++ {
			yTilde := g[idx] * scale1
			yInt := int32(math.Floor(yTilde + 0.5))
			sm.y1[a][u] = yInt
			sm.delta1[a][u] = yTilde - float64(yInt)
			idx++
		}
	}
	for b := 0; b < k; b++ {
		for u := 0; u < ring.N; u++ {
			yTilde := g[idx] * scale2
			yInt := int32(math.Floor(yTilde + 0.5))
			sm.y2[b][u] = yInt
			sm.delta2[b][u] = yTilde - float64(yInt)
			idx++
		}
	}
	return sm, nil
}

func (s *signSession) StartBatch() (RoundMessage, error) {
	return s.startBatch(rand.Reader)
}

func (s *signSession) startBatch(r io.Reader) (RoundMessage, error) {
	s.muLock.Lock()
	defer s.muLock.Unlock()

	if s.done {
		return RoundMessage{}, s.doneErr()
	}
	if s.step != batchIdle {
		return RoundMessage{}, fmt.Errorf("%w: StartBatch called in step %d", ErrInvalidMessage, s.step)
	}
	if s.batch >= s.params.MaxBatches {
		s.exhausted = true
		s.abortLocked()
		return RoundMessage{}, ErrMaxBatchesExhausted
	}
	if s.leaseToken == 0 {
		token, err := s.guard.AcquireKeyLease(s.keyContext, s.pathBytes, s.sessionID)
		if err != nil {
			if !errors.Is(err, ErrConcurrentSessionActive) {
				s.abortLocked()
			}
			return RoundMessage{}, err
		}
		if token == 0 {
			s.abortLocked()
			return RoundMessage{}, ErrLeaseLost
		}
		s.leaseToken = token
	} else if err := s.checkLeaseLocked(); err != nil {
		return RoundMessage{}, err
	}

	sc := s.params.scheme
	slotsCount := int(s.params.ParallelSlots)
	size := 4 + slotsCount*64
	wire, payload := s.payload(size, size)
	binary.BigEndian.PutUint32(payload[0:4], s.batch)

	selfIdx := int(s.share.PartyID) - 1
	for m := 0; m < slotsCount; m++ {
		sm, err := sampleDrop2MaskFrom(r, sc.K, sc.L, s.params.Nu, s.params.RPrime)
		if err != nil {
			s.abortLocked()
			return RoundMessage{}, err
		}
		if _, err := io.ReadFull(r, sm.salt[:]); err != nil {
			sm.zeroizeSecrets()
			s.abortLocked()
			return RoundMessage{}, err
		}
		sm.w = computePublicT(s.matA, sm.y1, sm.y2)
		s.slots[m] = sm
		s.peerW[m][selfIdx] = sm.w

		packedW := sc.PackModQ(sm.w)
		com := s.comWForSlot(s.batch, uint32(m), s.share.PartyID, sm.salt[:], packedW)
		s.comW[m][selfIdx] = com
		copy(payload[4+m*64:4+(m+1)*64], com[:])
	}

	if err := s.checkLeaseLocked(); err != nil {
		return RoundMessage{}, err
	}
	s.step = batchR1Committed
	return RoundMessage{
		SessionID: s.sessionID,
		From:      s.share.PartyID,
		Phase:     signRound1CommitW,
		Payload:   wire,
	}, nil
}

func (s *signSession) AdvanceRound2(r1 [2]RoundMessage) (RoundMessage, error) {
	s.muLock.Lock()
	defer s.muLock.Unlock()

	if s.done {
		return RoundMessage{}, s.doneErr()
	}
	if s.step == batchR2Opened || s.step == batchResponded {
		return RoundMessage{}, ErrSlotAlreadyConsumed
	}
	if s.step != batchR1Committed {
		return RoundMessage{}, fmt.Errorf("%w: AdvanceRound2 called in step %d", ErrInvalidMessage, s.step)
	}

	if err := s.checkLeaseLocked(); err != nil {
		return RoundMessage{}, err
	}
	ordered, err := s.peerBodies(signRound1CommitW, r1)
	if err != nil {
		return RoundMessage{}, err
	}

	sc := s.params.scheme
	slotsCount := int(s.params.ParallelSlots)
	wantLen := 4 + slotsCount*64
	for _, msg := range ordered {
		if len(msg.Payload) != wantLen {
			s.abortLocked()
			return RoundMessage{}, &IdentifiableAbortError{Party: msg.From, Reason: "invalid Round 1 payload length"}
		}
		if gotB := binary.BigEndian.Uint32(msg.Payload[0:4]); gotB != s.batch {
			s.abortLocked()
			return RoundMessage{}, &IdentifiableAbortError{Party: msg.From, Reason: "Round 1 batch index mismatch"}
		}
		pIdx := int(msg.From) - 1
		for m := 0; m < slotsCount; m++ {
			copy(s.comW[m][pIdx][:], msg.Payload[4+m*64:4+(m+1)*64])
		}
	}

	// Bind the complete ordered commitment set to this signing domain.
	var batchBE [4]byte
	binary.BigEndian.PutUint32(batchBE[:], s.batch)
	parts := make([][]byte, 0, 3+3*slotsCount)
	parts = append(parts, s.signDomain("sign-echo"), s.signCtx, batchBE[:])
	for pIdx := 0; pIdx < 3; pIdx++ {
		for m := 0; m < slotsCount; m++ {
			parts = append(parts, s.comW[m][pIdx][:])
		}
	}
	shake256Fixed(s.echoComHash[:], parts...)

	// Both commits must be acknowledged before constructing any opening.
	// If either result is uncertain, abort without undoing earlier commits.
	if err := s.guard.ReserveSession(s.keyContext, s.pathBytes, s.sessionID, s.leaseToken, s.params.MaxQSign); err != nil {
		s.abortLocked()
		return RoundMessage{}, err
	}
	if err := s.guard.ConsumeBatch(s.keyContext, s.pathBytes, s.sessionID, s.leaseToken, s.batch); err != nil {
		s.abortLocked()
		return RoundMessage{}, err
	}

	slotRevealSize := 32 + sc.PackedModQSize
	size := 4 + 64 + slotsCount*slotRevealSize
	wire, payload := s.payload(size, size)
	binary.BigEndian.PutUint32(payload[0:4], s.batch)
	copy(payload[4:68], s.echoComHash[:])
	off := 68
	for m := 0; m < slotsCount; m++ {
		copy(payload[off:off+32], s.slots[m].salt[:])
		off += 32
		packedW := sc.PackModQ(s.slots[m].w)
		copy(payload[off:off+sc.PackedModQSize], packedW)
		off += sc.PackedModQSize
	}

	s.opening = RoundMessage{SessionID: s.sessionID, From: s.share.PartyID, Phase: signRound2RevealW, Payload: wire}
	s.step = batchR2Opened
	return s.copyOpeningLocked()
}

func (s *signSession) ReplayRound2(batch uint32) (RoundMessage, error) {
	s.muLock.Lock()
	defer s.muLock.Unlock()
	if s.done {
		return RoundMessage{}, s.doneErr()
	}
	if s.step != batchR2Opened || batch != s.batch {
		return RoundMessage{}, ErrInvalidMessage
	}
	return s.copyOpeningLocked()
}

func (s *signSession) copyOpeningLocked() (RoundMessage, error) {
	msg := s.opening
	msg.Payload = bytes.Clone(msg.Payload)
	if err := s.checkLeaseLocked(); err != nil {
		clear(msg.Payload)
		return RoundMessage{}, err
	}
	return msg, nil
}

func (s *signSession) AdvanceRound3(r2 [2]RoundMessage) (RoundMessage, error) {
	s.muLock.Lock()
	defer s.muLock.Unlock()

	if s.done {
		return RoundMessage{}, s.doneErr()
	}
	if s.step == batchResponded {
		return RoundMessage{}, ErrSlotAlreadyConsumed
	}
	if s.step != batchR2Opened {
		return RoundMessage{}, fmt.Errorf("%w: AdvanceRound3 called in step %d", ErrInvalidMessage, s.step)
	}

	if err := s.checkLeaseLocked(); err != nil {
		return RoundMessage{}, err
	}
	ordered, err := s.peerBodies(signRound2RevealW, r2)
	if err != nil {
		return RoundMessage{}, err
	}

	sc := s.params.scheme
	slotsCount := int(s.params.ParallelSlots)
	slotRevealSize := 32 + sc.PackedModQSize
	wantLen := 4 + 64 + slotsCount*slotRevealSize

	for _, msg := range ordered {
		if len(msg.Payload) != wantLen {
			s.abortLocked()
			return RoundMessage{}, &IdentifiableAbortError{Party: msg.From, Reason: "invalid Round 2 payload length"}
		}
		if gotB := binary.BigEndian.Uint32(msg.Payload[0:4]); gotB != s.batch {
			s.abortLocked()
			return RoundMessage{}, &IdentifiableAbortError{Party: msg.From, Reason: "Round 2 batch index mismatch"}
		}
		var peerEcho [64]byte
		copy(peerEcho[:], msg.Payload[4:68])
		if peerEcho != s.echoComHash {
			s.abortLocked()
			return RoundMessage{}, ErrEquivocationDetected
		}

		pIdx := int(msg.From) - 1
		off := 68
		for m := 0; m < slotsCount; m++ {
			salt := msg.Payload[off : off+32]
			off += 32
			packedW := msg.Payload[off : off+sc.PackedModQSize]
			off += sc.PackedModQSize

			gotCom := s.comWForSlot(s.batch, uint32(m), msg.From, salt, packedW)
			if gotCom != s.comW[m][pIdx] {
				s.abortLocked()
				return RoundMessage{}, &IdentifiableAbortError{Party: msg.From, Reason: fmt.Sprintf("Round 2 w commitment mismatch at slot %d", m)}
			}
			peerW, uErr := sc.UnpackModQ(packedW)
			if uErr != nil {
				s.abortLocked()
				return RoundMessage{}, &IdentifiableAbortError{Party: msg.From, Reason: fmt.Sprintf("non-canonical Round 2 w at slot %d", m)}
			}
			s.peerW[m][pIdx] = peerW
		}
	}

	// Derive public challenges before accessing secret shares.
	for m := 0; m < slotsCount; m++ {
		wSum := ring.NewVec(sc.K)
		for pIdx := 0; pIdx < 3; pIdx++ {
			wSum = ring.VecAddModQ(wSum, s.peerW[m][pIdx])
		}
		s.wAgg[m] = wSum
		s.w1[m] = ring.NewVec(sc.K)
		s.w0[m] = ring.NewIntVec(sc.K)
		for b := 0; b < sc.K; b++ {
			for u := 0; u < ring.N; u++ {
				s.w1[m][b][u], s.w0[m][b][u] = sc.DecomposeFIPS(wSum[b][u])
			}
		}
		w1Packed := sc.PackW1(s.w1[m])
		shake256Fixed(s.cTilde[m], s.mu[:], w1Packed)
		s.cBall[m] = sc.SampleInBall(s.cTilde[m])
	}

	s.clearOpeningLocked()
	if err := s.checkLeaseLocked(); err != nil {
		return RoundMessage{}, err
	}

	// Compute exact integer z = y + c*s, evaluate ||z_approx||_{nu,2} <= r, and immediately zeroize y/delta.
	signR3AcceptedBytes := 1 + (sc.L+sc.K)*ring.N*4
	// Append to the wire slice itself so growth preserves the header.
	payload, _ := s.payload(0, 4+slotsCount*signR3AcceptedBytes)
	payload = appendUint32BE(payload, s.batch)

	rSqLimit := float64(s.params.R) * float64(s.params.R)
	invNuSq := 1.0 / (float64(s.params.Nu) * float64(s.params.Nu))

	for m := 0; m < slotsCount; m++ {
		z1 := ring.NewIntVec(sc.L)
		z2 := ring.NewIntVec(sc.K)
		var sum1SqF, sum2SqF float64

		for a := 0; a < sc.L; a++ {
			cs1 := ring.NegacyclicMulInt(s.cBall[m], s.share.s1Share[a])
			for u := 0; u < ring.N; u++ {
				zCoeff := s.slots[m].y1[a][u] + cs1[u]
				z1[a][u] = zCoeff
				approx := float64(zCoeff) + s.slots[m].delta1[a][u]
				sum1SqF += approx * approx
			}
			clear(cs1[:])
		}
		for b := 0; b < sc.K; b++ {
			cs2 := ring.NegacyclicMulInt(s.cBall[m], s.share.s2Share[b])
			for u := 0; u < ring.N; u++ {
				zCoeff := s.slots[m].y2[b][u] + cs2[u]
				z2[b][u] = zCoeff
				approx := float64(zCoeff) + s.slots[m].delta2[b][u]
				sum2SqF += approx * approx
			}
			clear(cs2[:])
		}

		// Immediately zeroize local secret mask and rounding residual.
		s.slots[m].zeroizeSecrets()

		accepted := sum1SqF*invNuSq+sum2SqF <= rSqLimit
		s.myAccepted[m] = accepted
		if accepted {
			s.myZ1[m] = z1
			s.myZ2[m] = z2
			payload = append(payload, 1)
			payload = appendIntVecLE(payload, z1)
			payload = appendIntVecLE(payload, z2)
		} else {
			ring.ZeroizeIntVec(z1)
			ring.ZeroizeIntVec(z2)
			payload = append(payload, 0)
		}
	}

	if err := s.checkLeaseLocked(); err != nil {
		clear(payload)
		return RoundMessage{}, err
	}
	s.step = batchResponded
	return RoundMessage{
		SessionID: s.sessionID,
		From:      s.share.PartyID,
		Phase:     signRound3Respond,
		Payload:   payload,
	}, nil
}

func appendIntVecLE(dst []byte, v ring.IntVec) []byte {
	var b [4]byte
	for c := range v {
		for u := 0; u < ring.N; u++ {
			binary.LittleEndian.PutUint32(b[:], uint32(v[c][u]))
			dst = append(dst, b[:]...)
		}
	}
	return dst
}

type decodedRound3Slot struct {
	accepted bool
	z1       ring.IntVec
	z2       ring.IntVec
}

func decodeRound3Payload(from PartyID, expectedBatch uint32, slotsCount, k, l int, payload []byte) ([]decodedRound3Slot, error) {
	if len(payload) < 4 {
		return nil, &IdentifiableAbortError{Party: from, Reason: "Round 3 payload truncated"}
	}
	if gotB := binary.BigEndian.Uint32(payload[0:4]); gotB != expectedBatch {
		return nil, &IdentifiableAbortError{Party: from, Reason: "Round 3 batch index mismatch"}
	}
	out := make([]decodedRound3Slot, slotsCount)
	off := 4
	needBytes := (l + k) * ring.N * 4
	for m := 0; m < slotsCount; m++ {
		if off >= len(payload) {
			return nil, &IdentifiableAbortError{Party: from, Reason: fmt.Sprintf("Round 3 truncated at slot %d", m)}
		}
		flag := payload[off]
		off++
		switch flag {
		case 0:
			out[m].accepted = false
		case 1:
			if off+needBytes > len(payload) {
				return nil, &IdentifiableAbortError{Party: from, Reason: fmt.Sprintf("Round 3 missing z vectors at slot %d", m)}
			}
			out[m].accepted = true
			out[m].z1 = make(ring.IntVec, l)
			out[m].z2 = make(ring.IntVec, k)
			for a := 0; a < l; a++ {
				for u := 0; u < ring.N; u++ {
					out[m].z1[a][u] = int32(binary.LittleEndian.Uint32(payload[off : off+4]))
					off += 4
				}
			}
			for b := 0; b < k; b++ {
				for u := 0; u < ring.N; u++ {
					out[m].z2[b][u] = int32(binary.LittleEndian.Uint32(payload[off : off+4]))
					off += 4
				}
			}
		default:
			return nil, &IdentifiableAbortError{Party: from, Reason: fmt.Sprintf("invalid accepted flag %d at slot %d", flag, m)}
		}
	}
	if off != len(payload) {
		return nil, &IdentifiableAbortError{Party: from, Reason: "Round 3 trailing bytes"}
	}
	return out, nil
}

// uncenteredCosineZ2 computes <a, b> / (||a||_2 * ||b||_2) for non-aborting telemetry (§7.4 OP7-P2-2).
// Accumulates dot, normA2, normB2 in int64, then converts to float64 BEFORE multiplying/sqrt
// so normA2 * normB2 cannot overflow int64. Returns 0 if either norm is 0.
func uncenteredCosineZ2(a, b ring.IntVec) float64 {
	if len(a) != len(b) || len(a) == 0 {
		return 0
	}
	var dot, normA2, normB2 int64
	for c := range a {
		for u := 0; u < ring.N; u++ {
			av := int64(a[c][u])
			bv := int64(b[c][u])
			dot += av * bv
			normA2 += av * av
			normB2 += bv * bv
		}
	}
	if normA2 == 0 || normB2 == 0 {
		return 0
	}
	return float64(dot) / (math.Sqrt(float64(normA2)) * math.Sqrt(float64(normB2)))
}

func (s *signSession) checkPerPartyResponse(party PartyID, slotIdx int, z1, z2 ring.IntVec) error {
	sc := s.params.scheme
	if len(z1) != sc.L || len(z2) != sc.K {
		return &IdentifiableAbortError{Party: party, Reason: fmt.Sprintf("invalid z dimensions at slot %d", slotIdx)}
	}
	var sum1Sq, sum2Sq int64
	for a := 0; a < sc.L; a++ {
		for u := 0; u < ring.N; u++ {
			v := int64(z1[a][u])
			absV := v
			if absV < 0 {
				absV = -absV
			}
			if absV > s.params.Z1InfCap {
				return &IdentifiableAbortError{Party: party, Reason: fmt.Sprintf("z1 coordinate exceeds overflow/sanity cap at slot %d", slotIdx)}
			}
			sum1Sq += v * v
		}
	}
	if sum1Sq > s.params.Z1L2Cap*s.params.Z1L2Cap {
		return &IdentifiableAbortError{Party: party, Reason: fmt.Sprintf("z1 L2 norm exceeds component cap at slot %d", slotIdx)}
	}

	for b := 0; b < sc.K; b++ {
		for u := 0; u < ring.N; u++ {
			v := int64(z2[b][u])
			absV := v
			if absV < 0 {
				absV = -absV
			}
			if absV > s.params.Z2InfCap {
				return &IdentifiableAbortError{Party: party, Reason: fmt.Sprintf("z2 coordinate exceeds overflow/sanity cap at slot %d", slotIdx)}
			}
			sum2Sq += v * v
		}
	}
	if sum2Sq > s.params.Z2L2Cap*s.params.Z2L2Cap {
		return &IdentifiableAbortError{Party: party, Reason: fmt.Sprintf("z2 L2 norm exceeds component cap at slot %d", slotIdx)}
	}

	nuSq := int64(s.params.Nu) * int64(s.params.Nu)
	maxWeighted := nuSq * int64(s.params.ReceiverR) * int64(s.params.ReceiverR)
	if sum1Sq+nuSq*sum2Sq > maxWeighted {
		return &IdentifiableAbortError{Party: party, Reason: fmt.Sprintf("weighted L2 norm exceeds R=%d at slot %d", s.params.ReceiverR, slotIdx)}
	}

	// Algebraic check: A*z1^(j,m) + z2^(j,m) == w^(j,m) + c^(m)*T^(j) (mod q)
	lhs := computePublicT(s.matA, z1, z2)
	cHat := ring.NTT(ring.IntPolyToPoly(s.cBall[slotIdx]))
	pIdx := int(party) - 1
	for b := 0; b < sc.K; b++ {
		cT := ring.InvNTT(ring.PointwiseMul(cHat, ring.NTT(s.share.PartyPublicT[pIdx][b])))
		for u := 0; u < ring.N; u++ {
			rhs := ring.AddModQ(s.peerW[slotIdx][pIdx][b][u], cT[u])
			if lhs[b][u] != rhs {
				return &IdentifiableAbortError{Party: party, Reason: fmt.Sprintf("algebraic check failed at slot %d", slotIdx)}
			}
		}
	}
	return nil
}

func (s *signSession) Finalize(r3 [2]RoundMessage) ([]byte, bool, error) {
	s.muLock.Lock()
	defer s.muLock.Unlock()

	if s.done {
		return nil, false, s.doneErr()
	}
	if s.step != batchResponded {
		return nil, false, fmt.Errorf("%w: Finalize called in step %d", ErrInvalidMessage, s.step)
	}

	ordered, err := s.peerBodies(signRound3Respond, r3)
	if err != nil {
		return nil, false, err
	}

	sc := s.params.scheme
	slotsCount := int(s.params.ParallelSlots)
	var peerSlots [3][]decodedRound3Slot
	selfIdx := int(s.share.PartyID) - 1
	peerSlots[selfIdx] = make([]decodedRound3Slot, slotsCount)
	for m := 0; m < slotsCount; m++ {
		peerSlots[selfIdx][m] = decodedRound3Slot{
			accepted: s.myAccepted[m],
			z1:       s.myZ1[m],
			z2:       s.myZ2[m],
		}
	}
	for _, msg := range ordered {
		dec, dErr := decodeRound3Payload(msg.From, s.batch, slotsCount, sc.K, sc.L, msg.Payload)
		if dErr != nil {
			s.abortLocked()
			return nil, false, dErr
		}
		peerSlots[int(msg.From)-1] = dec
	}

	// Iterate deterministically over ALL m = 0 .. K-1 slots (R3-02).
	for m := 0; m < slotsCount; m++ {
		if !peerSlots[0][m].accepted || !peerSlots[1][m].accepted || !peerSlots[2][m].accepted {
			continue
		}

		for pIdx := 0; pIdx < 3; pIdx++ {
			if err := s.checkPerPartyResponse(PartyID(pIdx+1), m, peerSlots[pIdx][m].z1, peerSlots[pIdx][m].z2); err != nil {
				s.abortLocked() // abort session cleanly, preserving Consumed state & freeing lease
				return nil, false, err
			}
		}

		// Non-aborting z2 peer correlation telemetry between the two remote peers (OP3-W2, 44-P2-01, OP7-P2-2).
		pA := int(ordered[0].From) - 1
		pB := int(ordered[1].From) - 1
		if corr := uncenteredCosineZ2(peerSlots[pA][m].z2, peerSlots[pB][m].z2); corr > s.params.Z2CorrThreshold {
			s.suspects = append(s.suspects, SuspectEvidence{
				Batch:  s.batch,
				Slot:   uint32(m),
				Reason: "z2_corr",
				Z2Corr: corr,
			})
		}

		// Aggregate exact integers z1^(m), z2^(m).
		z1Agg := ring.NewIntVec(sc.L)
		var maxZ1Abs int64
		var maxZ1Coord uint16
		for a := 0; a < sc.L; a++ {
			for u := 0; u < ring.N; u++ {
				sum := int64(peerSlots[0][m].z1[a][u]) + int64(peerSlots[1][m].z1[a][u]) + int64(peerSlots[2][m].z1[a][u])
				z1Agg[a][u] = int32(sum)
				absSum := sum
				if absSum < 0 {
					absSum = -absSum
				}
				if absSum > maxZ1Abs {
					maxZ1Abs = absSum
					maxZ1Coord = uint16(a*ring.N + u)
				}
			}
		}
		if maxZ1Abs >= int64(sc.Gamma1-sc.Beta) {
			a := int(maxZ1Coord) / ring.N
			u := int(maxZ1Coord) % ring.N
			s.suspects = append(s.suspects, SuspectEvidence{
				Batch:  s.batch,
				Slot:   uint32(m),
				Reason: "z1_inf",
				Coord:  maxZ1Coord,
				PartyContribs: [3]int32{
					peerSlots[0][m].z1[a][u],
					peerSlots[1][m].z1[a][u],
					peerSlots[2][m].z1[a][u],
				},
			})
			continue
		}

		// Compute f = z2^(m) - c^(m)*t0 and check ||f||_inf <= Gamma2.
		fVec := ring.NewIntVec(sc.K)
		var fExceeds bool
		gamma2Lim := int64(sc.Gamma2)
		for b := 0; b < sc.K; b++ {
			ct0 := ring.NegacyclicMulInt(s.cBall[m], s.share.T0[b])
			for u := 0; u < ring.N; u++ {
				z2Sum := int64(peerSlots[0][m].z2[b][u]) + int64(peerSlots[1][m].z2[b][u]) + int64(peerSlots[2][m].z2[b][u])
				fVal := z2Sum - int64(ct0[u])
				if fVal > gamma2Lim || fVal < -gamma2Lim {
					fExceeds = true
					break
				}
				fVec[b][u] = int32(fVal)
			}
			if fExceeds {
				break
			}
		}
		if fExceeds {
			continue
		}

		// Compute hints via circl low-bits shortcut and verify weight(h) <= Omega.
		h := ring.NewVec(sc.K)
		hintWeight := 0
		for b := 0; b < sc.K; b++ {
			for u := 0; u < ring.N; u++ {
				z0ModQ := ring.ModQ64(int64(s.w0[m][b][u]) - int64(fVec[b][u]))
				hb := sc.MakeHintFromLowBits(z0ModQ, s.w1[m][b][u])
				h[b][u] = uint32(hb)
				hintWeight += int(hb)
			}
		}
		if hintWeight > sc.Omega {
			continue
		}

		sig, pErr := sc.PackSig(s.cTilde[m], z1Agg, h)
		if pErr != nil || !s.selfVerify(sig) {
			s.abortLocked() // fail closed, preserve Consumed state & free lease
			return nil, false, ErrInternalSelfVerifyFailed
		}

		// The responses already determine the signature. Report release
		// errors separately, even if the lease expired after Round 3.
		s.abortLocked()
		return sig, false, nil
	}

	s.zeroizeBatchLocked()
	if s.batch+1 < s.params.MaxBatches {
		if err := s.checkLeaseLocked(); err != nil {
			return nil, false, err
		}
		s.batch++
		s.step = batchIdle
		return nil, true, nil
	}
	s.exhausted = true
	s.abortLocked()
	return nil, false, ErrMaxBatchesExhausted
}

func (s *signSession) selfVerify(sig []byte) bool {
	sc := s.params.scheme
	if !sc.VerifyMu(s.share.PK, s.mu, sig) {
		return false
	}
	if s.msgMode == msgModePure {
		switch s.params.Profile {
		case MLDSA44:
			return s.circlPK44 != nil && mldsa44.Verify(s.circlPK44, s.msg, s.ctx, sig)
		case MLDSA65Default, MLDSA65ExportCompat:
			return s.circlPK65 != nil && mldsa65.Verify(s.circlPK65, s.msg, s.ctx, sig)
		default:
			return false
		}
	}
	return true
}
