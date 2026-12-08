package mldsa

import (
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"math"
	"sync"

	"github.com/C18519898242/threshold-mldsa/internal/fips204"
	"github.com/C18519898242/threshold-mldsa/internal/ring"
	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
)

const (
	signRound1CommitW    uint8 = 31
	signRound2RevealW    uint8 = 32
	signRound3Respond    uint8 = 33
	signRound1DomainByte uint8 = 1 // §7.4 round domain byte bound into comWForSlot

	msgModePure       uint8 = 0x00
	msgModeExternalMu uint8 = 0x01

	signR3AcceptedBytes = 1 + (ring.L+ring.K)*ring.N*4 // 1 + 2816*4 = 11265 bytes
)

// SignSession drives strict per-key sequential 3-of-3 signing with atomic Consumed state (§7, §8).
type SignSession interface {
	StartBatch() (RoundMessage, error)
	AdvanceRound2(r1 [2]RoundMessage) (RoundMessage, error)
	AdvanceRound3(r2 [2]RoundMessage) (RoundMessage, error)
	Finalize(r3 [2]RoundMessage) (sig []byte, retry bool, err error)
	SuspectEvents() []SuspectEvidence
	Zeroize()
}

type slotMask struct {
	y1     ring.IntVecL
	y2     ring.IntVecK
	delta1 [ring.L][ring.N]float64
	delta2 [ring.K][ring.N]float64
	w      ring.VecK
	salt   [32]byte
}

func (m *slotMask) zeroizeSecrets() {
	ring.ZeroizeIntVecL(&m.y1)
	ring.ZeroizeIntVecK(&m.y2)
	clear(m.delta1[:])
	clear(m.delta2[:])
}

type batchStep uint8

const (
	batchIdle batchStep = iota
	batchR1Committed
	batchR2Opened
	batchR3Consumed
)

type signSession struct {
	muLock sync.Mutex

	share   *KeyShare
	params  ProfileParams
	guard   SessionGuard
	matA    ring.Mat
	circlPK *mldsa65.PublicKey // nil in ExternalMu mode or unpacked lazily if needed

	sessionID [32]byte
	msgMode   uint8
	msg       []byte
	ctx       []byte
	mu        [64]byte
	signCtx   []byte

	batch     uint32
	step      batchStep
	done      bool
	exhausted bool
	leaseHeld bool

	slots       []slotMask     // length = ParallelSlots
	comW        [][3][64]byte  // [slot][partyIdx]
	echoComHash [64]byte       // per-batch EchoComHash
	wAgg        []ring.VecK    // [slot]
	w0          []ring.IntVecK // [slot]
	w1          []ring.VecK    // [slot]
	cTilde      [][48]byte     // [slot]
	cBall       []ring.IntPoly // [slot]
	peerW       [][3]ring.VecK // [slot][partyIdx]
	myAccepted  []bool         // [slot]
	myZ1        []ring.IntVecL // [slot]
	myZ2        []ring.IntVecK // [slot]

	suspects []SuspectEvidence
}

// NewPureSignSession constructs a pure ML-DSA 3-of-3 signing session (§7.1, §8).
// Validates len(ctx) <= 255 (ErrContextTooLong) and non-nil shared guard (ErrMissingGuard)
// prior to sampling any nonce or emitting Round 1 commitments (R3-01, M1-P2-01).
func NewPureSignSession(share *KeyShare, sessionID [32]byte, msg, ctx []byte, guard SessionGuard) (SignSession, error) {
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
	s, err := newBaseSignSession(share, sessionID, msgModePure, mu, guard)
	if err != nil {
		return nil, err
	}
	s.msg = append([]byte(nil), msg...)
	s.ctx = append([]byte(nil), ctx...)

	var pkCircl mldsa65.PublicKey
	if err := pkCircl.UnmarshalBinary(share.PK[:]); err != nil {
		return nil, fmt.Errorf("%w: invalid PK in KeyShare: %v", ErrInvalidMessage, err)
	}
	s.circlPK = &pkCircl
	return s, nil
}

// NewExternalMuSignSession constructs an external-mu 3-of-3 signing session (§7.1, §8).
// Validates len(mu) == 64 (ErrInvalidMuLength) and non-nil shared guard (ErrMissingGuard)
// prior to sampling any nonce or emitting Round 1 commitments.
func NewExternalMuSignSession(share *KeyShare, sessionID [32]byte, mu []byte, guard SessionGuard) (SignSession, error) {
	if len(mu) != 64 {
		return nil, ErrInvalidMuLength
	}
	var muArr [64]byte
	copy(muArr[:], mu)
	return newBaseSignSession(share, sessionID, msgModeExternalMu, muArr, guard)
}

func newBaseSignSession(share *KeyShare, sessionID [32]byte, msgMode uint8, mu [64]byte, guard SessionGuard) (*signSession, error) {
	if share == nil || !share.PartyID.Valid() {
		return nil, fmt.Errorf("%w: nil or invalid KeyShare", ErrInvalidMessage)
	}
	if guard == nil {
		return nil, ErrMissingGuard
	}
	params, err := GetParams(share.Profile)
	if err != nil {
		return nil, err
	}
	pathBytes := share.PathBytes
	if len(pathBytes) == 0 {
		pathBytes = rootPathBytes
	}

	// signCtx = suiteID || keyContext || pathBytes || pkHash || orderedPartyIDs || uint8(msgMode) || mu || sessionID (§2.4)
	signCtx := make([]byte, 0, len(params.SuiteID)+32+len(pathBytes)+64+3+1+64+32)
	signCtx = append(signCtx, params.SuiteID[:]...)
	signCtx = append(signCtx, share.KeyContext[:]...)
	signCtx = append(signCtx, pathBytes...)
	signCtx = append(signCtx, share.PKHash[:]...)
	signCtx = append(signCtx, orderedPartyIDsBytes...)
	signCtx = append(signCtx, msgMode)
	signCtx = append(signCtx, mu[:]...)
	signCtx = append(signCtx, sessionID[:]...)

	k := int(params.ParallelSlots)
	return &signSession{
		share:      share,
		params:     params,
		guard:      guard,
		matA:       fips204.ExpandA(share.Rho),
		sessionID:  sessionID,
		msgMode:    msgMode,
		mu:         mu,
		signCtx:    signCtx,
		slots:      make([]slotMask, k),
		comW:       make([][3][64]byte, k),
		wAgg:       make([]ring.VecK, k),
		w0:         make([]ring.IntVecK, k),
		w1:         make([]ring.VecK, k),
		cTilde:     make([][48]byte, k),
		cBall:      make([]ring.IntPoly, k),
		peerW:      make([][3]ring.VecK, k),
		myAccepted: make([]bool, k),
		myZ1:       make([]ring.IntVecL, k),
		myZ2:       make([]ring.IntVecK, k),
	}, nil
}

func (s *signSession) Zeroize() {
	s.muLock.Lock()
	defer s.muLock.Unlock()
	s.zeroizeBatchLocked()
	s.releaseLeaseLocked()
	s.done = true
}

func (s *signSession) pathBytesOrRoot() []byte {
	if len(s.share.PathBytes) == 0 {
		return rootPathBytes
	}
	return s.share.PathBytes
}

func (s *signSession) releaseLeaseLocked() {
	if s.leaseHeld {
		s.guard.ReleaseKeyLease(s.share.KeyContext, s.pathBytesOrRoot(), s.sessionID)
		s.leaseHeld = false
	}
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
	for i := range s.slots {
		s.slots[i].zeroizeSecrets()
		ring.ZeroizeIntVecL(&s.myZ1[i])
		ring.ZeroizeIntVecK(&s.myZ2[i])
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
		[]byte("mldsa-tss/sign-r1/v4"),
		s.signCtx,
		hdr[:],
		salt,
		packedW,
	)
	return com
}

func randUniformOpenZeroOne() (float64, error) {
	var b [8]byte
	for {
		if _, err := rand.Read(b[:]); err != nil {
			return 0, err
		}
		v := binary.LittleEndian.Uint64(b[:]) >> 11 // 53 bits in [0, 2^53)
		if v != 0 {
			return float64(v) / float64(uint64(1)<<53), nil
		}
	}
}

func sampleDrop2Mask(nu, rPrime uint32) (sm slotMask, err error) {
	const dim = (ring.L + ring.K) * ring.N // 2816
	const totalG = dim + 2                 // 2818 (Drop-2 scaling)
	var g [totalG]float64
	defer clear(g[:])
	var normSq float64

	for i := 0; i < totalG; i += 2 {
		u1, err := randUniformOpenZeroOne()
		if err != nil {
			sm.zeroizeSecrets()
			return sm, err
		}
		u2, err := randUniformOpenZeroOne()
		if err != nil {
			sm.zeroizeSecrets()
			return sm, err
		}
		mag := math.Sqrt(-2.0 * math.Log(u1))
		theta := 2.0 * math.Pi * u2
		g0 := mag * math.Cos(theta)
		g1 := mag * math.Sin(theta)
		g[i] = g0
		g[i+1] = g1
		normSq += g0*g0 + g1*g1
	}

	invNorm := 1.0 / math.Sqrt(normSq)
	scale1 := float64(nu) * float64(rPrime) * invNorm
	scale2 := float64(rPrime) * invNorm

	idx := 0
	for a := 0; a < ring.L; a++ {
		for u := 0; u < ring.N; u++ {
			yTilde := g[idx] * scale1
			yInt := int32(math.Floor(yTilde + 0.5))
			sm.y1[a][u] = yInt
			sm.delta1[a][u] = yTilde - float64(yInt)
			idx++
		}
	}
	for b := 0; b < ring.K; b++ {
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
	if !s.leaseHeld {
		if err := s.guard.AcquireKeyLease(s.share.KeyContext, s.pathBytesOrRoot(), s.sessionID); err != nil {
			return RoundMessage{}, err
		}
		s.leaseHeld = true
	}

	k := int(s.params.ParallelSlots)
	payload := make([]byte, 4+k*64)
	binary.BigEndian.PutUint32(payload[0:4], s.batch)

	selfIdx := int(s.share.PartyID) - 1
	for m := 0; m < k; m++ {
		sm, err := sampleDrop2Mask(s.params.Nu, s.params.RPrime)
		if err != nil {
			s.abortLocked()
			return RoundMessage{}, err
		}
		if _, err := rand.Read(sm.salt[:]); err != nil {
			sm.zeroizeSecrets()
			s.abortLocked()
			return RoundMessage{}, err
		}
		sm.w = computePublicT(s.matA, sm.y1, sm.y2)
		s.slots[m] = sm
		s.peerW[m][selfIdx] = sm.w

		packedW := fips204.PackModQ(sm.w)
		com := s.comWForSlot(s.batch, uint32(m), s.share.PartyID, sm.salt[:], packedW)
		sm.zeroizeSecrets()
		s.comW[m][selfIdx] = com
		copy(payload[4+m*64:4+(m+1)*64], com[:])
	}

	s.step = batchR1Committed
	return RoundMessage{
		SessionID: s.sessionID,
		From:      s.share.PartyID,
		Phase:     signRound1CommitW,
		Payload:   payload,
	}, nil
}

func (s *signSession) AdvanceRound2(r1 [2]RoundMessage) (RoundMessage, error) {
	s.muLock.Lock()
	defer s.muLock.Unlock()

	if s.done {
		return RoundMessage{}, s.doneErr()
	}
	if s.step != batchR1Committed {
		return RoundMessage{}, fmt.Errorf("%w: AdvanceRound2 called in step %d", ErrInvalidMessage, s.step)
	}

	ordered, err := validatePeerMessages(s.sessionID, s.share.PartyID, signRound1CommitW, r1)
	if err != nil {
		return RoundMessage{}, err
	}

	k := int(s.params.ParallelSlots)
	wantLen := 4 + k*64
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
		for m := 0; m < k; m++ {
			copy(s.comW[m][pIdx][:], msg.Payload[4+m*64:4+(m+1)*64])
		}
	}

	// EchoComHash = SHAKE256("mldsa-tss/sign-echo/v4" || signCtx || uint32BE(b) || Commitments^(1) || Commitments^(2) || Commitments^(3), 64)
	var batchBE [4]byte
	binary.BigEndian.PutUint32(batchBE[:], s.batch)
	parts := make([][]byte, 0, 3+3*k)
	parts = append(parts, []byte("mldsa-tss/sign-echo/v4"), s.signCtx, batchBE[:])
	for pIdx := 0; pIdx < 3; pIdx++ {
		for m := 0; m < k; m++ {
			parts = append(parts, s.comW[m][pIdx][:])
		}
	}
	shake256Fixed(s.echoComHash[:], parts...)

	slotRevealSize := 32 + fips204.PackedModQSize
	payload := make([]byte, 4+64+k*slotRevealSize)
	binary.BigEndian.PutUint32(payload[0:4], s.batch)
	copy(payload[4:68], s.echoComHash[:])
	off := 68
	for m := 0; m < k; m++ {
		copy(payload[off:off+32], s.slots[m].salt[:])
		off += 32
		packedW := fips204.PackModQ(s.slots[m].w)
		copy(payload[off:off+fips204.PackedModQSize], packedW)
		off += fips204.PackedModQSize
	}

	s.step = batchR2Opened
	return RoundMessage{
		SessionID: s.sessionID,
		From:      s.share.PartyID,
		Phase:     signRound2RevealW,
		Payload:   payload,
	}, nil
}

func (s *signSession) AdvanceRound3(r2 [2]RoundMessage) (RoundMessage, error) {
	s.muLock.Lock()
	defer s.muLock.Unlock()

	if s.done {
		return RoundMessage{}, s.doneErr()
	}
	if s.step == batchR3Consumed {
		return RoundMessage{}, ErrSlotAlreadyConsumed
	}
	if s.step != batchR2Opened {
		return RoundMessage{}, fmt.Errorf("%w: AdvanceRound3 called in step %d", ErrInvalidMessage, s.step)
	}

	ordered, err := validatePeerMessages(s.sessionID, s.share.PartyID, signRound2RevealW, r2)
	if err != nil {
		return RoundMessage{}, err
	}

	k := int(s.params.ParallelSlots)
	slotRevealSize := 32 + fips204.PackedModQSize
	wantLen := 4 + 64 + k*slotRevealSize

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
		for m := 0; m < k; m++ {
			salt := msg.Payload[off : off+32]
			off += 32
			packedW := msg.Payload[off : off+fips204.PackedModQSize]
			off += fips204.PackedModQSize

			gotCom := s.comWForSlot(s.batch, uint32(m), msg.From, salt, packedW)
			if gotCom != s.comW[m][pIdx] {
				s.abortLocked()
				return RoundMessage{}, &IdentifiableAbortError{Party: msg.From, Reason: fmt.Sprintf("Round 2 w commitment mismatch at slot %d", m)}
			}
			peerW, uErr := fips204.UnpackModQ(packedW)
			if uErr != nil {
				s.abortLocked()
				return RoundMessage{}, &IdentifiableAbortError{Party: msg.From, Reason: fmt.Sprintf("non-canonical Round 2 w at slot %d", m)}
			}
			s.peerW[m][pIdx] = peerW
		}
	}

	// Derive FIPS 204 challenges before consuming slots.
	for m := 0; m < k; m++ {
		var wSum ring.VecK
		for pIdx := 0; pIdx < 3; pIdx++ {
			wSum = ring.VecKAddModQ(wSum, s.peerW[m][pIdx])
		}
		s.wAgg[m] = wSum
		for b := 0; b < ring.K; b++ {
			for u := 0; u < ring.N; u++ {
				s.w1[m][b][u], s.w0[m][b][u] = fips204.DecomposeFIPS(wSum[b][u])
			}
		}
		w1Packed := fips204.PackW1(s.w1[m])
		shake256Fixed(s.cTilde[m][:], s.mu[:], w1Packed[:])
		s.cBall[m] = fips204.SampleInBall(s.cTilde[m])
	}

	// §2.2 Atomic consumption & quota reservation barrier BEFORE reading s1Share/s2Share.
	pathBytes := s.pathBytesOrRoot()
	if err := s.guard.ReserveSession(s.share.KeyContext, pathBytes, s.sessionID, s.params.MaxQSign); err != nil {
		s.abortLocked()
		return RoundMessage{}, err
	}
	if err := s.guard.ConsumeBatch(s.share.KeyContext, pathBytes, s.sessionID, s.batch); err != nil {
		s.abortLocked()
		return RoundMessage{}, err
	}
	s.step = batchR3Consumed

	// Compute exact integer z = y + c*s, evaluate ||z_approx||_{nu,2} <= r, and immediately zeroize y/delta.
	payload := make([]byte, 0, 4+k*signR3AcceptedBytes)
	payload = appendUint32BE(payload, s.batch)

	rSqLimit := float64(s.params.R) * float64(s.params.R)
	invNuSq := 1.0 / (float64(s.params.Nu) * float64(s.params.Nu))

	for m := 0; m < k; m++ {
		var z1 ring.IntVecL
		var z2 ring.IntVecK
		var sum1SqF, sum2SqF float64

		for a := 0; a < ring.L; a++ {
			cs1 := ring.NegacyclicMulInt(s.cBall[m], s.share.s1Share[a])
			for u := 0; u < ring.N; u++ {
				zCoeff := s.slots[m].y1[a][u] + cs1[u]
				z1[a][u] = zCoeff
				approx := float64(zCoeff) + s.slots[m].delta1[a][u]
				sum1SqF += approx * approx
			}
			clear(cs1[:])
		}
		for b := 0; b < ring.K; b++ {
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
			payload = appendIntVecLLE(payload, z1)
			payload = appendIntVecKLE(payload, z2)
		} else {
			ring.ZeroizeIntVecL(&z1)
			ring.ZeroizeIntVecK(&z2)
			payload = append(payload, 0)
		}
	}

	return RoundMessage{
		SessionID: s.sessionID,
		From:      s.share.PartyID,
		Phase:     signRound3Respond,
		Payload:   payload,
	}, nil
}

func appendIntVecLLE(dst []byte, v ring.IntVecL) []byte {
	var b [4]byte
	for a := 0; a < ring.L; a++ {
		for u := 0; u < ring.N; u++ {
			binary.LittleEndian.PutUint32(b[:], uint32(v[a][u]))
			dst = append(dst, b[:]...)
		}
	}
	return dst
}

func appendIntVecKLE(dst []byte, v ring.IntVecK) []byte {
	var b [4]byte
	for c := 0; c < ring.K; c++ {
		for u := 0; u < ring.N; u++ {
			binary.LittleEndian.PutUint32(b[:], uint32(v[c][u]))
			dst = append(dst, b[:]...)
		}
	}
	return dst
}

type decodedRound3Slot struct {
	accepted bool
	z1       ring.IntVecL
	z2       ring.IntVecK
}

func decodeRound3Payload(from PartyID, expectedBatch uint32, k int, payload []byte) ([]decodedRound3Slot, error) {
	if len(payload) < 4 {
		return nil, &IdentifiableAbortError{Party: from, Reason: "Round 3 payload truncated"}
	}
	if gotB := binary.BigEndian.Uint32(payload[0:4]); gotB != expectedBatch {
		return nil, &IdentifiableAbortError{Party: from, Reason: "Round 3 batch index mismatch"}
	}
	out := make([]decodedRound3Slot, k)
	off := 4
	for m := 0; m < k; m++ {
		if off >= len(payload) {
			return nil, &IdentifiableAbortError{Party: from, Reason: fmt.Sprintf("Round 3 truncated at slot %d", m)}
		}
		flag := payload[off]
		off++
		switch flag {
		case 0:
			out[m].accepted = false
		case 1:
			if off+((ring.L+ring.K)*ring.N*4) > len(payload) {
				return nil, &IdentifiableAbortError{Party: from, Reason: fmt.Sprintf("Round 3 missing z vectors at slot %d", m)}
			}
			out[m].accepted = true
			for a := 0; a < ring.L; a++ {
				for u := 0; u < ring.N; u++ {
					out[m].z1[a][u] = int32(binary.LittleEndian.Uint32(payload[off : off+4]))
					off += 4
				}
			}
			for b := 0; b < ring.K; b++ {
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

func pearsonCorrZ2(a, b ring.IntVecK) float64 {
	const count = float64(ring.K * ring.N)
	var sumA, sumB float64
	for c := 0; c < ring.K; c++ {
		for u := 0; u < ring.N; u++ {
			sumA += float64(a[c][u])
			sumB += float64(b[c][u])
		}
	}
	meanA := sumA / count
	meanB := sumB / count
	var cov, varA, varB float64
	for c := 0; c < ring.K; c++ {
		for u := 0; u < ring.N; u++ {
			da := float64(a[c][u]) - meanA
			db := float64(b[c][u]) - meanB
			cov += da * db
			varA += da * da
			varB += db * db
		}
	}
	denom := math.Sqrt(varA * varB)
	if denom == 0 {
		return 0
	}
	return cov / denom
}

func (s *signSession) checkPerPartyResponse(party PartyID, slotIdx int, z1 ring.IntVecL, z2 ring.IntVecK) error {
	var sum1Sq, sum2Sq int64
	for a := 0; a < ring.L; a++ {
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

	for b := 0; b < ring.K; b++ {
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
	for b := 0; b < ring.K; b++ {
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
	if s.step != batchR3Consumed {
		return nil, false, fmt.Errorf("%w: Finalize called in step %d", ErrInvalidMessage, s.step)
	}

	ordered, err := validatePeerMessages(s.sessionID, s.share.PartyID, signRound3Respond, r3)
	if err != nil {
		return nil, false, err
	}

	k := int(s.params.ParallelSlots)
	var peerSlots [3][]decodedRound3Slot
	selfIdx := int(s.share.PartyID) - 1
	peerSlots[selfIdx] = make([]decodedRound3Slot, k)
	for m := 0; m < k; m++ {
		peerSlots[selfIdx][m] = decodedRound3Slot{
			accepted: s.myAccepted[m],
			z1:       s.myZ1[m],
			z2:       s.myZ2[m],
		}
	}
	for _, msg := range ordered {
		dec, dErr := decodeRound3Payload(msg.From, s.batch, k, msg.Payload)
		if dErr != nil {
			s.abortLocked()
			return nil, false, dErr
		}
		peerSlots[int(msg.From)-1] = dec
	}

	// Iterate deterministically over ALL m = 0 .. K-1 slots (R3-02).
	for m := 0; m < k; m++ {
		if !peerSlots[0][m].accepted || !peerSlots[1][m].accepted || !peerSlots[2][m].accepted {
			continue
		}

		for pIdx := 0; pIdx < 3; pIdx++ {
			if err := s.checkPerPartyResponse(PartyID(pIdx+1), m, peerSlots[pIdx][m].z1, peerSlots[pIdx][m].z2); err != nil {
				s.abortLocked() // abort session cleanly, preserving Consumed state & freeing lease
				return nil, false, err
			}
		}

		// Non-aborting z2 peer correlation telemetry between the two remote peers (OP3-W2).
		pA := int(ordered[0].From) - 1
		pB := int(ordered[1].From) - 1
		if corr := pearsonCorrZ2(peerSlots[pA][m].z2, peerSlots[pB][m].z2); corr > s.params.Z2CorrThreshold {
			s.suspects = append(s.suspects, SuspectEvidence{
				Batch:  s.batch,
				Slot:   uint32(m),
				Reason: "z2_corr",
				Z2Corr: corr,
			})
		}

		// Aggregate exact integers z1^(m), z2^(m).
		var z1Agg ring.IntVecL
		var maxZ1Abs int64
		var maxZ1Coord uint16
		for a := 0; a < ring.L; a++ {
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
		if maxZ1Abs >= ring.Gamma1-ring.Beta {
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
		var fVec ring.IntVecK
		var fExceeds bool
		for b := 0; b < ring.K; b++ {
			ct0 := ring.NegacyclicMulInt(s.cBall[m], s.share.T0[b])
			for u := 0; u < ring.N; u++ {
				z2Sum := int64(peerSlots[0][m].z2[b][u]) + int64(peerSlots[1][m].z2[b][u]) + int64(peerSlots[2][m].z2[b][u])
				fVal := z2Sum - int64(ct0[u])
				if fVal > ring.Gamma2 || fVal < -ring.Gamma2 {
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
		var h ring.VecK
		hintWeight := 0
		for b := 0; b < ring.K; b++ {
			for u := 0; u < ring.N; u++ {
				z0ModQ := ring.ModQ64(int64(s.w0[m][b][u]) - int64(fVec[b][u]))
				hb := fips204.MakeHintFromLowBits(z0ModQ, s.w1[m][b][u])
				h[b][u] = uint32(hb)
				hintWeight += int(hb)
			}
		}
		if hintWeight > ring.Omega {
			continue
		}

		sig, pErr := fips204.PackSig(s.cTilde[m], z1Agg, h)
		if pErr != nil || !s.selfVerify(sig[:]) {
			s.abortLocked() // fail closed, preserve Consumed state & free lease
			return nil, false, ErrInternalSelfVerifyFailed
		}

		s.abortLocked() // frees key lease & clears batch secrets
		return sig[:], false, nil
	}

	s.zeroizeBatchLocked()
	if s.batch+1 < s.params.MaxBatches {
		s.batch++
		s.step = batchIdle
		return nil, true, nil
	}
	s.exhausted = true
	s.abortLocked()
	return nil, false, ErrMaxBatchesExhausted
}

func (s *signSession) selfVerify(sig []byte) bool {
	if !fips204.VerifyMu(s.share.PK[:], s.mu, sig) {
		return false
	}
	if s.msgMode == msgModePure {
		if s.circlPK == nil || !mldsa65.Verify(s.circlPK, s.msg, s.ctx, sig) {
			return false
		}
	}
	return true
}
