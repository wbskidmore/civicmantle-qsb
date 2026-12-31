package pqcrypto

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha3"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"sync"
)

// HybridPQAlgorithm identifies the zero-dependency hybrid classical + post-quantum
// hash-based signature scheme (Ed25519 + XMSS/WOTS+-style Merkle tree over SHA3-256).
// In FIPS 140-3 HSM deployments, the AuditSigner interface can directly swap to
// NIST FIPS 204 (ML-DSA-65) or FIPS 205 (SLH-DSA) without altering caller code.
const (
	HybridPQAlgorithm = "HYBRID-ED25519+MERKLE-WOTS-SHA3-256"
	wotsLogW          = 4  // Winternitz parameter w = 16 (4-bit nibbles)
	wotsW             = 16 // max chain steps = w - 1 = 15
	wotsLen1          = 64 // 256-bit digest / 4 bits
	wotsLen2          = 3  // checksum fits in 3 base-16 digits (max 64*15 = 960 < 4096)
	wotsLen           = wotsLen1 + wotsLen2
	defaultTreeHeight = 8 // 256 one-time signatures per Merkle epoch
)

// HybridPublicKey is the serializable verification key for the audit ledger.
type HybridPublicKey struct {
	Algorithm  string `json:"algorithm"`
	Ed25519Pub string `json:"ed25519_pub_b64"`
	MerkleRoot string `json:"merkle_root_b64"`
	TreeHeight int    `json:"tree_height"`
}

// HybridSignature holds both classical Ed25519 and post-quantum Merkle-WOTS+ proofs.
type HybridSignature struct {
	Algorithm  string   `json:"algorithm"`
	Ed25519Sig string   `json:"ed25519_sig_b64"`
	LeafIndex  uint32   `json:"leaf_index"`
	WOTSSig    string   `json:"wots_sig_b64"`
	AuthPath   []string `json:"auth_path_b64"`
}

// AuditSigner defines the crypto-agile signing interface for Plane 4 audit records.
type AuditSigner interface {
	Sign(message []byte) (*HybridSignature, error)
	PublicKey() HybridPublicKey
}

// HybridMerkleSigner produces dual classical (Ed25519) + post-quantum (Merkle-WOTS+ SHA3-256) signatures.
type HybridMerkleSigner struct {
	mu          sync.Mutex
	edPriv      ed25519.PrivateKey
	edPub       ed25519.PublicKey
	masterSeed  [32]byte
	height      int
	leaves      [][32]byte
	tree        [][][32]byte
	nextLeafIdx uint32
}

// NewHybridMerkleSigner generates a fresh Ed25519 key pair and a SHA3-256 Merkle-WOTS+ tree.
func NewHybridMerkleSigner(height int) (*HybridMerkleSigner, error) {
	if height <= 0 || height > 12 {
		height = defaultTreeHeight
	}
	edPub, edPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate ed25519 key: %w", err)
	}
	var seed [32]byte
	if _, err := io.ReadFull(rand.Reader, seed[:]); err != nil {
		return nil, fmt.Errorf("generate pq seed: %w", err)
	}

	numLeaves := 1 << height
	leaves := make([][32]byte, numLeaves)
	for i := 0; i < numLeaves; i++ {
		leaves[i] = deriveWOTSPublicLeaf(seed, uint32(i))
	}

	tree := buildMerkleTree(leaves)

	return &HybridMerkleSigner{
		edPriv:     edPriv,
		edPub:      edPub,
		masterSeed: seed,
		height:     height,
		leaves:     leaves,
		tree:       tree,
	}, nil
}

// PublicKey returns the exportable verification key.
func (s *HybridMerkleSigner) PublicKey() HybridPublicKey {
	root := s.tree[len(s.tree)-1][0]
	return HybridPublicKey{
		Algorithm:  HybridPQAlgorithm,
		Ed25519Pub: base64.StdEncoding.EncodeToString(s.edPub),
		MerkleRoot: base64.StdEncoding.EncodeToString(root[:]),
		TreeHeight: s.height,
	}
}

// Sign signs message with both Ed25519 and the next unused WOTS+ leaf + Merkle authentication path.
func (s *HybridMerkleSigner) Sign(message []byte) (*HybridSignature, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if int(s.nextLeafIdx) >= len(s.leaves) {
		return nil, errors.New("merkle-wots epoch exhausted: rotate signing tree")
	}

	idx := s.nextLeafIdx
	s.nextLeafIdx++

	edSig := ed25519.Sign(s.edPriv, message)

	digest := sha3.Sum256(message)
	digits := wotsMessageDigits(digest)

	wotsSigBytes := make([]byte, 0, wotsLen*32)
	for chainIdx := 0; chainIdx < wotsLen; chainIdx++ {
		sk := deriveWOTSChainSecret(s.masterSeed, idx, uint16(chainIdx))
		val := hashChain(sk, 0, digits[chainIdx], idx, uint16(chainIdx))
		wotsSigBytes = append(wotsSigBytes, val[:]...)
	}

	authPath := make([]string, s.height)
	cur := int(idx)
	for level := 0; level < s.height; level++ {
		sibling := cur ^ 1
		sibHash := s.tree[level][sibling]
		authPath[level] = base64.StdEncoding.EncodeToString(sibHash[:])
		cur >>= 1
	}

	return &HybridSignature{
		Algorithm:  HybridPQAlgorithm,
		Ed25519Sig: base64.StdEncoding.EncodeToString(edSig),
		LeafIndex:  idx,
		WOTSSig:    base64.StdEncoding.EncodeToString(wotsSigBytes),
		AuthPath:   authPath,
	}, nil
}

// VerifyHybridSignature verifies both the classical Ed25519 signature and the
// post-quantum Merkle-WOTS+ SHA3-256 signature against pub.
func VerifyHybridSignature(pub HybridPublicKey, message []byte, sig *HybridSignature) error {
	if sig == nil {
		return errors.New("nil signature")
	}
	if sig.Algorithm != HybridPQAlgorithm {
		return fmt.Errorf("unexpected algorithm %q", sig.Algorithm)
	}

	// 1. Classical Ed25519 verification
	edPubBytes, err := base64.StdEncoding.DecodeString(pub.Ed25519Pub)
	if err != nil {
		return fmt.Errorf("decode ed25519 pub: %w", err)
	}
	edSigBytes, err := base64.StdEncoding.DecodeString(sig.Ed25519Sig)
	if err != nil {
		return fmt.Errorf("decode ed25519 sig: %w", err)
	}
	if !ed25519.Verify(ed25519.PublicKey(edPubBytes), message, edSigBytes) {
		return errors.New("ed25519 verification failed")
	}

	// 2. Post-Quantum WOTS+ + Merkle authentication path verification
	if len(sig.AuthPath) != pub.TreeHeight {
		return fmt.Errorf("auth path length %d != tree height %d", len(sig.AuthPath), pub.TreeHeight)
	}
	wotsSigBytes, err := base64.StdEncoding.DecodeString(sig.WOTSSig)
	if err != nil {
		return fmt.Errorf("decode wots sig: %w", err)
	}
	if len(wotsSigBytes) != wotsLen*32 {
		return fmt.Errorf("invalid wots sig length %d", len(wotsSigBytes))
	}

	digest := sha3.Sum256(message)
	digits := wotsMessageDigits(digest)

	// Complete each WOTS+ chain from digit[i] up to w-1 to recover the leaf public key
	leafHash := sha3.New256()
	leafHash.Write([]byte("QSB-WOTS-LEAF"))
	var idxBuf [4]byte
	binary.BigEndian.PutUint32(idxBuf[:], sig.LeafIndex)
	leafHash.Write(idxBuf[:])

	for chainIdx := 0; chainIdx < wotsLen; chainIdx++ {
		var sigNode [32]byte
		copy(sigNode[:], wotsSigBytes[chainIdx*32:(chainIdx+1)*32])
		stepsRemaining := (wotsW - 1) - digits[chainIdx]
		pkNode := hashChain(sigNode, digits[chainIdx], stepsRemaining, sig.LeafIndex, uint16(chainIdx))
		leafHash.Write(pkNode[:])
	}
	var curHash [32]byte
	copy(curHash[:], leafHash.Sum(nil))

	// Walk Merkle authentication path to root
	curIdx := sig.LeafIndex
	for level := 0; level < pub.TreeHeight; level++ {
		sibBytes, err := base64.StdEncoding.DecodeString(sig.AuthPath[level])
		if err != nil || len(sibBytes) != 32 {
			return fmt.Errorf("invalid auth path node at level %d", level)
		}
		var sibHash [32]byte
		copy(sibHash[:], sibBytes)
		if curIdx&1 == 0 {
			curHash = hashPair(curHash, sibHash)
		} else {
			curHash = hashPair(sibHash, curHash)
		}
		curIdx >>= 1
	}

	expectedRoot, err := base64.StdEncoding.DecodeString(pub.MerkleRoot)
	if err != nil || len(expectedRoot) != 32 {
		return errors.New("invalid expected merkle root")
	}
	if !bytes.Equal(curHash[:], expectedRoot) {
		return errors.New("post-quantum merkle-wots verification failed")
	}
	return nil
}

func deriveWOTSChainSecret(seed [32]byte, leafIdx uint32, chainIdx uint16) [32]byte {
	h := sha3.New256()
	h.Write([]byte("QSB-WOTS-SK"))
	h.Write(seed[:])
	var buf [6]byte
	binary.BigEndian.PutUint32(buf[0:4], leafIdx)
	binary.BigEndian.PutUint16(buf[4:6], chainIdx)
	h.Write(buf[:])
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

func hashChain(in [32]byte, startStep, steps int, leafIdx uint32, chainIdx uint16) [32]byte {
	cur := in
	var meta [8]byte
	binary.BigEndian.PutUint32(meta[0:4], leafIdx)
	binary.BigEndian.PutUint16(meta[4:6], chainIdx)
	for s := 0; s < steps; s++ {
		binary.BigEndian.PutUint16(meta[6:8], uint16(startStep+s))
		h := sha3.New256()
		h.Write([]byte("QSB-WOTS-STEP"))
		h.Write(meta[:])
		h.Write(cur[:])
		copy(cur[:], h.Sum(nil))
	}
	return cur
}

func deriveWOTSPublicLeaf(seed [32]byte, leafIdx uint32) [32]byte {
	leafHash := sha3.New256()
	leafHash.Write([]byte("QSB-WOTS-LEAF"))
	var idxBuf [4]byte
	binary.BigEndian.PutUint32(idxBuf[:], leafIdx)
	leafHash.Write(idxBuf[:])

	for chainIdx := 0; chainIdx < wotsLen; chainIdx++ {
		sk := deriveWOTSChainSecret(seed, leafIdx, uint16(chainIdx))
		pk := hashChain(sk, 0, wotsW-1, leafIdx, uint16(chainIdx))
		leafHash.Write(pk[:])
	}
	var out [32]byte
	copy(out[:], leafHash.Sum(nil))
	return out
}

func wotsMessageDigits(digest [32]byte) [wotsLen]int {
	var digits [wotsLen]int
	checksum := 0
	for i := 0; i < 32; i++ {
		hi := int((digest[i] >> 4) & 0x0f)
		lo := int(digest[i] & 0x0f)
		digits[2*i] = hi
		digits[2*i+1] = lo
		checksum += (wotsW - 1 - hi) + (wotsW - 1 - lo)
	}
	// Encode checksum in 3 base-16 digits (big-endian)
	digits[wotsLen1] = (checksum >> 8) & 0x0f
	digits[wotsLen1+1] = (checksum >> 4) & 0x0f
	digits[wotsLen1+2] = checksum & 0x0f
	return digits
}

func hashPair(left, right [32]byte) [32]byte {
	h := sha3.New256()
	h.Write([]byte("QSB-MERKLE-NODE"))
	h.Write(left[:])
	h.Write(right[:])
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

func buildMerkleTree(leaves [][32]byte) [][][32]byte {
	levels := [][][32]byte{leaves}
	cur := leaves
	for len(cur) > 1 {
		next := make([][32]byte, len(cur)/2)
		for i := 0; i < len(cur); i += 2 {
			next[i/2] = hashPair(cur[i], cur[i+1])
		}
		levels = append(levels, next)
		cur = next
	}
	return levels
}
