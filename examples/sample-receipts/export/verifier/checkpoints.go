package main

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
)

// These must match Archytan Lite's internal/checkpoint byte for byte. A
// mismatch makes the checks below fail, never pass.
const (
	checkpointTag    = "ARCHYTAN_LITE_CHECKPOINT_V1:"
	checkpointFormat = "archytan-lite-checkpoint-v1"

	checkpointsFile   = "checkpoints.json"
	checkpointsFormat = "archytan-lite-checkpoints-v1"

	// checkpointLogMessage is the message of the line the gate logs for
	// each checkpoint it makes.
	checkpointLogMessage = "checkpoint: signed the receipt chain's tip"
)

// checkpointRecord mirrors one stored checkpoint as exported. Statement is
// the exact bytes that were signed.
type checkpointRecord struct {
	ID        int64  `json:"id"`
	Seq       int64  `json:"seq"`
	ChainHash string `json:"chain_hash"`
	Statement string `json:"statement"`
	Algorithm string `json:"algorithm"`
	KeyID     string `json:"key_id"`
	Signature string `json:"signature"`
	CreatedAt string `json:"created_at"`
}

type checkpointsDoc struct {
	Format      string             `json:"format"`
	Checkpoints []checkpointRecord `json:"checkpoints"`
}

// checkpointStatement is what a checkpoint attests; its signature covers
// checkpointTag followed by the statement's stored bytes.
type checkpointStatement struct {
	Format        string `json:"format"`
	OperatorURN   string `json:"operator_urn"`
	GatePublicKey string `json:"gate_public_key"`
	Seq           int64  `json:"seq"`
	ChainHash     string `json:"chain_hash"`
	CreatedAt     string `json:"created_at"`
}

// checkpointKey is a checkpoint public key. Its id is the hex SHA-256 of its
// DER SubjectPublicKeyInfo, which is how a checkpoint names its key.
type checkpointKey struct {
	id  string
	pub crypto.PublicKey
	// witness is set for a key given as a witness key file (--witness-keys):
	// a person's security key. Such a key signs only the way a security key
	// does, and no other key is ever accepted for that kind of signature.
	witness *witnessParams
}

func loadCheckpointKeys(paths []string) (map[string]checkpointKey, error) {
	keys := map[string]checkpointKey{}
	for _, path := range paths {
		data, err := os.ReadFile(path)
		if err != nil {
			return nil, fmt.Errorf("read checkpoint key: %w", err)
		}
		block, rest := pem.Decode(data)
		if block == nil || block.Type != "PUBLIC KEY" {
			return nil, fmt.Errorf("checkpoint key %s: want a PEM \"PUBLIC KEY\" block", path)
		}
		if extra, _ := pem.Decode(rest); extra != nil {
			return nil, fmt.Errorf("checkpoint key %s: the file holds more than one PEM block", path)
		}
		pub, err := x509.ParsePKIXPublicKey(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("checkpoint key %s: %w", path, err)
		}
		switch k := pub.(type) {
		case ed25519.PublicKey, *ecdsa.PublicKey, *rsa.PublicKey:
		case *mldsa.PublicKey:
			if p := k.Parameters(); p != mldsa.MLDSA65() && p != mldsa.MLDSA87() {
				return nil, fmt.Errorf("checkpoint key %s: %s isn't supported (ML-DSA-65 or ML-DSA-87)", path, p)
			}
		default:
			return nil, fmt.Errorf("checkpoint key %s: a %T can't sign checkpoints", path, pub)
		}
		sum := sha256.Sum256(block.Bytes)
		id := hex.EncodeToString(sum[:])
		keys[id] = checkpointKey{id: id, pub: pub}
	}
	if len(keys) == 0 {
		return nil, errors.New("no checkpoint keys given")
	}
	return keys, nil
}

// verifyCheckpointSignature checks sig over message under k, with the
// algorithm the checkpoint records. The key has to suit the algorithm: the
// right type, the right curve, RSA of 2048 bits or more, the right ML-DSA
// parameter set.
func verifyCheckpointSignature(k checkpointKey, alg string, message, sig []byte) error {
	unsuited := fmt.Errorf("recorded as %s, which checkpoint key %s can't sign with", alg, k.id)
	if isWebAuthnAlg(alg) || k.witness != nil {
		// A security key's signature is checked by verifyWitnessSignature,
		// under a key given as a witness key, and never here.
		return unsuited
	}
	ok := false
	switch alg {
	case "ed25519":
		pub, isEd := k.pub.(ed25519.PublicKey)
		if !isEd {
			return unsuited
		}
		ok = len(sig) == ed25519.SignatureSize && ed25519.Verify(pub, message, sig)
	case "ecdsa-p256-sha256":
		pub, isEC := k.pub.(*ecdsa.PublicKey)
		if !isEC || pub.Curve != elliptic.P256() {
			return unsuited
		}
		sum := sha256.Sum256(message)
		ok = ecdsa.VerifyASN1(pub, sum[:], sig)
	case "ecdsa-p384-sha384":
		pub, isEC := k.pub.(*ecdsa.PublicKey)
		if !isEC || pub.Curve != elliptic.P384() {
			return unsuited
		}
		sum := sha512.Sum384(message)
		ok = ecdsa.VerifyASN1(pub, sum[:], sig)
	case "rsa-pss-sha256", "rsa-pkcs1v15-sha256":
		pub, isRSA := k.pub.(*rsa.PublicKey)
		if !isRSA || pub.N.BitLen() < 2048 {
			return unsuited
		}
		sum := sha256.Sum256(message)
		if alg == "rsa-pss-sha256" {
			ok = rsa.VerifyPSS(pub, crypto.SHA256, sum[:], sig, &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthAuto}) == nil
		} else {
			ok = rsa.VerifyPKCS1v15(pub, crypto.SHA256, sum[:], sig) == nil
		}
	case "ml-dsa-65", "ml-dsa-87":
		// FIPS 204 ML-DSA, post-quantum: pure ML-DSA over the message, with
		// the empty context string.
		want := mldsa.MLDSA65()
		if alg == "ml-dsa-87" {
			want = mldsa.MLDSA87()
		}
		pub, isML := k.pub.(*mldsa.PublicKey)
		if !isML || pub.Parameters() != want {
			return unsuited
		}
		ok = len(sig) == want.SignatureSize() && mldsa.Verify(pub, message, sig, nil) == nil
	default:
		return fmt.Errorf("unknown checkpoint algorithm %q", alg)
	}
	if !ok {
		return fmt.Errorf("its signature does not verify under checkpoint key %s: the statement or its signature was altered", k.id)
	}
	return nil
}

func isLowerHex(s string, n int) bool {
	if len(s) != n {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

// parseCheckpointStatement reads a statement strictly: exactly one JSON
// object with exactly the statement's fields and nothing after it.
func parseCheckpointStatement(b []byte) (checkpointStatement, error) {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	var s checkpointStatement
	if err := dec.Decode(&s); err != nil {
		return checkpointStatement{}, fmt.Errorf("statement: %w", err)
	}
	if err := dec.Decode(new(json.RawMessage)); err != io.EOF {
		return checkpointStatement{}, errors.New("statement: trailing data")
	}
	switch {
	case s.Format != checkpointFormat:
		return checkpointStatement{}, fmt.Errorf("statement: format %q", s.Format)
	case s.Seq < 1:
		return checkpointStatement{}, fmt.Errorf("statement: seq %d", s.Seq)
	case !isLowerHex(s.ChainHash, 64):
		return checkpointStatement{}, errors.New("statement: chain_hash is not a hex SHA-256")
	case !isLowerHex(s.GatePublicKey, 64):
		return checkpointStatement{}, errors.New("statement: gate_public_key is not a hex Ed25519 key")
	}
	if t, err := time.Parse(time.RFC3339, s.CreatedAt); err != nil || t.UTC().Format(time.RFC3339) != s.CreatedAt {
		return checkpointStatement{}, fmt.Errorf("statement: created_at %q is not RFC 3339 UTC to the second", s.CreatedAt)
	}
	return s, nil
}

// checkCheckpoint verifies one checkpoint on its own: its signature over the
// stored statement bytes, the statement, its agreement with the record it
// came in, and that it names one of the gate's keys.
func checkCheckpoint(c checkpointRecord, keys map[string]checkpointKey, gates map[string]bool) (checkpointStatement, error) {
	st, _, err := checkCheckpointProof(c, keys, gates)
	return st, err
}

// checkCheckpointProof is checkCheckpoint that also returns, for a
// checkpoint a person witnessed with a security key, what that signature
// establishes. It is nil for a checkpoint signed by a plain checkpoint key.
func checkCheckpointProof(c checkpointRecord, keys map[string]checkpointKey, gates map[string]bool) (checkpointStatement, *witnessProof, error) {
	none := checkpointStatement{}
	k, ok := keys[c.KeyID]
	if !ok {
		if isWebAuthnAlg(c.Algorithm) {
			return none, nil, fmt.Errorf("signed by security key %s, which isn't among --witness-keys", c.KeyID)
		}
		return none, nil, fmt.Errorf("signed by key %s, which isn't among --checkpoint-keys", c.KeyID)
	}
	sig, err := base64.StdEncoding.DecodeString(c.Signature)
	if err != nil {
		return none, nil, errors.New("signature is not base64")
	}
	// Go's base64 decoder skips line breaks. A security key's signature is
	// kept to one spelling, so the same record can't be written two ways.
	if isWebAuthnAlg(c.Algorithm) && base64.StdEncoding.EncodeToString(sig) != c.Signature {
		return none, nil, errors.New("signature is not plain standard base64: a security key's signature has one spelling")
	}
	message := append([]byte(checkpointTag), c.Statement...)
	var proof *witnessProof
	switch {
	case isWebAuthnAlg(c.Algorithm) && k.witness == nil:
		return none, nil, fmt.Errorf("recorded as %s, a security key's signature, but key %s was given with --checkpoint-keys: only a key given with --witness-keys can vouch for a person's touch", c.Algorithm, k.id)
	case isWebAuthnAlg(c.Algorithm) && k.witness.alg != c.Algorithm:
		return none, nil, fmt.Errorf("recorded as %s, but witness key %s signs as %s", c.Algorithm, k.id, k.witness.alg)
	case isWebAuthnAlg(c.Algorithm):
		p, err := verifyWitnessSignature(k, message, sig)
		if err != nil {
			return none, nil, err
		}
		proof = &p
	case k.witness != nil:
		return none, nil, fmt.Errorf("recorded as %s, but key %s is a witness key, which signs only as %s", c.Algorithm, k.id, k.witness.alg)
	default:
		if err := verifyCheckpointSignature(k, c.Algorithm, message, sig); err != nil {
			return none, nil, err
		}
	}
	st, err := parseCheckpointStatement([]byte(c.Statement))
	if err != nil {
		return none, nil, err
	}
	if c.Seq != st.Seq || c.ChainHash != st.ChainHash {
		return none, nil, errors.New("its seq or chain_hash disagrees with its signed statement")
	}
	if !gates[st.GatePublicKey] {
		return none, nil, fmt.Errorf("its statement names gate key %s, which isn't among --trusted-keys: it is from another gate", st.GatePublicKey)
	}
	return st, proof, nil
}

// checkpointReport checks the export's own checkpoints and any kept
// elsewhere against rs, a chain verifyChain has accepted, and describes the
// result. It returns an error for anything that contradicts the log.
func checkpointReport(o options, m manifest, rs []storedReceipt, exported []checkpointRecord, gateKeys []ed25519.PublicKey) ([]string, error) {
	if len(o.checkpointKeys) == 0 && len(o.witnessKeys) == 0 {
		if len(o.checkpoints) > 0 {
			return nil, errors.New("--checkpoints needs --checkpoint-keys: the checkpoint public key, obtained from the operator or straight from the KMS (or --witness-keys, for checkpoints a person witnessed with a security key)")
		}
		switch {
		case m.Format == manifestFormatV1:
			return nil, nil
		case len(exported) == 0:
			return []string{"checkpoints: none in this export"}, nil
		}
		return []string{fmt.Sprintf("checkpoints: %d in this export, not checked; pass --checkpoint-keys with the checkpoint public key, obtained from the operator or straight from the KMS", len(exported))}, nil
	}
	keys := map[string]checkpointKey{}
	if len(o.checkpointKeys) > 0 {
		var err error
		if keys, err = loadCheckpointKeys(o.checkpointKeys); err != nil {
			return nil, err
		}
	}
	if err := loadWitnessKeys(o.witnessKeys, keys); err != nil {
		return nil, err
	}
	gates := make(map[string]bool, len(gateKeys))
	for _, k := range gateKeys {
		gates[hex.EncodeToString(k)] = true
	}
	// rs is gapless from seq 1, so the receipt at seq n is rs[n-1].
	end := int64(len(rs))
	hashAt := func(seq int64) (string, bool) {
		if seq < 1 || seq > end {
			return "", false
		}
		return rs[seq-1].ChainHash, true
	}

	var lines []string
	// The export's own checkpoints were read before its receipts, so every
	// one must fall inside them.
	if m.Format == manifestFormatV1 {
		lines = append(lines, "checkpoints: this export's manifest predates checkpoints (v1)")
	} else if len(o.checkpointKeys) == 0 {
		// Only witness keys were given. The export's own checkpoints were
		// made with the gate's checkpoint key, so they are counted, not
		// checked, exactly as when no key is given at all.
		if len(exported) == 0 {
			lines = append(lines, "checkpoints: none in this export")
		} else {
			lines = append(lines, fmt.Sprintf("checkpoints: %d in this export, not checked; pass --checkpoint-keys with the checkpoint public key, obtained from the operator or straight from the KMS", len(exported)))
		}
	} else {
		var prev int64
		used := map[string]bool{}
		uses := newKeyUses("the export's checkpoints were reordered")
		for _, c := range exported {
			st, proof, err := checkCheckpointProof(c, keys, gates)
			if err != nil {
				return nil, fmt.Errorf("%s: checkpoint %d (seq %d): %w", checkpointsFile, c.ID, c.Seq, err)
			}
			if proof != nil {
				if err := uses.add(c.KeyID, *proof); err != nil {
					return nil, fmt.Errorf("%s: checkpoint %d (seq %d): %w", checkpointsFile, c.ID, c.Seq, err)
				}
			}
			if st.Seq < prev {
				return nil, fmt.Errorf("%s: checkpoint %d covers seq %d, earlier than the checkpoint before it (seq %d)", checkpointsFile, c.ID, st.Seq, prev)
			}
			h, ok := hashAt(st.Seq)
			if !ok {
				return nil, fmt.Errorf("%s: checkpoint %d covers seq %d, but the log ends at seq %d: receipts were removed from the end after it was signed", checkpointsFile, c.ID, st.Seq, end)
			}
			if h != st.ChainHash {
				return nil, fmt.Errorf("%s: checkpoint %d covers seq %d, but that receipt isn't the one it signed: the log was rewritten", checkpointsFile, c.ID, st.Seq)
			}
			prev = st.Seq
			if proof == nil {
				used[c.KeyID] = true
			}
		}
		if len(exported) == 0 {
			lines = append(lines, "checkpoints: none in this export")
		} else {
			line := fmt.Sprintf("checkpoints OK: %d in this export verified", len(exported))
			if len(used) > 0 {
				line += " under checkpoint key " + strings.Join(sortedKeys(used), ", ")
			}
			line += fmt.Sprintf("; the latest covers seq %d", prev)
			if end > prev {
				line += fmt.Sprintf("; receipts after seq %d aren't covered by a checkpoint", prev)
			}
			if len(uses.n) > 0 {
				line += "; " + witnessedNote(uses.n, keys)
			}
			lines = append(lines, line)
		}
	}

	// Checkpoints kept elsewhere: the gate's log, or an earlier export.
	readAt, err := time.Parse(time.RFC3339, m.ReceiptsReadAt)
	readAtKnown := err == nil
	for _, path := range o.checkpoints {
		recs, err := readCheckpointsFile(path)
		if err != nil {
			return nil, err
		}
		var matched, later int
		var latestLater int64
		uses := newKeyUses("the file's lines were reordered")
		for i, c := range recs {
			st, proof, err := checkCheckpointProof(c, keys, gates)
			if err != nil {
				return nil, fmt.Errorf("%s: checkpoint %d of %d: %w", path, i+1, len(recs), err)
			}
			if proof != nil {
				if err := uses.add(c.KeyID, *proof); err != nil {
					return nil, fmt.Errorf("%s: checkpoint %d of %d: %w", path, i+1, len(recs), err)
				}
			}
			if h, ok := hashAt(st.Seq); ok {
				if h != st.ChainHash {
					return nil, fmt.Errorf("%s: the checkpoint signed %s covers seq %d, but that receipt in this log isn't the one it signed: the log was rewritten after the checkpoint was made", path, st.CreatedAt, st.Seq)
				}
				matched++
				continue
			}
			created, _ := time.Parse(time.RFC3339, st.CreatedAt)
			if readAtKnown && created.Before(readAt) {
				return nil, fmt.Errorf("%s: the checkpoint signed %s covers seq %d, but this export read the log at %s and ends at seq %d: receipts were removed from the end after the checkpoint was made, or the export was made from a copy of the database older than it (an export of the live gate never is)",
					path, st.CreatedAt, st.Seq, m.ReceiptsReadAt, end)
			}
			later++
			if st.Seq > latestLater {
				latestLater = st.Seq
			}
		}
		line := fmt.Sprintf("checkpoints from %s OK: %d match this log", filepath.Base(path), matched)
		if later > 0 {
			line += fmt.Sprintf("; %d made after this export read the log cover receipts beyond its end, up to seq %d", later, latestLater)
		}
		if len(uses.n) > 0 {
			line += "; " + witnessedNote(uses.n, keys)
		}
		lines = append(lines, line)
	}
	return lines, nil
}

func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// readCheckpointsFile reads checkpoints kept outside the export: either a
// checkpoints.json from an export, or the gate's own log, from which every
// line the gate logged for a checkpoint is read (slog's text or JSON form).
func readCheckpointsFile(path string) ([]checkpointRecord, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read checkpoints: %w", err)
	}
	var doc checkpointsDoc
	if err := json.Unmarshal(data, &doc); err == nil && doc.Format != "" {
		if doc.Format != checkpointsFormat {
			return nil, fmt.Errorf("%s: unrecognized format %q (this verifier understands %s)", path, doc.Format, checkpointsFormat)
		}
		if len(doc.Checkpoints) == 0 {
			return nil, fmt.Errorf("%s holds no checkpoints", path)
		}
		return doc.Checkpoints, nil
	}
	var recs []checkpointRecord
	for i, line := range strings.Split(string(data), "\n") {
		if !strings.Contains(line, checkpointLogMessage) {
			continue
		}
		rec, err := parseCheckpointLogLine(strings.TrimRight(line, "\r"))
		if err != nil {
			return nil, fmt.Errorf("%s line %d: %w", path, i+1, err)
		}
		recs = append(recs, rec)
	}
	if len(recs) == 0 {
		return nil, fmt.Errorf("%s holds no checkpoints: it is neither a checkpoints.json nor a log with %q lines", path, checkpointLogMessage)
	}
	return recs, nil
}

// parseCheckpointLogLine reads the checkpoint a gate log line carries.
func parseCheckpointLogLine(line string) (checkpointRecord, error) {
	var attrs map[string]string
	if trimmed := strings.TrimSpace(line); strings.HasPrefix(trimmed, "{") {
		var rec struct {
			Msg       string `json:"msg"`
			Seq       int64  `json:"seq"`
			ChainHash string `json:"chain_hash"`
			Algorithm string `json:"algorithm"`
			KeyID     string `json:"key_id"`
			Statement string `json:"statement"`
			Signature string `json:"signature"`
		}
		if err := json.Unmarshal([]byte(trimmed), &rec); err != nil {
			return checkpointRecord{}, fmt.Errorf("a JSON log line that doesn't parse: %w", err)
		}
		if rec.Msg != checkpointLogMessage {
			return checkpointRecord{}, errors.New("a JSON line that mentions a checkpoint but isn't the gate's own log record; if a log shipper wrapped the gate's lines, unwrap them first")
		}
		return checkpointRecord{Seq: rec.Seq, ChainHash: rec.ChainHash, Statement: rec.Statement,
			Algorithm: rec.Algorithm, KeyID: rec.KeyID, Signature: rec.Signature}, nil
	}
	i := strings.Index(line, checkpointLogMessage)
	// slog's TextHandler quotes the message; the default handler doesn't.
	rest := strings.TrimPrefix(line[i+len(checkpointLogMessage):], `"`)
	attrs, err := parseTextAttrs(rest)
	if err != nil {
		return checkpointRecord{}, err
	}
	for _, k := range []string{"seq", "chain_hash", "algorithm", "key_id", "statement", "signature"} {
		if _, ok := attrs[k]; !ok {
			return checkpointRecord{}, fmt.Errorf("the checkpoint line has no %s", k)
		}
	}
	seq, err := strconv.ParseInt(attrs["seq"], 10, 64)
	if err != nil {
		return checkpointRecord{}, fmt.Errorf("seq %q", attrs["seq"])
	}
	return checkpointRecord{Seq: seq, ChainHash: attrs["chain_hash"], Statement: attrs["statement"],
		Algorithm: attrs["algorithm"], KeyID: attrs["key_id"], Signature: attrs["signature"]}, nil
}

// parseTextAttrs reads slog text attributes, key=value separated by spaces,
// a value either bare or a Go-quoted string, from the start of s. Reading
// them in order, quotes respected, means nothing inside a quoted value can
// pass for another attribute.
func parseTextAttrs(s string) (map[string]string, error) {
	attrs := map[string]string{}
	for {
		s = strings.TrimLeft(s, " ")
		if s == "" {
			return attrs, nil
		}
		eq := strings.IndexByte(s, '=')
		if eq <= 0 || strings.ContainsAny(s[:eq], " \"") {
			return nil, fmt.Errorf("a malformed attribute at %q", truncate(s, 40))
		}
		key := s[:eq]
		s = s[eq+1:]
		if strings.HasPrefix(s, `"`) {
			quoted, err := strconv.QuotedPrefix(s)
			if err != nil {
				return nil, fmt.Errorf("attribute %s: %w", key, err)
			}
			value, err := strconv.Unquote(quoted)
			if err != nil {
				return nil, fmt.Errorf("attribute %s: %w", key, err)
			}
			attrs[key], s = value, s[len(quoted):]
			continue
		}
		end := strings.IndexByte(s, ' ')
		if end < 0 {
			end = len(s)
		}
		attrs[key], s = s[:end], s[end:]
	}
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "..."
}
