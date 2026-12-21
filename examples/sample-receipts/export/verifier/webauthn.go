package main

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"
)

// A witnessed checkpoint is an ordinary checkpoint statement signed by a
// person's FIDO2 security key instead of a KMS key. The key never signs a
// message as given: it signs its own authenticator data (which relying party
// it answered, whether it was touched, whether its PIN or fingerprint was
// checked, and a use counter) followed by the SHA-256 of the browser's
// client data, which carries the challenge. Here the challenge is the
// SHA-256 of the checkpoint message, the tag and then the statement. So
// one signature says: this key was touched, its holder was checked, and
// what was approved is this statement and nothing else.
//
// These checks read bytes and compare them. Nothing here opens a
// connection or talks to a key; the ceremony that makes these signatures
// is in witness.go.
const (
	witnessKeyFormat = "archytan-lite-witness-key-v1"

	algWebAuthnES256 = "webauthn-es256"
	algWebAuthnEdDSA = "webauthn-eddsa"

	// witnessRPID is the WebAuthn relying party every witness key is made
	// for. The ceremony runs on the witness's own machine, on a page served
	// from its loopback interface.
	witnessRPID = "localhost"

	// witnessEnrollTag starts the message a new key signs once, at
	// enrollment, to prove the stored public key is the key's own. It is not
	// the checkpoint tag, so that signature can never pass as a checkpoint.
	witnessEnrollTag = "ARCHYTAN_LITE_WITNESS_ENROLL_V1:"

	// An assertion's authenticator data with nothing optional in it: the
	// relying party's hash (32 bytes), the flags (1) and the counter (4).
	authDataLen = 37

	flagUserPresent    = 0x01
	flagUserVerified   = 0x04
	flagBackupEligible = 0x08
	flagBackedUp       = 0x10
)

// witnessParams is what makes a checkpoint key a witness key: it was given
// as a witness key file, so it signs only as a security key does.
type witnessParams struct {
	name         string
	alg          string
	rpID         string
	credentialID []byte
	transports   []string
}

// witnessProof is what a witnessed checkpoint's signature establishes
// beyond the statement. Touch and holder check are not listed: a signature
// without both does not verify here at all.
type witnessProof struct {
	// counter is the key's own use counter at the time it signed; 0 when the
	// key does not keep one.
	counter uint32
}

func isWebAuthnAlg(alg string) bool { return alg == algWebAuthnES256 || alg == algWebAuthnEdDSA }

// noDuplicateKeys refuses JSON in which any object names a key twice. Go's
// decoder keeps the last one silently, and two readers that pick different
// ones would read two different documents.
func noDuplicateKeys(b []byte) error {
	type frame struct {
		object  bool
		keys    map[string]bool
		wantKey bool
	}
	var stack []*frame
	valueDone := func() {
		if n := len(stack); n > 0 && stack[n-1].object {
			stack[n-1].wantKey = true
		}
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	for {
		tok, err := dec.Token()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		switch t := tok.(type) {
		case json.Delim:
			switch t {
			case '{':
				stack = append(stack, &frame{object: true, keys: map[string]bool{}, wantKey: true})
			case '[':
				stack = append(stack, &frame{})
			default:
				stack = stack[:len(stack)-1]
				valueDone()
			}
			continue
		case string:
			if n := len(stack); n > 0 && stack[n-1].object && stack[n-1].wantKey {
				if stack[n-1].keys[t] {
					return fmt.Errorf("the key %q appears twice", t)
				}
				stack[n-1].keys[t] = true
				stack[n-1].wantKey = false
				continue
			}
		}
		valueDone()
	}
}

// exactObject reads b as one JSON object holding exactly the required keys
// and at most the optional ones, spelled exactly, each once, with nothing
// after it.
func exactObject(b []byte, required []string, optional ...string) (map[string]json.RawMessage, error) {
	if err := noDuplicateKeys(b); err != nil {
		return nil, err
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(b, &fields); err != nil {
		return nil, err
	}
	if fields == nil {
		return nil, errors.New("not a JSON object")
	}
	allowed := map[string]bool{}
	for _, name := range required {
		allowed[name] = true
		if _, ok := fields[name]; !ok {
			return nil, fmt.Errorf("it has no %s", name)
		}
	}
	for _, name := range optional {
		allowed[name] = true
	}
	for name := range fields {
		if !allowed[name] {
			return nil, fmt.Errorf("it has an unknown field %q", name)
		}
	}
	return fields, nil
}

// jsonString reads raw as a JSON string and nothing else.
func jsonString(raw json.RawMessage) (string, error) {
	if len(raw) == 0 || raw[0] != '"' {
		return "", errors.New("not a JSON string")
	}
	var s string
	if err := json.Unmarshal(raw, &s); err != nil {
		return "", err
	}
	return s, nil
}

// decodeB64URL reads unpadded URL-safe base64 with nothing else in it. Go's
// decoder skips line breaks and tolerates stray trailing bits; here two
// spellings of the same bytes are not both accepted.
func decodeB64URL(s string) ([]byte, error) {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
			return nil, errors.New("not unpadded URL-safe base64")
		}
	}
	return base64.RawURLEncoding.Strict().DecodeString(s)
}

func b64urlField(fields map[string]json.RawMessage, name string) ([]byte, error) {
	s, err := jsonString(fields[name])
	if err != nil {
		return nil, fmt.Errorf("%s: %w", name, err)
	}
	b, err := decodeB64URL(s)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", name, err)
	}
	if len(b) == 0 {
		return nil, fmt.Errorf("%s is empty", name)
	}
	return b, nil
}

// witnessEnvelope is the stored signature of a witnessed checkpoint: the
// three parts of a WebAuthn assertion, each unpadded URL-safe base64, as
// one JSON object. A record's signature field holds it in standard base64
// like any other signature.
func witnessEnvelope(authData, clientData, sig []byte) []byte {
	enc := base64.RawURLEncoding.EncodeToString
	out, _ := json.Marshal(struct {
		AuthenticatorData string `json:"authenticator_data"`
		ClientDataJSON    string `json:"client_data_json"`
		Signature         string `json:"signature"`
	}{enc(authData), enc(clientData), enc(sig)})
	return out
}

// localhostOrigin reports whether o is http://localhost, with or without a
// port: the only place a witness ceremony runs.
func localhostOrigin(o string) bool {
	rest, ok := strings.CutPrefix(o, "http://localhost")
	if !ok {
		return false
	}
	if rest == "" {
		return true
	}
	port, ok := strings.CutPrefix(rest, ":")
	if !ok || port == "" || len(port) > 5 || port[0] == '0' {
		return false
	}
	n, err := strconv.ParseUint(port, 10, 16)
	return err == nil && n > 0 && strconv.FormatUint(n, 10) == port
}

// checkClientData reads the browser's account of what the key was asked:
// the kind of ceremony, the challenge, which must be the SHA-256 of
// message, and the page that asked, which must be on localhost and not
// embedded in another site. Fields a browser adds beyond these are left
// alone, as WebAuthn requires, but no key may appear twice and none of the
// ones read here may appear under another spelling.
func checkClientData(clientData []byte, wantType string, message []byte) error {
	if err := noDuplicateKeys(clientData); err != nil {
		return fmt.Errorf("its client data: %w", err)
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(clientData, &fields); err != nil || fields == nil {
		return errors.New("its client data is not a JSON object")
	}
	read := []string{"type", "challenge", "origin", "crossOrigin", "topOrigin"}
	for name := range fields {
		for _, known := range read {
			if name != known && strings.EqualFold(name, known) {
				return fmt.Errorf("its client data spells %s as %q", known, name)
			}
		}
	}
	typ, err := jsonString(fields["type"])
	if err != nil {
		return errors.New("its client data has no type")
	}
	if typ != wantType {
		return fmt.Errorf("its client data is of type %q, want %q", typ, wantType)
	}
	challenge, err := jsonString(fields["challenge"])
	if err != nil {
		return errors.New("its client data has no challenge")
	}
	sum := sha256.Sum256(message)
	if challenge != base64.RawURLEncoding.EncodeToString(sum[:]) {
		return errors.New("the security key signed a different challenge: its signature is not over this statement")
	}
	origin, err := jsonString(fields["origin"])
	if err != nil {
		return errors.New("its client data has no origin")
	}
	if !localhostOrigin(origin) {
		return fmt.Errorf("the ceremony ran on %q, not on a page served from localhost", origin)
	}
	if raw, ok := fields["crossOrigin"]; ok && string(raw) != "false" {
		return errors.New("the ceremony ran embedded in another site")
	}
	if _, ok := fields["topOrigin"]; ok {
		return errors.New("the ceremony ran embedded in another site")
	}
	return nil
}

// checkAuthData reads what the key says about the signature it made. It
// must be exactly the fixed part, made for rpID, with the key touched and
// its holder checked, by a credential that can't be backed up or synced
// off the key, and with no flag this verifier doesn't know.
func checkAuthData(authData []byte, rpID string) (witnessProof, error) {
	if len(authData) != authDataLen {
		return witnessProof{}, fmt.Errorf("its authenticator data is %d bytes, want exactly %d: it carries something a witness signature never has", len(authData), authDataLen)
	}
	want := sha256.Sum256([]byte(rpID))
	if !bytes.Equal(authData[:32], want[:]) {
		return witnessProof{}, fmt.Errorf("the security key answered another relying party, not %s", rpID)
	}
	flags := authData[32]
	switch {
	case flags&flagUserPresent == 0:
		return witnessProof{}, errors.New("the security key was not touched for this signature")
	case flags&flagUserVerified == 0:
		return witnessProof{}, errors.New("the security key's PIN or fingerprint was not checked for this signature")
	case flags&(flagBackupEligible|flagBackedUp) != 0:
		return witnessProof{}, errors.New("the credential can be backed up or synced, so it is not bound to one security key")
	case flags != flagUserPresent|flagUserVerified:
		return witnessProof{}, fmt.Errorf("its authenticator data has flags %#02x, which carry bits a witness signature never has", flags)
	}
	return witnessProof{counter: binary.BigEndian.Uint32(authData[33:37])}, nil
}

// verifyAssertion checks one WebAuthn assertion under a witness key: the
// signature first, over the authenticator data and the hash of the client
// data exactly as stored, and only then what those two say.
func verifyAssertion(k checkpointKey, wantType string, message, authData, clientData, sig []byte) (witnessProof, error) {
	if k.witness == nil {
		return witnessProof{}, fmt.Errorf("key %s is not a witness key", k.id)
	}
	sum := sha256.Sum256(clientData)
	signed := append(append(make([]byte, 0, len(authData)+len(sum)), authData...), sum[:]...)
	ok := false
	switch k.witness.alg {
	case algWebAuthnES256:
		pub, isEC := k.pub.(*ecdsa.PublicKey)
		if !isEC || pub.Curve != elliptic.P256() {
			return witnessProof{}, fmt.Errorf("witness key %s can't sign as %s", k.id, k.witness.alg)
		}
		digest := sha256.Sum256(signed)
		ok = ecdsa.VerifyASN1(pub, digest[:], sig)
	case algWebAuthnEdDSA:
		pub, isEd := k.pub.(ed25519.PublicKey)
		if !isEd {
			return witnessProof{}, fmt.Errorf("witness key %s can't sign as %s", k.id, k.witness.alg)
		}
		ok = len(sig) == ed25519.SignatureSize && ed25519.Verify(pub, signed, sig)
	default:
		return witnessProof{}, fmt.Errorf("unknown witness algorithm %q", k.witness.alg)
	}
	if !ok {
		return witnessProof{}, fmt.Errorf("its signature does not verify under witness key %s: the statement or its signature was altered", k.id)
	}
	if err := checkClientData(clientData, wantType, message); err != nil {
		return witnessProof{}, err
	}
	return checkAuthData(authData, k.witness.rpID)
}

// verifyWitnessSignature checks a witnessed checkpoint's stored signature,
// the envelope, over message under k.
func verifyWitnessSignature(k checkpointKey, message, envelope []byte) (witnessProof, error) {
	fields, err := exactObject(envelope, []string{"authenticator_data", "client_data_json", "signature"})
	if err != nil {
		return witnessProof{}, fmt.Errorf("its signature is not a security key signature: %w", err)
	}
	var parts [3][]byte
	for i, name := range []string{"authenticator_data", "client_data_json", "signature"} {
		if parts[i], err = b64urlField(fields, name); err != nil {
			return witnessProof{}, fmt.Errorf("its signature is not a security key signature: %w", err)
		}
	}
	return verifyAssertion(k, "webauthn.get", message, parts[0], parts[1], parts[2])
}

// witnessKeyDoc is a witness key file: the public half of a security key
// credential and what is needed to ask the key for a signature. Nothing in
// it is secret. The private key never leaves the security key.
type witnessKeyDoc struct {
	Format       string   `json:"format"`
	Name         string   `json:"name"`
	Algorithm    string   `json:"algorithm"`
	RPID         string   `json:"rp_id"`
	CredentialID string   `json:"credential_id"`
	PublicKey    string   `json:"public_key"`
	KeyID        string   `json:"key_id"`
	Transports   []string `json:"transports"`
	EnrolledAt   string   `json:"enrolled_at"`
	// AttestationObject is what the key returned when the credential was
	// made, kept as it came. This verifier does not check it.
	AttestationObject string `json:"attestation_object"`
}

var witnessKeyFields = []string{"format", "name", "algorithm", "rp_id", "credential_id", "public_key", "key_id", "transports", "enrolled_at", "attestation_object"}

// plainName reports whether s can be printed on one line of a report as it
// is: 1 to 120 characters, none of them a control character.
func plainName(s string) bool {
	if s == "" || len(s) > 120 || strings.TrimSpace(s) != s {
		return false
	}
	for _, r := range s {
		if r < 0x20 || r == 0x7f || r == 0xfffd || (r >= 0x80 && r < 0xa0) || r == 0x2028 || r == 0x2029 {
			return false
		}
	}
	return true
}

// parseWitnessKey reads a witness key file strictly and returns the key it
// describes. The key id is recomputed from the public key and must be the
// one the file states.
func parseWitnessKey(data []byte) (checkpointKey, witnessKeyDoc, error) {
	fields, err := exactObject(data, witnessKeyFields)
	if err != nil {
		return checkpointKey{}, witnessKeyDoc{}, err
	}
	var doc witnessKeyDoc
	for _, f := range []struct {
		name string
		into *string
	}{
		{"format", &doc.Format}, {"name", &doc.Name}, {"algorithm", &doc.Algorithm}, {"rp_id", &doc.RPID},
		{"credential_id", &doc.CredentialID}, {"public_key", &doc.PublicKey}, {"key_id", &doc.KeyID},
		{"enrolled_at", &doc.EnrolledAt}, {"attestation_object", &doc.AttestationObject},
	} {
		if *f.into, err = jsonString(fields[f.name]); err != nil {
			return checkpointKey{}, witnessKeyDoc{}, fmt.Errorf("%s: %w", f.name, err)
		}
	}
	if err := json.Unmarshal(fields["transports"], &doc.Transports); err != nil || doc.Transports == nil {
		return checkpointKey{}, witnessKeyDoc{}, errors.New("transports: not a list of strings")
	}
	switch {
	case doc.Format != witnessKeyFormat:
		return checkpointKey{}, witnessKeyDoc{}, fmt.Errorf("unrecognized format %q (this verifier understands %s)", doc.Format, witnessKeyFormat)
	case !plainName(doc.Name):
		return checkpointKey{}, witnessKeyDoc{}, errors.New("name: want 1 to 120 printable characters on one line")
	case !isWebAuthnAlg(doc.Algorithm):
		return checkpointKey{}, witnessKeyDoc{}, fmt.Errorf("algorithm %q is not %s or %s", doc.Algorithm, algWebAuthnES256, algWebAuthnEdDSA)
	case doc.RPID != witnessRPID:
		return checkpointKey{}, witnessKeyDoc{}, fmt.Errorf("rp_id %q: this verifier knows witness keys made for %s only", doc.RPID, witnessRPID)
	case len(doc.Transports) > 8:
		return checkpointKey{}, witnessKeyDoc{}, errors.New("transports: too many")
	}
	for _, t := range doc.Transports {
		if t == "" || len(t) > 16 || strings.Trim(t, "abcdefghijklmnopqrstuvwxyz-") != "" {
			return checkpointKey{}, witnessKeyDoc{}, fmt.Errorf("transports: %q is not a transport name", t)
		}
	}
	credID, err := decodeB64URL(doc.CredentialID)
	if err != nil || len(credID) == 0 || len(credID) > 1023 {
		return checkpointKey{}, witnessKeyDoc{}, errors.New("credential_id: want 1 to 1023 bytes as unpadded URL-safe base64")
	}
	if doc.AttestationObject != "" {
		if _, err := decodeB64URL(doc.AttestationObject); err != nil {
			return checkpointKey{}, witnessKeyDoc{}, fmt.Errorf("attestation_object: %w", err)
		}
	}
	if t, err := time.Parse(time.RFC3339, doc.EnrolledAt); err != nil || t.UTC().Format(time.RFC3339) != doc.EnrolledAt {
		return checkpointKey{}, witnessKeyDoc{}, fmt.Errorf("enrolled_at %q is not RFC 3339 UTC to the second", doc.EnrolledAt)
	}
	block, rest := pem.Decode([]byte(doc.PublicKey))
	if block == nil || block.Type != "PUBLIC KEY" {
		return checkpointKey{}, witnessKeyDoc{}, errors.New("public_key: want a PEM \"PUBLIC KEY\" block")
	}
	if len(bytes.TrimSpace(rest)) != 0 {
		return checkpointKey{}, witnessKeyDoc{}, errors.New("public_key: something follows the PEM block")
	}
	pub, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return checkpointKey{}, witnessKeyDoc{}, fmt.Errorf("public_key: %w", err)
	}
	if err := witnessKeySuits(pub, doc.Algorithm); err != nil {
		return checkpointKey{}, witnessKeyDoc{}, err
	}
	sum := sha256.Sum256(block.Bytes)
	id := hex.EncodeToString(sum[:])
	if doc.KeyID != id {
		return checkpointKey{}, witnessKeyDoc{}, fmt.Errorf("key_id %s is not the SHA-256 of the public key in the file (%s)", doc.KeyID, id)
	}
	return checkpointKey{id: id, pub: pub, witness: &witnessParams{
		name: doc.Name, alg: doc.Algorithm, rpID: doc.RPID, credentialID: credID, transports: doc.Transports,
	}}, doc, nil
}

// witnessKeySuits reports whether pub is the kind of key alg signs with.
func witnessKeySuits(pub crypto.PublicKey, alg string) error {
	switch k := pub.(type) {
	case *ecdsa.PublicKey:
		if alg == algWebAuthnES256 && k.Curve == elliptic.P256() {
			return nil
		}
	case ed25519.PublicKey:
		if alg == algWebAuthnEdDSA {
			return nil
		}
	}
	return fmt.Errorf("public_key: a %T is not what %s signs with", pub, alg)
}

// loadWitnessKeys reads witness key files into keys. A key already there,
// given as a plain checkpoint key, is refused: a key is one or the other,
// so a KMS key can never stand in for a person's touch.
func loadWitnessKeys(paths []string, keys map[string]checkpointKey) error {
	for _, path := range paths {
		data, err := os.ReadFile(path)
		if err != nil {
			return fmt.Errorf("read witness key: %w", err)
		}
		k, _, err := parseWitnessKey(data)
		if err != nil {
			return fmt.Errorf("witness key %s: %w", path, err)
		}
		if prior, dup := keys[k.id]; dup {
			if prior.witness == nil {
				return fmt.Errorf("witness key %s: key %s was also given with --checkpoint-keys; a key is a checkpoint key or a witness key, never both", path, k.id)
			}
			return fmt.Errorf("witness key %s: key %s was given twice", path, k.id)
		}
		keys[k.id] = k
	}
	return nil
}

// keyUses follows each security key's use counter down one list of
// checkpoints, in the order they were written, and counts what each key
// countersigned.
type keyUses struct {
	last map[string]uint32
	n    map[string]int
	// reordered names what else, besides a copied key, makes a counter fail
	// to rise in this list.
	reordered string
}

func newKeyUses(reordered string) *keyUses {
	return &keyUses{last: map[string]uint32{}, n: map[string]int{}, reordered: reordered}
}

// add records one countersignature. A security key counts its own uses,
// and the count is inside what it signs. Down a list, in the order
// written, it only ever goes up. A key that keeps no counter reports 0
// every time and is not compared.
func (u *keyUses) add(keyID string, proof witnessProof) error {
	if last, seen := u.last[keyID]; seen && proof.counter <= last {
		return fmt.Errorf("security key %s's use counter went from %d to %d: the key was copied, or %s", keyID, last, proof.counter, u.reordered)
	}
	if proof.counter != 0 {
		u.last[keyID] = proof.counter
	}
	u.n[keyID]++
	return nil
}

// witnessedNote says how many of a file's checkpoints people countersigned
// with a security key, and whose keys those were. The names come from the
// witness key files the person running the check supplied.
func witnessedNote(witnessed map[string]int, keys map[string]checkpointKey) string {
	ids := make([]string, 0, len(witnessed))
	total := 0
	for id, n := range witnessed {
		ids = append(ids, id)
		total += n
	}
	sort.Strings(ids)
	who := make([]string, 0, len(ids))
	for _, id := range ids {
		name := "(no name on file)"
		if w := keys[id].witness; w != nil {
			name = w.name
		}
		who = append(who, fmt.Sprintf("%q (key %s)", name, id))
	}
	return fmt.Sprintf("%d countersigned with a security key, with the touch and the holder check proven inside each signature, by %s", total, strings.Join(who, ", "))
}
