// Command verify-receipt-chain checks an export written by
// `archytan-lite --export-chain`: the gate's signed manifest, the receipts
// file it describes, every receipt's hash, signature and chain link, and,
// given the checkpoint key, the log's checkpoints and any kept elsewhere. It
// imports nothing from Archytan Lite and nothing outside Go's standard
// library, so an auditor can build it from this one directory and check an
// export without installing Lite, without SQLite, and without trusting
// Lite's own code to grade its own work.
//
// Checking an export only reads files and prints. Two optional commands do
// more. --witness-enroll and --witness-sign run a security key ceremony
// (witness.go): the program serves one page on this machine's loopback
// interface, waits for a browser to answer it, and writes a witness key file
// or appends a countersignature to the witness's own log. Checking such
// countersignatures (--witness-keys, webauthn.go) only reads files. Building
// with -tags nowitness leaves witness.go out, and then the program never
// opens a connection or starts a browser.
//
// It repeats a few constants and formulas that also live in Lite's
// internal/crypto, internal/receipt and internal/checkpoint packages: the
// domain tags, the shape of the signed intent payload and of a checkpoint
// statement, and the chain-hash formula. A
// verifier that imported the product it checks would only show that the
// product agrees with itself. Lite's own tests keep the copies in step: they
// build this verifier from a real export's verifier/ folder and run it
// against that export, and this directory's tests check the intent payload
// and checkpoint signatures against Lite's published test vectors.
package main

import (
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// These must match Archytan Lite byte for byte. A mismatch makes the checks
// below fail, never pass.
const (
	receiptTag   = "ARCHYTAN_LITE_RECEIPT_V1:"
	receiptTagV2 = "ARCHYTAN_LITE_RECEIPT_V2:"
	receiptTagV3 = "ARCHYTAN_LITE_RECEIPT_V3:"
	// pqAlgorithm is the one post-quantum algorithm a version 3 receipt
	// may name.
	pqAlgorithm = "ml-dsa-87"
	exportTag   = "ARCHYTAN_LITE_EXPORT_V1:"
	genesis     = "GENESIS"

	// manifestFormat is what archytan-lite writes today: v1 plus
	// receipts_read_at and the checkpoint fields. manifestFormatV1 is still
	// read; an export with it has no checkpoints.
	manifestFormat   = "archytan-lite-export-manifest-v2"
	manifestFormatV1 = "archytan-lite-export-manifest-v1"
	// manifestFormatV3 is a manifest from a gate with an ML-DSA-87 key: v2
	// plus that key, signed by both keys (manifest.sig, manifest.pq.sig).
	manifestFormatV3 = "archytan-lite-export-manifest-v3"
	// receiptsFormat is what archytan-lite writes today: every stored
	// column, receipt_version included. receiptsFormatV1 is the earlier
	// layout, with no version or v2 columns, still read so an older export
	// can be checked or passed as --previous.
	receiptsFormat   = "archytan-lite-receipts-v2"
	receiptsFormatV1 = "archytan-lite-receipts-v1"
	// receiptsFormatV3 is the v2 layout from a gate with an ML-DSA-87 key:
	// its v3 rows add pq_algorithm and pq_signature. Only a v3 manifest
	// describes one.
	receiptsFormatV3 = "archytan-lite-receipts-v3"

	manifestFile  = "manifest.json"
	signatureFile = "manifest.sig"
	pqSigFile     = "manifest.pq.sig"
	receiptsFile  = "receipts.json"
)

// manifest mirrors the manifest Lite writes (internal/chainexport).
type manifest struct {
	Format              string     `json:"format"`
	ExportedAt          string     `json:"exported_at"`
	ReceiptsReadAt      string     `json:"receipts_read_at,omitempty"`
	GatePublicKey       string     `json:"gate_public_key"`
	TrustedPublicKeys   []string   `json:"trusted_public_keys"`
	OperatorURN         string     `json:"operator_urn"`
	DeclaredMode        string     `json:"declared_mode"`
	DeclaredAuthMode    string     `json:"declared_auth_mode"`
	PolicySHA256        string     `json:"policy_sha256"`
	ReceiptCount        int64      `json:"receipt_count"`
	ChainTip            string     `json:"chain_tip"`
	ReceiptsSHA256      string     `json:"receipts_sha256"`
	CheckpointCount     int64      `json:"checkpoint_count,omitempty"`
	LatestCheckpointSeq int64      `json:"latest_checkpoint_seq,omitempty"`
	CheckpointsSHA256   string     `json:"checkpoints_sha256,omitempty"`
	ChainCheck          chainCheck `json:"chain_check_at_export"`
	GatePQPublicKey     string     `json:"gate_pq_public_key,omitempty"`
	TrustedPQPublicKeys []string   `json:"trusted_pq_public_keys,omitempty"`
}

type chainCheck struct {
	OK          bool   `json:"ok"`
	RowsChecked int64  `json:"rows_checked"`
	BrokenAtSeq int64  `json:"broken_at_seq,omitempty"`
	Reason      string `json:"reason,omitempty"`
}

type receiptsDoc struct {
	Format   string          `json:"format"`
	Receipts []storedReceipt `json:"receipts"`
}

// storedReceipt mirrors one row of Lite's receipts table as exported.
type storedReceipt struct {
	Seq            int64  `json:"seq"`
	ReceiptID      string `json:"receipt_id"`
	Action         string `json:"action"`
	ResourceType   string `json:"resource_type"`
	ResourceID     string `json:"resource_id"`
	ActorUID       string `json:"actor_uid"`
	ActorRole      string `json:"actor_role"`
	Decision       string `json:"decision"`
	IdempotencyKey string `json:"idempotency_key"`
	IntentHash     string `json:"intent_hash"`
	Signature      string `json:"signature"`
	OperatorURN    string `json:"operator_urn"`
	TraceID        string `json:"trace_id"`
	ChainHash      string `json:"chain_hash"`
	CreatedAt      string `json:"created_at"`

	// Version 2 receipts only. receipt_version is absent (zero) in the v1
	// layout, which means version 1.
	ReceiptVersion   int    `json:"receipt_version"`
	CallerID         string `json:"caller_id"`
	ResourceTenantID string `json:"resource_tenant_id"`
	PolicySHA256     string `json:"policy_sha256"`
	CallersSHA256    string `json:"callers_sha256"`
	Mode             string `json:"mode"`
	ObserveOverride  bool   `json:"observe_override"`
	OtelTraceID      string `json:"otel_trace_id"`

	// Version 3 receipts only: the ML-DSA-87 signature beside the Ed25519
	// one, and the algorithm it names.
	PQAlgorithm string `json:"pq_algorithm,omitempty"`
	PQSignature string `json:"pq_signature,omitempty"`
}

// intentPayloadV3 is exactly what both signatures of a v3 receipt cover:
// the v2 payload with receipt_version 3 and pq_algorithm appended
// (archytan-lite's internal/receipt/v3.go defines the same).
type intentPayloadV3 struct {
	ReceiptVersion   int    `json:"receipt_version"`
	ReceiptID        string `json:"receipt_id"`
	OperatorURN      string `json:"operator_urn"`
	TraceID          string `json:"trace_id"`
	CreatedAt        string `json:"created_at"`
	Action           string `json:"action"`
	ResourceType     string `json:"resource_type"`
	ResourceID       string `json:"resource_id"`
	ResourceTenantID string `json:"resource_tenant_id"`
	ActorUID         string `json:"actor_uid"`
	ActorRole        string `json:"actor_role"`
	CallerID         string `json:"caller_id"`
	Decision         string `json:"decision"`
	Mode             string `json:"mode"`
	ObserveOverride  bool   `json:"observe_override"`
	PolicySHA256     string `json:"policy_sha256"`
	CallersSHA256    string `json:"callers_sha256"`
	IdempotencyKey   string `json:"idempotency_key"`
	OtelTraceID      string `json:"otel_trace_id"`
	PQAlgorithm      string `json:"pq_algorithm"`
}

// intentPayloadV2 is exactly what a v2 receipt's signature covers, in this
// field order (archytan-lite's internal/receipt/v2.go defines the same).
type intentPayloadV2 struct {
	ReceiptVersion   int    `json:"receipt_version"`
	ReceiptID        string `json:"receipt_id"`
	OperatorURN      string `json:"operator_urn"`
	TraceID          string `json:"trace_id"`
	CreatedAt        string `json:"created_at"`
	Action           string `json:"action"`
	ResourceType     string `json:"resource_type"`
	ResourceID       string `json:"resource_id"`
	ResourceTenantID string `json:"resource_tenant_id"`
	ActorUID         string `json:"actor_uid"`
	ActorRole        string `json:"actor_role"`
	CallerID         string `json:"caller_id"`
	Decision         string `json:"decision"`
	Mode             string `json:"mode"`
	ObserveOverride  bool   `json:"observe_override"`
	PolicySHA256     string `json:"policy_sha256"`
	CallersSHA256    string `json:"callers_sha256"`
	IdempotencyKey   string `json:"idempotency_key"`
	OtelTraceID      string `json:"otel_trace_id"`
}

func (r storedReceipt) hasV2Fields() bool {
	return r.CallerID != "" || r.ResourceTenantID != "" || r.PolicySHA256 != "" ||
		r.CallersSHA256 != "" || r.Mode != "" || r.ObserveOverride || r.OtelTraceID != ""
}

// signedHash returns what r's signature covers and the tag it is made
// under, by r's version, or a reason r can't be checked.
func (r storedReceipt) signedHash() ([32]byte, string, string, error) {
	pqFields := r.PQAlgorithm != "" || r.PQSignature != ""
	switch r.ReceiptVersion {
	case 0, 1:
		if r.hasV2Fields() || pqFields {
			return [32]byte{}, "", "a version 1 receipt carries version 2 fields its signature doesn't cover -- they were added after it was minted", nil
		}
		payload, err := json.Marshal(intentPayload{
			Action: r.Action, ResourceType: r.ResourceType, ResourceID: r.ResourceID,
			ActorUID: r.ActorUID, ActorRole: r.ActorRole, Decision: r.Decision,
			IdempotencyKey: r.IdempotencyKey,
		})
		return sha256.Sum256(payload), receiptTag, "", err
	case 2:
		if pqFields {
			return [32]byte{}, "", "a version 2 receipt carries an ML-DSA signature its own signature doesn't cover -- it was added after it was minted", nil
		}
		payload, err := json.Marshal(intentPayloadV2{
			ReceiptVersion: 2, ReceiptID: r.ReceiptID, OperatorURN: r.OperatorURN, TraceID: r.TraceID,
			CreatedAt: r.CreatedAt, Action: r.Action, ResourceType: r.ResourceType, ResourceID: r.ResourceID,
			ResourceTenantID: r.ResourceTenantID, ActorUID: r.ActorUID, ActorRole: r.ActorRole,
			CallerID: r.CallerID, Decision: r.Decision, Mode: r.Mode, ObserveOverride: r.ObserveOverride,
			PolicySHA256: r.PolicySHA256, CallersSHA256: r.CallersSHA256, IdempotencyKey: r.IdempotencyKey,
			OtelTraceID: r.OtelTraceID,
		})
		return sha256.Sum256(payload), receiptTagV2, "", err
	case 3:
		if r.PQAlgorithm != pqAlgorithm {
			return [32]byte{}, "", fmt.Sprintf("version 3 receipt names pq_algorithm %q; only %q is accepted", r.PQAlgorithm, pqAlgorithm), nil
		}
		payload, err := json.Marshal(intentPayloadV3{
			ReceiptVersion: 3, ReceiptID: r.ReceiptID, OperatorURN: r.OperatorURN, TraceID: r.TraceID,
			CreatedAt: r.CreatedAt, Action: r.Action, ResourceType: r.ResourceType, ResourceID: r.ResourceID,
			ResourceTenantID: r.ResourceTenantID, ActorUID: r.ActorUID, ActorRole: r.ActorRole,
			CallerID: r.CallerID, Decision: r.Decision, Mode: r.Mode, ObserveOverride: r.ObserveOverride,
			PolicySHA256: r.PolicySHA256, CallersSHA256: r.CallersSHA256, IdempotencyKey: r.IdempotencyKey,
			OtelTraceID: r.OtelTraceID, PQAlgorithm: r.PQAlgorithm,
		})
		return sha256.Sum256(payload), receiptTagV3, "", err
	default:
		return [32]byte{}, "", fmt.Sprintf("unknown receipt_version %d", r.ReceiptVersion), nil
	}
}

// intentPayload is the exact set of fields a receipt's signature covers.
// Its field order and tags must match Lite's own intentPayload: Go's
// encoding/json writes a struct's fields in declaration order, and that
// exact byte sequence is what intent_hash is the SHA-256 of. Any difference
// here reproduces no valid hash, even for an untouched receipt.
type intentPayload struct {
	Action         string `json:"action"`
	ResourceType   string `json:"resource_type"`
	ResourceID     string `json:"resource_id"`
	ActorUID       string `json:"actor_uid"`
	ActorRole      string `json:"actor_role"`
	Decision       string `json:"decision"`
	IdempotencyKey string `json:"idempotency_key"`
}

// listFlag collects a flag given more than once, or once with
// comma-separated values.
type listFlag []string

func (l *listFlag) String() string { return strings.Join(*l, ",") }

func (l *listFlag) Set(v string) error {
	for _, s := range strings.Split(v, ",") {
		if s = strings.TrimSpace(s); s != "" {
			*l = append(*l, s)
		}
	}
	return nil
}

// options is what a run checks.
type options struct {
	export      string
	trustedKeys string
	previous    string
	// trustedPQKeys are PEM files of the gate's ML-DSA-87 public keys,
	// current and retired, for version 3 receipts and manifests.
	trustedPQKeys []string
	// checkpointKeys are PEM files of the checkpoint public keys, current
	// and retired.
	checkpointKeys []string
	// checkpoints are files of checkpoints kept elsewhere: the gate's log or
	// an earlier export's checkpoints.json.
	checkpoints []string
	// witnessKeys are witness key files: the public halves of security keys
	// people countersign the log with.
	witnessKeys []string
}

// verifiedTip is the end of a log that passed every check: what a witness
// countersigns.
type verifiedTip struct {
	operatorURN string
	gateKey     string
	seq         int64
	chainHash   string
	// readAt is when the export read the log (the manifest's
	// receipts_read_at); empty for an export that predates it.
	readAt string
}

// witnessCommands holds the security key ceremonies: enrolling a witness
// key, and countersigning the tip of a log this run verified. witness.go
// sets it. A verifier built with -tags nowitness has no such code, so
// this stays nil and the program does nothing but read files and print.
var witnessCommands *witnessHooks

type witnessHooks struct {
	// enroll runs --witness-enroll when it was asked for.
	enroll func() (asked bool, err error)
	// prepare makes the witness's own key and earlier checkpoints inputs
	// to the verification that comes before a countersignature.
	prepare func(o *options) error
	// sign countersigns t when --witness-sign was given.
	sign func(t verifiedTip) error
}

func main() {
	var o options
	flag.StringVar(&o.export, "export", "", "directory written by 'archytan-lite --export-chain' (required)")
	flag.StringVar(&o.trustedKeys, "trusted-keys", "", "comma-separated hex Ed25519 public keys of the gate, obtained from its operator rather than from the export (required)")
	flag.Var((*listFlag)(&o.trustedPQKeys), "trusted-pq-keys", "PEM files of the gate's ML-DSA-87 public keys (current and retired), obtained from its operator: required for an export holding version 3 receipts, which carry an ML-DSA signature beside the Ed25519 one")
	flag.StringVar(&o.previous, "previous", "", "optional directory holding an earlier export's manifest.json and manifest.sig: checks that this log extends that one unchanged")
	flag.Var((*listFlag)(&o.checkpointKeys), "checkpoint-keys", "PEM files of the checkpoint public keys (current and retired), obtained from the operator or the KMS: checks the export's checkpoints")
	flag.Var((*listFlag)(&o.checkpoints), "checkpoints", "files of checkpoints kept off the gate host, repeatable: the gate's log, or an earlier export's checkpoints.json; each must agree with this log (needs --checkpoint-keys)")
	flag.Var((*listFlag)(&o.witnessKeys), "witness-keys", "witness key files, obtained from the witnesses: checks checkpoints in --checkpoints files that a person countersigned with a security key")
	flag.Parse()

	fail := func(err error) {
		fmt.Fprintln(os.Stderr, "verify-receipt-chain:", err)
		os.Exit(1)
	}
	if witnessCommands != nil {
		if asked, err := witnessCommands.enroll(); asked {
			if err != nil {
				fail(err)
			}
			return
		}
		if err := witnessCommands.prepare(&o); err != nil {
			fail(err)
		}
	}
	out, tip, err := runVerified(o)
	if err != nil {
		fail(err)
	}
	fmt.Print(out)
	if witnessCommands != nil {
		if err := witnessCommands.sign(tip); err != nil {
			fail(err)
		}
	}
}

// run checks an export and returns the report.
func run(o options) (string, error) {
	out, _, err := runVerified(o)
	return out, err
}

// runVerified checks an export and returns the report and, when every
// check passed, the tip of the log it verified.
func runVerified(o options) (string, verifiedTip, error) {
	exportDir, previousDir := o.export, o.previous
	if exportDir == "" {
		return "", verifiedTip{}, fmt.Errorf("--export is required")
	}
	if o.trustedKeys == "" {
		return "", verifiedTip{}, fmt.Errorf("--trusted-keys is required: the gate's public key, obtained from its operator (a key read from the export itself would prove nothing)")
	}
	keys, err := parsePublicKeys(o.trustedKeys)
	if err != nil {
		return "", verifiedTip{}, fmt.Errorf("parse --trusted-keys: %w", err)
	}
	pqKeys, err := loadPQKeys(o.trustedPQKeys)
	if err != nil {
		return "", verifiedTip{}, fmt.Errorf("--trusted-pq-keys: %w", err)
	}

	m, signer, err := loadManifest(exportDir, keys, pqKeys)
	if err != nil {
		return "", verifiedTip{}, err
	}

	data, err := os.ReadFile(filepath.Join(exportDir, receiptsFile))
	if err != nil {
		return "", verifiedTip{}, fmt.Errorf("read %s: %w", receiptsFile, err)
	}
	sum := sha256.Sum256(data)
	if hex.EncodeToString(sum[:]) != m.ReceiptsSHA256 {
		return "", verifiedTip{}, fmt.Errorf("%s does not match the SHA-256 in the signed manifest: the file was altered or replaced after it was exported", receiptsFile)
	}
	var doc receiptsDoc
	if err := json.Unmarshal(data, &doc); err != nil {
		return "", verifiedTip{}, fmt.Errorf("parse %s: %w", receiptsFile, err)
	}
	if doc.Format != receiptsFormatV3 && doc.Format != receiptsFormat && doc.Format != receiptsFormatV1 {
		return "", verifiedTip{}, fmt.Errorf("%s: unrecognized format %q (this verifier understands %s, %s and %s), refusing to guess at a schema it was not built for", receiptsFile, doc.Format, receiptsFormatV3, receiptsFormat, receiptsFormatV1)
	}
	if (doc.Format == receiptsFormatV3) != (m.Format == manifestFormatV3) {
		return "", verifiedTip{}, fmt.Errorf("%s is %s but %s is %s: a version 3 receipts file goes only with a version 3 manifest", receiptsFile, doc.Format, manifestFile, m.Format)
	}
	if doc.Format == receiptsFormatV1 {
		// The v1 layout has no version column, so every row in it is v1.
		for _, r := range doc.Receipts {
			if r.ReceiptVersion != 0 {
				return "", verifiedTip{}, fmt.Errorf("%s: a %s file carries receipt_version, which that layout doesn't have", receiptsFile, receiptsFormatV1)
			}
		}
	}

	// A version 3 receipt carries a signature only a v3 manifest vouches
	// for the key of; under an older manifest it is refused, not half read.
	if m.Format != manifestFormatV3 {
		for _, r := range doc.Receipts {
			if r.ReceiptVersion == 3 {
				return "", verifiedTip{}, fmt.Errorf("%s holds version 3 receipts but %s is %s, which doesn't name the gate's ML-DSA key: refusing to check half of each receipt", receiptsFile, manifestFile, m.Format)
			}
		}
	}

	v, err := verifyChain(doc.Receipts, keys, pqKeys...)
	if err != nil {
		return "", verifiedTip{}, err
	}
	if !v.ok {
		return "", verifiedTip{}, fmt.Errorf("chain BROKEN at seq %d (%d receipt(s) verified before the break): %s. %s is the file the gate exported (its SHA-256 matches the signed manifest), so this damage was already in the gate's database when the export was made",
			v.brokenAtSeq, v.rowsChecked, v.reason, receiptsFile)
	}
	if int64(len(doc.Receipts)) != m.ReceiptCount {
		return "", verifiedTip{}, fmt.Errorf("%s holds %d receipt(s) but the signed manifest says %d", receiptsFile, len(doc.Receipts), m.ReceiptCount)
	}
	tip := genesis
	if n := len(doc.Receipts); n > 0 {
		tip = doc.Receipts[n-1].ChainHash
	}
	if tip != m.ChainTip {
		return "", verifiedTip{}, fmt.Errorf("the chain ends at %s but the signed manifest says %s", tip, m.ChainTip)
	}
	exported, err := loadCheckpoints(exportDir, m)
	if err != nil {
		return "", verifiedTip{}, err
	}
	checkpointLines, err := checkpointReport(o, m, doc.Receipts, exported, keys)
	if err != nil {
		return "", verifiedTip{}, err
	}

	var out strings.Builder
	fmt.Fprintf(&out, "manifest OK: signed by trusted key %s\n", hex.EncodeToString(signer))
	fmt.Fprintf(&out, "  exported %s from %s\n", m.ExportedAt, orDefault(m.OperatorURN, "(no instance URN recorded)"))
	fmt.Fprintf(&out, "  declared mode: %s; declared caller identity: %s\n", orDefault(m.DeclaredMode, "not declared"), orDefault(m.DeclaredAuthMode, "not declared"))
	fmt.Fprintf(&out, "  policy file SHA-256 at export: %s\n", orDefault(m.PolicySHA256, "not recorded"))
	fmt.Fprintf(&out, "receipts OK: %s is the file the manifest describes\n", receiptsFile)
	fmt.Fprintf(&out, "chain OK: %d receipt(s) verified, unbroken from genesis; count and chain tip match the manifest\n", v.rowsChecked)
	fmt.Fprintf(&out, "  decisions: %s\n", decisionCounts(doc.Receipts))
	for _, line := range v2Summary(doc.Receipts) {
		fmt.Fprintf(&out, "  %s\n", line)
	}
	for _, line := range checkpointLines {
		fmt.Fprintf(&out, "%s\n", line)
	}

	if previousDir != "" {
		pm, _, err := loadManifest(previousDir, keys, pqKeys)
		if err != nil {
			return "", verifiedTip{}, fmt.Errorf("previous export: %w", err)
		}
		if err := extends(doc.Receipts, pm); err != nil {
			return "", verifiedTip{}, err
		}
		// Checkpoints are only ever added to a log, never removed.
		if pm.Format != manifestFormatV1 && m.Format != manifestFormatV1 && m.CheckpointCount < pm.CheckpointCount {
			return "", verifiedTip{}, fmt.Errorf("the previous export held %d checkpoint(s) and this one holds %d: checkpoints were removed since then", pm.CheckpointCount, m.CheckpointCount)
		}
		fmt.Fprintf(&out, "extends the previous export OK: its %d receipt(s), exported %s, are the first %d here, unchanged\n", pm.ReceiptCount, pm.ExportedAt, pm.ReceiptCount)
	}
	return out.String(), verifiedTip{
		operatorURN: m.OperatorURN,
		gateKey:     hex.EncodeToString(signer),
		seq:         int64(len(doc.Receipts)),
		chainHash:   tip,
		readAt:      m.ReceiptsReadAt,
	}, nil
}

// loadManifest accepts a manifest only if its signature verifies, over the
// exact bytes on disk, under one of the trusted keys, and the manifest names
// that same key as the gate's. The bytes are verified before anything in
// them is used.
//
// A version 3 manifest must also carry an ML-DSA-87 signature
// (manifest.pq.sig) that verifies under one of pqKeys, and name that key as
// the gate's ML-DSA key.
func loadManifest(dir string, keys []ed25519.PublicKey, pqKeys []*mldsa.PublicKey) (manifest, ed25519.PublicKey, error) {
	raw, err := os.ReadFile(filepath.Join(dir, manifestFile))
	if err != nil {
		return manifest{}, nil, fmt.Errorf("read %s: %w", manifestFile, err)
	}
	sigText, err := os.ReadFile(filepath.Join(dir, signatureFile))
	if err != nil {
		return manifest{}, nil, fmt.Errorf("read %s: %w", signatureFile, err)
	}
	sig, err := hex.DecodeString(strings.TrimSpace(string(sigText)))
	if err != nil || len(sig) != ed25519.SignatureSize {
		return manifest{}, nil, fmt.Errorf("%s is not a hex Ed25519 signature", signatureFile)
	}

	message := append([]byte(exportTag), raw...)
	var signer ed25519.PublicKey
	for _, k := range keys {
		if ed25519.Verify(k, message, sig) {
			signer = k
			break
		}
	}
	if signer == nil {
		return manifest{}, nil, fmt.Errorf("%s does not verify under any trusted key: it was altered after export, or it was not signed by a key you listed", manifestFile)
	}

	var m manifest
	if err := json.Unmarshal(raw, &m); err != nil {
		return manifest{}, nil, fmt.Errorf("parse %s: %w", manifestFile, err)
	}
	if m.Format != manifestFormatV3 && m.Format != manifestFormat && m.Format != manifestFormatV1 {
		return manifest{}, nil, fmt.Errorf("%s: unrecognized format %q (this verifier understands %s, %s and %s), refusing to guess at a schema it was not built for", manifestFile, m.Format, manifestFormatV3, manifestFormat, manifestFormatV1)
	}
	if m.Format == manifestFormatV3 {
		if err := verifyManifestPQ(dir, raw, m, pqKeys); err != nil {
			return manifest{}, nil, err
		}
	} else if m.GatePQPublicKey != "" || len(m.TrustedPQPublicKeys) > 0 {
		return manifest{}, nil, fmt.Errorf("%s: a %s manifest names ML-DSA keys, which only %s has", manifestFile, m.Format, manifestFormatV3)
	}
	if _, err := time.Parse(time.RFC3339, m.ReceiptsReadAt); m.Format != manifestFormatV1 && err != nil {
		return manifest{}, nil, fmt.Errorf("%s: receipts_read_at %q is not an RFC 3339 time", manifestFile, m.ReceiptsReadAt)
	}
	if m.GatePublicKey != hex.EncodeToString(signer) {
		return manifest{}, nil, fmt.Errorf("%s names gate key %s but was signed by %s", manifestFile, m.GatePublicKey, hex.EncodeToString(signer))
	}
	return m, signer, nil
}

// loadCheckpoints reads the export's checkpoints.json, which a v2 manifest
// describes: its SHA-256, how many checkpoints it holds and the highest seq
// they cover must all match. A v1 manifest has none.
func loadCheckpoints(dir string, m manifest) ([]checkpointRecord, error) {
	if m.Format == manifestFormatV1 {
		return nil, nil
	}
	data, err := os.ReadFile(filepath.Join(dir, checkpointsFile))
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", checkpointsFile, err)
	}
	sum := sha256.Sum256(data)
	if hex.EncodeToString(sum[:]) != m.CheckpointsSHA256 {
		return nil, fmt.Errorf("%s does not match the SHA-256 in the signed manifest: the file was altered or replaced after it was exported", checkpointsFile)
	}
	var doc checkpointsDoc
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, fmt.Errorf("parse %s: %w", checkpointsFile, err)
	}
	if doc.Format != checkpointsFormat {
		return nil, fmt.Errorf("%s: unrecognized format %q (this verifier understands %s), refusing to guess at a schema it was not built for", checkpointsFile, doc.Format, checkpointsFormat)
	}
	var latest int64
	for _, c := range doc.Checkpoints {
		if c.Seq > latest {
			latest = c.Seq
		}
	}
	if int64(len(doc.Checkpoints)) != m.CheckpointCount || latest != m.LatestCheckpointSeq {
		return nil, fmt.Errorf("%s holds %d checkpoint(s) up to seq %d but the signed manifest says %d up to seq %d", checkpointsFile, len(doc.Checkpoints), latest, m.CheckpointCount, m.LatestCheckpointSeq)
	}
	return doc.Checkpoints, nil
}

type verification struct {
	ok          bool
	rowsChecked int64
	brokenAtSeq int64
	reason      string
}

// verifyChain reimplements, independently, the checks archytan-lite
// --verify-chain runs: a gapless sequence from 1, each receipt's fields
// hashing to its intent_hash, its signature verifying under a trusted key,
// and its chain_hash recomputing from the one before it.
//
// A version 3 receipt's ML-DSA-87 signature must verify too, under one of
// pqKeys, and its chain link covers both signatures.
func verifyChain(rs []storedReceipt, keys []ed25519.PublicKey, pqKeys ...*mldsa.PublicKey) (verification, error) {
	prevChainHash := genesis
	var expectedSeq int64 = 1
	var checked int64

	for _, r := range rs {
		if r.Seq != expectedSeq {
			return verification{rowsChecked: checked, brokenAtSeq: r.Seq,
				reason: fmt.Sprintf("seq gap: expected %d, found %d -- a receipt is missing", expectedSeq, r.Seq)}, nil
		}

		sum, tag, unusable, err := r.signedHash()
		if err != nil {
			return verification{}, fmt.Errorf("marshal intent payload for seq %d: %w", r.Seq, err)
		}
		if unusable != "" {
			return verification{rowsChecked: checked, brokenAtSeq: r.Seq,
				reason: fmt.Sprintf("seq %d: %s", r.Seq, unusable)}, nil
		}
		if hex.EncodeToString(sum[:]) != r.IntentHash {
			return verification{rowsChecked: checked, brokenAtSeq: r.Seq,
				reason: fmt.Sprintf("seq %d: the receipt's fields don't hash to its intent_hash -- a field was edited", r.Seq)}, nil
		}

		sig, err := hex.DecodeString(r.Signature)
		if err != nil || len(sig) != ed25519.SignatureSize {
			return verification{rowsChecked: checked, brokenAtSeq: r.Seq,
				reason: fmt.Sprintf("seq %d: signature is not a hex Ed25519 signature", r.Seq)}, nil
		}
		message := append([]byte(tag), sum[:]...)
		verified := false
		for _, k := range keys {
			if ed25519.Verify(k, message, sig) {
				verified = true
				break
			}
		}
		if !verified {
			return verification{rowsChecked: checked, brokenAtSeq: r.Seq,
				reason: fmt.Sprintf("seq %d: signature does not verify under any trusted key", r.Seq)}, nil
		}

		linked := r.Signature
		if r.ReceiptVersion == 3 {
			if len(pqKeys) == 0 {
				return verification{rowsChecked: checked, brokenAtSeq: r.Seq,
					reason: fmt.Sprintf("seq %d: version 3 receipt, but no --trusted-pq-keys were given to check its ML-DSA signature", r.Seq)}, nil
			}
			pqSig, err := hex.DecodeString(r.PQSignature)
			if err != nil || len(pqSig) != mldsa.MLDSA87SignatureSize {
				return verification{rowsChecked: checked, brokenAtSeq: r.Seq,
					reason: fmt.Sprintf("seq %d: pq_signature is not a hex ML-DSA-87 signature", r.Seq)}, nil
			}
			pqVerified := false
			for _, k := range pqKeys {
				if mldsa.Verify(k, message, pqSig, nil) == nil {
					pqVerified = true
					break
				}
			}
			if !pqVerified {
				return verification{rowsChecked: checked, brokenAtSeq: r.Seq,
					reason: fmt.Sprintf("seq %d: ML-DSA signature does not verify under any trusted ML-DSA key", r.Seq)}, nil
			}
			linked = r.Signature + r.PQSignature
		}

		want := sha256.Sum256([]byte(prevChainHash + r.IntentHash + linked))
		if hex.EncodeToString(want[:]) != r.ChainHash {
			return verification{rowsChecked: checked, brokenAtSeq: r.Seq,
				reason: fmt.Sprintf("chain_hash mismatch at seq %d -- a receipt was edited, reordered, or one before it was tampered with", r.Seq)}, nil
		}

		prevChainHash = r.ChainHash
		checked++
		expectedSeq++
	}
	return verification{ok: true, rowsChecked: checked}, nil
}

// extends checks that this log begins with the earlier export's log. The
// receipt at the earlier count must carry the earlier chain tip, and since
// each chain hash commits to every receipt before it, that one comparison
// covers all of them. Call it only on receipts verifyChain has accepted.
func extends(rs []storedReceipt, prev manifest) error {
	if prev.ReceiptCount > int64(len(rs)) {
		return fmt.Errorf("this log holds %d receipt(s), fewer than the %d in the previous export: receipts were removed since then", len(rs), prev.ReceiptCount)
	}
	if prev.ReceiptCount == 0 {
		return nil
	}
	if got := rs[prev.ReceiptCount-1].ChainHash; got != prev.ChainTip {
		return fmt.Errorf("this log does not extend the previous export: receipt %d's chain hash is %s, but the previous export ended at %s, so receipts it held were changed or replaced", prev.ReceiptCount, got, prev.ChainTip)
	}
	return nil
}

func decisionCounts(rs []storedReceipt) string {
	if len(rs) == 0 {
		return "none"
	}
	counts := map[string]int{}
	for _, r := range rs {
		counts[r.Decision]++
	}
	names := make([]string, 0, len(counts))
	for d := range counts {
		names = append(names, d)
	}
	sort.Strings(names)
	parts := make([]string, 0, len(names))
	for _, d := range names {
		parts = append(parts, fmt.Sprintf("%s %d", d, counts[d]))
	}
	return strings.Join(parts, ", ")
}

// v2Summary describes what a log's v2 receipts were decided under: how
// many there are, the decisions made under each policy file hash, and any
// refusals observe mode let through.
func v2Summary(rs []storedReceipt) []string {
	var v1, v2, v3, overrides int
	byPolicy := map[string]map[string]int{}
	for _, r := range rs {
		switch r.ReceiptVersion {
		case 2:
			v2++
		case 3:
			v3++
		default:
			v1++
			continue
		}
		if r.ObserveOverride {
			overrides++
		}
		if byPolicy[r.PolicySHA256] == nil {
			byPolicy[r.PolicySHA256] = map[string]int{}
		}
		byPolicy[r.PolicySHA256][r.Decision]++
	}
	if v2 == 0 && v3 == 0 {
		return nil
	}
	versions := fmt.Sprintf("receipt versions: v1 %d, v2 %d", v1, v2)
	if v3 > 0 {
		versions += fmt.Sprintf(", v3 %d (each also signed with ML-DSA-87)", v3)
	}
	lines := []string{versions}
	hashes := make([]string, 0, len(byPolicy))
	for h := range byPolicy {
		hashes = append(hashes, h)
	}
	sort.Strings(hashes)
	for _, h := range hashes {
		var parts []string
		for _, d := range []string{"ALLOW", "BLOCK", "HOLD"} {
			if n := byPolicy[h][d]; n > 0 {
				parts = append(parts, fmt.Sprintf("%s %d", d, n))
			}
		}
		lines = append(lines, fmt.Sprintf("decided under policy %s: %s", h, strings.Join(parts, ", ")))
	}
	if overrides > 0 {
		lines = append(lines, fmt.Sprintf("observe mode turned %d refusal(s) into ALLOW", overrides))
	}
	return lines
}

func orDefault(s, fallback string) string {
	if s == "" {
		return fallback
	}
	return s
}

func parsePublicKeys(csv string) ([]ed25519.PublicKey, error) {
	var keys []ed25519.PublicKey
	for _, entry := range strings.Split(csv, ",") {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		raw, err := hex.DecodeString(entry)
		if err != nil {
			return nil, fmt.Errorf("public key %q: not valid hex: %w", entry, err)
		}
		if len(raw) != ed25519.PublicKeySize {
			return nil, fmt.Errorf("public key %q: %d bytes, want %d", entry, len(raw), ed25519.PublicKeySize)
		}
		keys = append(keys, ed25519.PublicKey(raw))
	}
	if len(keys) == 0 {
		return nil, fmt.Errorf("no public keys found in %q", csv)
	}
	return keys, nil
}

// verifyManifestPQ checks a version 3 manifest's ML-DSA-87 signature, over
// the exact bytes on disk, under one of pqKeys, and that the manifest names
// that key as the gate's.
func verifyManifestPQ(dir string, raw []byte, m manifest, pqKeys []*mldsa.PublicKey) error {
	if len(pqKeys) == 0 {
		return fmt.Errorf("%s is %s: the gate also signs with ML-DSA-87, so pass its ML-DSA public key with --trusted-pq-keys, obtained from its operator", manifestFile, manifestFormatV3)
	}
	sigText, err := os.ReadFile(filepath.Join(dir, pqSigFile))
	if err != nil {
		return fmt.Errorf("read %s: %w", pqSigFile, err)
	}
	sig, err := hex.DecodeString(strings.TrimSpace(string(sigText)))
	if err != nil || len(sig) != mldsa.MLDSA87SignatureSize {
		return fmt.Errorf("%s is not a hex ML-DSA-87 signature", pqSigFile)
	}
	message := append([]byte(exportTag), raw...)
	var signer *mldsa.PublicKey
	for _, k := range pqKeys {
		if mldsa.Verify(k, message, sig, nil) == nil {
			signer = k
			break
		}
	}
	if signer == nil {
		return fmt.Errorf("%s does not verify under any trusted ML-DSA key: %s was altered after export, or it was not signed by a key you listed", pqSigFile, manifestFile)
	}
	der, err := x509.MarshalPKIXPublicKey(signer)
	if err != nil {
		return err
	}
	if m.GatePQPublicKey != base64.StdEncoding.EncodeToString(der) {
		return fmt.Errorf("%s names a different ML-DSA key from the one that signed it", manifestFile)
	}
	return nil
}

// loadPQKeys reads ML-DSA-87 public keys from PEM "PUBLIC KEY" files. Any
// other key, ML-DSA-44 and ML-DSA-65 included, is refused.
func loadPQKeys(paths []string) ([]*mldsa.PublicKey, error) {
	var out []*mldsa.PublicKey
	for _, p := range paths {
		data, err := os.ReadFile(p)
		if err != nil {
			return nil, err
		}
		block, rest := pem.Decode(data)
		if block == nil || block.Type != "PUBLIC KEY" {
			return nil, fmt.Errorf("%s: want a PEM \"PUBLIC KEY\" block", p)
		}
		if extra, _ := pem.Decode(rest); extra != nil {
			return nil, fmt.Errorf("%s: the file holds more than one PEM block", p)
		}
		pub, err := x509.ParsePKIXPublicKey(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", p, err)
		}
		k, ok := pub.(*mldsa.PublicKey)
		if !ok || k.Parameters() != mldsa.MLDSA87() {
			return nil, fmt.Errorf("%s: not an ML-DSA-87 public key", p)
		}
		out = append(out, k)
	}
	return out, nil
}
