//go:build !nowitness

package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"
)

// This file is the only part of the verifier that does more than read
// files and print: it runs the two security key ceremonies. Build with
// -tags nowitness to leave it out; what remains opens no connection.
//
//	--witness-enroll  makes a new credential on a FIDO2 security key and
//	                  writes its public half to a witness key file
//	--witness-sign    after a log passes every check, has that key
//	                  countersign the log's tip and appends the checkpoint
//	                  to the witness's own file
//
// A security key speaks to a browser, so each ceremony serves one page on
// this machine's loopback interface and waits for the page's answer. The
// page's address carries a random token, the server answers to the name
// localhost on its own port only, it takes one answer, and it stops when
// the ceremony ends. Whatever the page sends back is checked here, with
// the same code that checks any witnessed checkpoint, before anything is
// written.

// ceremonyTimeout bounds one ceremony, from the page being served to its
// answer.
const ceremonyTimeout = 5 * time.Minute

// maxCeremonyAnswer is the most the page may post back. An enrollment
// answer with its attestation is a few kilobytes.
const maxCeremonyAnswer = 256 << 10

var witnessFlags struct {
	enroll    string
	name      string
	sign      string
	log       string
	noBrowser bool
}

// Stand-ins for tests: how a browser is opened, where progress is printed,
// and the clock.
var (
	ceremonyOpen           = openBrowser
	ceremonyOut  io.Writer = os.Stderr
	ceremonyNow            = time.Now
)

func init() {
	flag.StringVar(&witnessFlags.enroll, "witness-enroll", "", "make a new witness key on a FIDO2 security key and write its public half to this new file (needs --witness-name, and no export)")
	flag.StringVar(&witnessFlags.name, "witness-name", "", "with --witness-enroll: the name of the person the security key belongs to, as reports will print it")
	flag.StringVar(&witnessFlags.sign, "witness-sign", "", "after every check passes, countersign the log's tip with the security key this witness key file belongs to (needs --witness-log)")
	flag.StringVar(&witnessFlags.log, "witness-log", "", "with --witness-sign: the file your countersignatures are appended to, one line each. Keep it off the gate host. If it exists, the checkpoints in it are checked against this log first")
	flag.BoolVar(&witnessFlags.noBrowser, "witness-no-browser", false, "print the ceremony page's address instead of opening a browser")
	witnessCommands = &witnessHooks{enroll: witnessEnroll, prepare: witnessPrepare, sign: witnessSign}
}

// ceremonyRequest is what the page is given: which ceremony to run, the
// challenges, and the facts to show the person before they touch the key.
type ceremonyRequest struct {
	Kind            string      `json:"kind"`
	Title           string      `json:"title"`
	Lead            string      `json:"lead"`
	Button          string      `json:"button"`
	Summary         [][2]string `json:"summary"`
	RPID            string      `json:"rp_id"`
	Name            string      `json:"name,omitempty"`
	UserID          string      `json:"user_id,omitempty"`
	CreateChallenge string      `json:"create_challenge,omitempty"`
	Challenge       string      `json:"challenge"`
	CredentialID    string      `json:"credential_id,omitempty"`
	Transports      []string    `json:"transports,omitempty"`
	TimeoutMS       int         `json:"timeout_ms"`
}

func randomBytes(n int) ([]byte, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return nil, fmt.Errorf("read random bytes: %w", err)
	}
	return b, nil
}

// openBrowser asks the operating system to show url in the default
// browser. The program and its arguments are fixed and no shell is
// involved; url is built here from a port number and a hex token.
func openBrowser(url string) error {
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "windows":
		cmd = exec.Command("rundll32", "url.dll,FileProtocolHandler", url)
	case "darwin":
		cmd = exec.Command("open", url)
	default:
		cmd = exec.Command("xdg-open", url)
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	go func() { _ = cmd.Wait() }()
	return nil
}

// runCeremony serves the ceremony page and returns the one answer the page
// posts back.
func runCeremony(req ceremonyRequest) ([]byte, error) {
	tokenBytes, err := randomBytes(16)
	if err != nil {
		return nil, err
	}
	nonceBytes, err := randomBytes(16)
	if err != nil {
		return nil, err
	}
	token, nonce := hex.EncodeToString(tokenBytes), hex.EncodeToString(nonceBytes)

	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return nil, fmt.Errorf("start the ceremony page: %w", err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	listeners := []net.Listener{ln}
	// A browser may reach localhost over IPv6 first.
	if ln6, err := net.Listen("tcp6", "[::1]:"+strconv.Itoa(port)); err == nil {
		listeners = append(listeners, ln6)
	}
	host := "localhost:" + strconv.Itoa(port)
	origin := "http://" + host

	req.TimeoutMS = int(ceremonyTimeout / time.Millisecond)
	data, err := json.Marshal(req)
	if err != nil {
		return nil, err
	}
	// json.Marshal writes <, > and & as escapes, so the data can't close
	// the element it sits in.
	page := strings.NewReplacer("{{NONCE}}", nonce, "{{DATA}}", string(data)).Replace(ceremonyPage)

	result := make(chan []byte, 1)
	var once sync.Once
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "no-referrer")
		// Answer to this name and port only: a page on another site that
		// points a name of its own at 127.0.0.1 gets nothing.
		if r.Host != host {
			http.Error(w, "this page answers on "+host+" only", http.StatusForbidden)
			return
		}
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/"+token+"/":
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.Header().Set("Content-Security-Policy", "default-src 'none'; script-src 'nonce-"+nonce+"'; style-src 'nonce-"+nonce+"'; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
			_, _ = io.WriteString(w, page)
		case r.Method == http.MethodPost && r.URL.Path == "/"+token+"/result":
			if r.Header.Get("Origin") != origin || !strings.HasPrefix(r.Header.Get("Content-Type"), "application/json") {
				http.Error(w, "refused", http.StatusForbidden)
				return
			}
			// A plain bounded read: one byte past the limit is enough to know
			// the answer is too large.
			body, err := io.ReadAll(io.LimitReader(r.Body, maxCeremonyAnswer+1))
			if err != nil {
				http.Error(w, "unreadable", http.StatusBadRequest)
				return
			}
			if len(body) > maxCeremonyAnswer {
				http.Error(w, "too large", http.StatusRequestEntityTooLarge)
				return
			}
			accepted := false
			once.Do(func() {
				result <- body
				accepted = true
			})
			if !accepted {
				http.Error(w, "already answered", http.StatusConflict)
				return
			}
			w.WriteHeader(http.StatusNoContent)
		default:
			http.NotFound(w, r)
		}
	})
	srv := &http.Server{Handler: handler, ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 30 * time.Second, WriteTimeout: 30 * time.Second}
	for _, l := range listeners {
		go func(l net.Listener) { _ = srv.Serve(l) }(l)
	}
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
	}()

	url := origin + "/" + token + "/"
	fmt.Fprintf(ceremonyOut, "\nThe security key ceremony runs in a browser on this machine:\n  %s\n", url)
	if witnessFlags.noBrowser {
		fmt.Fprintln(ceremonyOut, "Open that address in a browser here, with the security key plugged in.")
	} else if err := ceremonyOpen(url); err != nil {
		fmt.Fprintf(ceremonyOut, "A browser didn't open by itself (%v). Open that address in one, with the security key plugged in.\n", err)
	} else {
		fmt.Fprintln(ceremonyOut, "It should have opened by itself. If it didn't, open that address, with the security key plugged in.")
	}
	fmt.Fprintf(ceremonyOut, "Waiting up to %s for the key...\n", ceremonyTimeout)

	select {
	case body := <-result:
		return body, nil
	case <-time.After(ceremonyTimeout):
		return nil, fmt.Errorf("no answer from the security key ceremony within %s; nothing was written", ceremonyTimeout)
	}
}

// ceremonyAnswer reads the page's answer: either why the browser gave up,
// or an object with exactly the fields the ceremony returns.
func ceremonyAnswer(body []byte, fields ...string) (map[string]json.RawMessage, error) {
	var head struct {
		OK    bool   `json:"ok"`
		Error string `json:"error"`
	}
	if err := json.Unmarshal(body, &head); err != nil {
		return nil, errors.New("the ceremony page sent something that isn't JSON; nothing was written")
	}
	if !head.OK {
		why := strings.Map(func(r rune) rune {
			if r < 0x20 || r == 0x7f {
				return ' '
			}
			return r
		}, head.Error)
		if len(why) > 300 {
			why = why[:300] + "..."
		}
		if why == "" {
			why = "no reason given"
		}
		return nil, fmt.Errorf("the browser did not finish the ceremony (%s); nothing was written", why)
	}
	got, err := exactObject(body, append([]string{"ok"}, fields...))
	if err != nil {
		return nil, fmt.Errorf("the ceremony page's answer: %w; nothing was written", err)
	}
	return got, nil
}

func b64u(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

// assertionParts reads the three parts of a security key signature from
// an object the ceremony page sent.
func assertionParts(fields map[string]json.RawMessage) (parts [3][]byte, err error) {
	for i, name := range []string{"authenticator_data", "client_data_json", "signature"} {
		if parts[i], err = b64urlField(fields, name); err != nil {
			return parts, err
		}
	}
	return parts, nil
}

// witnessPrepare runs before verification when a countersignature was asked
// for. The witness's own key becomes one of the witness keys, and the
// witness's own earlier checkpoints become checkpoints kept elsewhere, so a
// log rewritten behind something this witness already signed fails here,
// before the key is ever touched.
func witnessPrepare(o *options) error {
	f := witnessFlags
	if f.name != "" {
		return errors.New("--witness-name goes with --witness-enroll")
	}
	if f.sign == "" {
		if f.log != "" {
			return errors.New("--witness-log goes with --witness-sign")
		}
		return nil
	}
	if f.log == "" {
		return errors.New("--witness-sign needs --witness-log: the file your countersignatures are kept in, off the gate host")
	}
	has := func(list []string, v string) bool {
		for _, s := range list {
			if s == v {
				return true
			}
		}
		return false
	}
	if !has(o.witnessKeys, f.sign) {
		o.witnessKeys = append(o.witnessKeys, f.sign)
	}
	switch info, err := os.Stat(f.log); {
	case err == nil && info.Size() > 0:
		if !has(o.checkpoints, f.log) {
			o.checkpoints = append(o.checkpoints, f.log)
		}
	case err != nil && !errors.Is(err, os.ErrNotExist):
		return fmt.Errorf("--witness-log: %w", err)
	}
	return nil
}

// witnessEnroll makes a new credential on a security key and writes the
// witness key file. The key is asked to sign once more straight away, over
// a message that can never pass as a checkpoint, and the file is written
// only if that signature verifies under the public key about to be stored,
// with the key touched, its holder checked, and the credential bound to
// the key.
func witnessEnroll() (bool, error) {
	f := witnessFlags
	if f.enroll == "" {
		return false, nil
	}
	if f.sign != "" || f.log != "" {
		return true, errors.New("--witness-enroll makes a key and --witness-sign uses one: run them separately")
	}
	if !plainName(f.name) {
		return true, errors.New("--witness-enroll needs --witness-name: the key holder's name, 1 to 120 printable characters")
	}
	if _, err := os.Lstat(f.enroll); err == nil {
		return true, fmt.Errorf("%s already exists; a witness key file is never overwritten", f.enroll)
	}
	userID, err := randomBytes(16)
	if err != nil {
		return true, err
	}
	createChallenge, err := randomBytes(32)
	if err != nil {
		return true, err
	}
	nonce, err := randomBytes(16)
	if err != nil {
		return true, err
	}
	probe := []byte(witnessEnrollTag + hex.EncodeToString(nonce))
	sum := sha256.Sum256(probe)

	fmt.Fprintf(ceremonyOut, "Enrolling a witness key for %q.\nYou will touch the security key twice: once to make the key, once to prove it signs.\n", f.name)
	body, err := runCeremony(ceremonyRequest{
		Kind:   "enroll",
		Title:  "Enroll a witness key",
		Lead:   "Your security key will make a new key that never leaves it. You will touch the key twice: once to make the new key, and once to prove it signs.",
		Button: "Enroll this security key",
		Summary: [][2]string{
			{"Witness", f.name},
			{"Made for", "Archytan Lite, on this machine (" + witnessRPID + ")"},
			{"Key file", f.enroll},
		},
		RPID: witnessRPID, Name: f.name, UserID: b64u(userID), CreateChallenge: b64u(createChallenge), Challenge: b64u(sum[:]),
	})
	if err != nil {
		return true, err
	}
	got, err := ceremonyAnswer(body, "credential_id", "cose_algorithm", "public_key", "transports", "attestation_object", "probe")
	if err != nil {
		return true, err
	}
	bad := func(err error) (bool, error) {
		return true, fmt.Errorf("the ceremony page's answer: %w; nothing was written", err)
	}

	var cose int
	if err := json.Unmarshal(got["cose_algorithm"], &cose); err != nil {
		return bad(errors.New("cose_algorithm is not a number"))
	}
	alg := map[int]string{-7: algWebAuthnES256, -8: algWebAuthnEdDSA}[cose]
	if alg == "" {
		return true, fmt.Errorf("the security key chose signature algorithm %d, which isn't ES256 (-7) or EdDSA (-8); nothing was written", cose)
	}
	der, err := b64urlField(got, "public_key")
	if err != nil {
		return bad(err)
	}
	pub, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		return bad(fmt.Errorf("public_key: %w", err))
	}
	if err := witnessKeySuits(pub, alg); err != nil {
		return bad(err)
	}
	credID, err := b64urlField(got, "credential_id")
	if err != nil {
		return bad(err)
	}
	var transports []string
	if err := json.Unmarshal(got["transports"], &transports); err != nil {
		return bad(errors.New("transports is not a list of strings"))
	}
	if transports == nil {
		transports = []string{}
	}
	attestation, err := b64urlField(got, "attestation_object")
	if err != nil {
		return bad(err)
	}
	probeFields, err := exactObject(got["probe"], []string{"authenticator_data", "client_data_json", "signature"})
	if err != nil {
		return bad(fmt.Errorf("probe: %w", err))
	}
	parts, err := assertionParts(probeFields)
	if err != nil {
		return bad(fmt.Errorf("probe: %w", err))
	}

	keySum := sha256.Sum256(der)
	doc := witnessKeyDoc{
		Format:            witnessKeyFormat,
		Name:              f.name,
		Algorithm:         alg,
		RPID:              witnessRPID,
		CredentialID:      b64u(credID),
		PublicKey:         string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})),
		KeyID:             hex.EncodeToString(keySum[:]),
		Transports:        transports,
		EnrolledAt:        ceremonyNow().UTC().Truncate(time.Second).Format(time.RFC3339),
		AttestationObject: b64u(attestation),
	}
	out, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return true, err
	}
	out = append(out, '\n')
	// Read the file back the way a verifier will, and prove the key signs
	// under exactly what is about to be stored.
	k, _, err := parseWitnessKey(out)
	if err != nil {
		return true, fmt.Errorf("the new witness key doesn't read back: %w; nothing was written", err)
	}
	proof, err := verifyAssertion(k, "webauthn.get", probe, parts[0], parts[1], parts[2])
	if err != nil {
		return true, fmt.Errorf("the new key's first signature did not verify, so it was not enrolled: %w", err)
	}
	file, err := os.OpenFile(f.enroll, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return true, fmt.Errorf("write the witness key file: %w", err)
	}
	if _, err := file.Write(out); err != nil {
		file.Close()
		return true, fmt.Errorf("write the witness key file: %w", err)
	}
	if err := file.Close(); err != nil {
		return true, fmt.Errorf("write the witness key file: %w", err)
	}
	fmt.Printf("witness key enrolled for %q\n", doc.Name)
	fmt.Printf("  algorithm: %s\n", doc.Algorithm)
	fmt.Printf("  key id: %s\n", doc.KeyID)
	fmt.Printf("  its first signature verified: the key was touched, its holder was checked, and the credential is bound to the key (use counter %d)\n", proof.counter)
	fmt.Printf("  written to %s\n", f.enroll)
	fmt.Println("Give that file to whoever checks your countersignatures. Nothing in it is secret: the private key never leaves the security key.")
	return true, nil
}

// witnessSign countersigns the tip of the log this run just verified.
func witnessSign(t verifiedTip) error {
	f := witnessFlags
	if f.sign == "" {
		return nil
	}
	if t.seq < 1 {
		return errors.New("the log is empty: there is nothing to countersign")
	}
	data, err := os.ReadFile(f.sign)
	if err != nil {
		return fmt.Errorf("read witness key: %w", err)
	}
	k, _, err := parseWitnessKey(data)
	if err != nil {
		return fmt.Errorf("witness key %s: %w", f.sign, err)
	}
	// The time goes into what is signed, and the check that a log was cut
	// short compares it with the time an export was read. A countersignature
	// is always made after the export it covers, so a clock that says
	// otherwise is wrong, and nothing is signed with it.
	clock := ceremonyNow().UTC().Truncate(time.Second)
	if read, err := time.Parse(time.RFC3339, t.readAt); err == nil && clock.Before(read) {
		return fmt.Errorf("this machine's clock reads %s, earlier than the export read the log (%s): set the clock, then countersign; nothing was signed",
			clock.Format(time.RFC3339), t.readAt)
	}
	now := clock.Format(time.RFC3339)
	stmt, err := json.Marshal(checkpointStatement{
		Format: checkpointFormat, OperatorURN: t.operatorURN, GatePublicKey: t.gateKey,
		Seq: t.seq, ChainHash: t.chainHash, CreatedAt: now,
	})
	if err != nil {
		return err
	}
	if _, err := parseCheckpointStatement(stmt); err != nil {
		return fmt.Errorf("the statement to countersign doesn't read back, so nothing was signed: %w", err)
	}
	message := append([]byte(checkpointTag), stmt...)
	sum := sha256.Sum256(message)

	summary := [][2]string{
		{"Gate", orDefault(t.operatorURN, "(no instance URN recorded)")},
		{"Gate key", t.gateKey},
		{"Receipts covered", "1 to " + strconv.FormatInt(t.seq, 10)},
		{"Chain hash at " + strconv.FormatInt(t.seq, 10), t.chainHash},
		{"Signed at", now},
		{"Witness", k.witness.name},
		{"Witness key", k.id},
	}
	fmt.Fprintln(ceremonyOut, "\nEvery check passed. About to countersign:")
	for _, row := range summary {
		fmt.Fprintf(ceremonyOut, "  %-22s %s\n", row[0]+":", row[1])
	}
	body, err := runCeremony(ceremonyRequest{
		Kind:    "sign",
		Title:   "Countersign this log's tip",
		Lead:    "This is what your security key is about to sign. Compare it with what the terminal printed, then press the button and follow your browser's prompts.",
		Button:  "Countersign with my security key",
		Summary: summary,
		RPID:    k.witness.rpID, Challenge: b64u(sum[:]), CredentialID: b64u(k.witness.credentialID), Transports: k.witness.transports,
	})
	if err != nil {
		return err
	}
	got, err := ceremonyAnswer(body, "authenticator_data", "client_data_json", "signature")
	if err != nil {
		return err
	}
	parts, err := assertionParts(got)
	if err != nil {
		return fmt.Errorf("the ceremony page's answer: %w; nothing was written", err)
	}
	rec := checkpointRecord{
		Seq: t.seq, ChainHash: t.chainHash, Statement: string(stmt), Algorithm: k.witness.alg, KeyID: k.id,
		Signature: base64.StdEncoding.EncodeToString(witnessEnvelope(parts[0], parts[1], parts[2])), CreatedAt: now,
	}
	// The same check anyone else will run on this line, before it is kept.
	_, proof, err := checkCheckpointProof(rec, map[string]checkpointKey{k.id: k}, map[string]bool{t.gateKey: true})
	if err != nil {
		return fmt.Errorf("the security key's answer does not verify, so nothing was written: %w", err)
	}
	if proof == nil {
		return errors.New("the security key's answer carries no proof of a touch, so nothing was written")
	}
	last, err := lastWitnessCounter(f.log, k.id)
	if err != nil {
		return err
	}
	if last != 0 && proof.counter <= last {
		return fmt.Errorf("the security key's use counter is %d, not above the %d of your last countersignature in %s, so nothing was written: the key may have been copied", proof.counter, last, f.log)
	}
	if err := appendWitnessLine(f.log, rec); err != nil {
		return err
	}
	fmt.Printf("countersigned: receipts 1 to %d, chain hash %s\n", t.seq, t.chainHash)
	fmt.Printf("  by %q with security key %s (%s, use counter %d)\n", k.witness.name, k.id, k.witness.alg, proof.counter)
	fmt.Printf("  the key was touched and its holder was checked; both facts are inside the signature\n")
	fmt.Printf("  appended to %s\n", f.log)
	fmt.Println("Keep that file off the gate host. Anyone can check it with --checkpoints and --witness-keys.")
	return nil
}

// lastWitnessCounter returns the highest use counter among the lines of
// the witness's file that key id signed, and 0 when there are none. The
// file was checked in full earlier in this run, so only the counters are
// read here.
func lastWitnessCounter(path, id string) (uint32, error) {
	if info, err := os.Stat(path); errors.Is(err, os.ErrNotExist) || (err == nil && info.Size() == 0) {
		return 0, nil
	}
	recs, err := readCheckpointsFile(path)
	if err != nil {
		return 0, err
	}
	var last uint32
	for _, r := range recs {
		if r.KeyID != id || !isWebAuthnAlg(r.Algorithm) {
			continue
		}
		envelope, err := base64.StdEncoding.DecodeString(r.Signature)
		if err != nil {
			return 0, fmt.Errorf("%s: a signature is not base64", path)
		}
		fields, err := exactObject(envelope, []string{"authenticator_data", "client_data_json", "signature"})
		if err != nil {
			return 0, fmt.Errorf("%s: %w", path, err)
		}
		authData, err := b64urlField(fields, "authenticator_data")
		if err != nil || len(authData) != authDataLen {
			return 0, fmt.Errorf("%s: a countersignature's authenticator data is malformed", path)
		}
		if c := binary.BigEndian.Uint32(authData[33:37]); c > last {
			last = c
		}
	}
	return last, nil
}

// appendWitnessLine adds rec to the witness's file as one line, in the form
// the gate logs its own checkpoints, so every tool that reads a gate log
// reads this file too. The line is read back before it is written.
func appendWitnessLine(path string, rec checkpointRecord) error {
	var buf bytes.Buffer
	slog.New(slog.NewTextHandler(&buf, nil)).Info(checkpointLogMessage,
		"seq", rec.Seq, "chain_hash", rec.ChainHash, "algorithm", rec.Algorithm,
		"key_id", rec.KeyID, "statement", rec.Statement, "signature", rec.Signature)
	back, err := parseCheckpointLogLine(strings.TrimRight(buf.String(), "\n"))
	if err != nil {
		return fmt.Errorf("the line to append doesn't read back, so nothing was written: %w", err)
	}
	if back.Seq != rec.Seq || back.ChainHash != rec.ChainHash || back.Algorithm != rec.Algorithm ||
		back.KeyID != rec.KeyID || back.Statement != rec.Statement || back.Signature != rec.Signature {
		return errors.New("the line to append reads back differently, so nothing was written")
	}
	line := buf.Bytes()
	// A file that doesn't end in a line break gets one first, so this line
	// never joins whatever came before it.
	if existing, err := os.ReadFile(path); err == nil && len(existing) > 0 && existing[len(existing)-1] != '\n' {
		line = append([]byte("\n"), line...)
	}
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o600)
	if err != nil {
		return fmt.Errorf("open the witness log: %w", err)
	}
	if _, err := file.Write(line); err != nil {
		file.Close()
		return fmt.Errorf("write the witness log: %w", err)
	}
	if err := file.Sync(); err != nil {
		file.Close()
		return fmt.Errorf("write the witness log: %w", err)
	}
	return file.Close()
}

// ceremonyPage is the one page a ceremony serves. It loads nothing from
// anywhere, shows what is about to be signed, and talks to the security
// key through the browser's WebAuthn API when the person presses the
// button.
const ceremonyPage = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Archytan Lite witness</title>
<style nonce="{{NONCE}}">
  body { font: 16px/1.5 system-ui, -apple-system, "Segoe UI", sans-serif; margin: 0; padding: 2rem 1rem; background: #0f1110; color: #e9e8e2; }
  main { max-width: 44rem; margin: 0 auto; }
  h1 { font-size: 1.4rem; margin: 0 0 .5rem; }
  p { margin: .5rem 0 1rem; color: #b9b8b0; }
  dl { display: grid; grid-template-columns: max-content minmax(0, 1fr); gap: .4rem 1rem; margin: 1.25rem 0; padding: 1rem; border: 1px solid #2c2f2c; border-radius: .5rem; background: #161917; }
  dt { color: #8f8e86; }
  dd { margin: 0; font-family: ui-monospace, Consolas, monospace; font-size: .9rem; overflow-wrap: anywhere; }
  button { font: inherit; font-weight: 600; padding: .7rem 1.3rem; min-height: 44px; border: 0; border-radius: 999px; background: #7fd8a0; color: #0b0d0c; cursor: pointer; }
  button[disabled] { opacity: .5; cursor: default; }
  #status { margin-top: 1.25rem; padding: .8rem 1rem; border-radius: .5rem; background: #161917; border: 1px solid #2c2f2c; min-height: 1.5rem; }
  #status.ok { border-color: #3f8f63; color: #9fe3b9; }
  #status.bad { border-color: #a5483a; color: #ff9c8c; }
  @media (max-width: 30rem) { dl { grid-template-columns: minmax(0, 1fr); } dd { margin-bottom: .5rem; } }
</style>
</head>
<body>
<main>
  <h1 id="title"></h1>
  <p id="lead"></p>
  <dl id="summary"></dl>
  <button id="start" type="button"></button>
  <div id="status" role="status" aria-live="polite"></div>
</main>
<script type="application/json" id="data">{{DATA}}</script>
<script nonce="{{NONCE}}">
(function () {
  'use strict';
  var data = JSON.parse(document.getElementById('data').textContent);
  var status = document.getElementById('status');
  var start = document.getElementById('start');
  document.getElementById('title').textContent = data.title;
  document.getElementById('lead').textContent = data.lead;
  start.textContent = data.button;
  var list = document.getElementById('summary');
  data.summary.forEach(function (row) {
    var dt = document.createElement('dt');
    var dd = document.createElement('dd');
    dt.textContent = row[0];
    dd.textContent = row[1];
    list.appendChild(dt);
    list.appendChild(dd);
  });

  function say(text, kind) {
    status.textContent = text;
    status.className = kind || '';
  }
  function b64u(buffer) {
    var bytes = new Uint8Array(buffer);
    var s = '';
    for (var i = 0; i < bytes.length; i++) s += String.fromCharCode(bytes[i]);
    return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  }
  function un64(text) {
    var s = text.replace(/-/g, '+').replace(/_/g, '/');
    while (s.length % 4) s += '=';
    var bin = atob(s);
    var out = new Uint8Array(bin.length);
    for (var i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  }
  function send(body) {
    return fetch('result', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) })
      .then(function (r) { if (!r.ok) throw new Error('The tool on this machine refused the answer (' + r.status + ').'); });
  }
  function assertion(id, transports) {
    var allow = { type: 'public-key', id: id };
    if (transports && transports.length) allow.transports = transports;
    return navigator.credentials.get({ publicKey: {
      rpId: data.rp_id,
      challenge: un64(data.challenge),
      allowCredentials: [allow],
      userVerification: 'required',
      timeout: data.timeout_ms
    } }).then(function (a) {
      return {
        authenticator_data: b64u(a.response.authenticatorData),
        client_data_json: b64u(a.response.clientDataJSON),
        signature: b64u(a.response.signature)
      };
    });
  }
  function enroll() {
    say('Step 1 of 2. Follow your browser: choose the security key, enter its PIN, and touch it.');
    return navigator.credentials.create({ publicKey: {
      rp: { id: data.rp_id, name: 'Archytan Lite witness' },
      user: { id: un64(data.user_id), name: data.name, displayName: data.name },
      challenge: un64(data.create_challenge),
      pubKeyCredParams: [{ type: 'public-key', alg: -7 }, { type: 'public-key', alg: -8 }],
      authenticatorSelection: { authenticatorAttachment: 'cross-platform', residentKey: 'discouraged', requireResidentKey: false, userVerification: 'required' },
      attestation: 'direct',
      timeout: data.timeout_ms
    } }).then(function (cred) {
      var r = cred.response;
      if (typeof r.getPublicKey !== 'function' || typeof r.getPublicKeyAlgorithm !== 'function') {
        throw new Error('This browser cannot hand over the new public key. Use a current Chrome, Edge or Firefox.');
      }
      var spki = r.getPublicKey();
      if (!spki) throw new Error('The security key made a kind of key this browser cannot export.');
      var out = {
        ok: true,
        credential_id: b64u(cred.rawId),
        cose_algorithm: r.getPublicKeyAlgorithm(),
        public_key: b64u(spki),
        transports: typeof r.getTransports === 'function' ? r.getTransports() : [],
        attestation_object: b64u(r.attestationObject)
      };
      say('Step 2 of 2. Touch the key once more, to prove the new key signs.');
      return assertion(cred.rawId, out.transports).then(function (probe) {
        out.probe = probe;
        return out;
      });
    });
  }
  function sign() {
    say('Follow your browser: enter the PIN of the security key and touch it.');
    return assertion(un64(data.credential_id), data.transports || []).then(function (a) {
      a.ok = true;
      return a;
    });
  }

  start.addEventListener('click', function () {
    start.disabled = true;
    var work;
    try {
      if (!window.PublicKeyCredential || !navigator.credentials) throw new Error('This browser has no support for security keys.');
      work = data.kind === 'enroll' ? enroll() : sign();
    } catch (e) {
      work = Promise.reject(e);
    }
    work.then(send).then(function () {
      say('Done. Go back to the terminal. You can close this tab.', 'ok');
    }).catch(function (e) {
      var why = (e && e.name ? e.name + ': ' : '') + (e && e.message ? e.message : String(e));
      say('It did not finish: ' + why + ' Nothing was written. Run the command again to retry.', 'bad');
      send({ ok: false, error: why }).catch(function () {});
    });
  });
})();
</script>
</body>
</html>
`
