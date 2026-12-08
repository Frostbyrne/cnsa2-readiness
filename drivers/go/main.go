// Conformance driver for the Go standard library (crypto/mlkem, crypto/mlkem/mlkemtest).
// Stdlib only. Reads JSON Lines test cases on stdin, writes one JSON line per case on stdout.
// It never compares against expected values; the harness does that.
package main

import (
	"bufio"
	"crypto/mlkem"
	"crypto/mlkem/mlkemtest"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"runtime"
)

type out map[string]any

func unsup(id any, why string) out { return out{"id": id, "status": "unsupported", "detail": why} }
func fail(id any, err error) out   { return out{"id": id, "status": "error", "detail": err.Error()} }

func hexField(c map[string]any, k string) ([]byte, error) {
	s, ok := c[k].(string)
	if !ok {
		return nil, fmt.Errorf("missing field %q", k)
	}
	return hex.DecodeString(s)
}

const (
	noMLDSA  = "Go stdlib has no public ML-DSA API (only crypto/internal/fips140/mldsa)"
	noKEM512 = "crypto/mlkem supports only ML-KEM-768 and ML-KEM-1024"
	noExpDK  = "API accepts only 64-byte seed-form decapsulation keys"
)

func handle(c map[string]any) (res out) {
	id := c["id"]
	defer func() {
		if r := recover(); r != nil {
			res = out{"id": id, "status": "error", "detail": fmt.Sprintf("panic: %v", r)}
		}
	}()
	op, _ := c["op"].(string)
	param, _ := c["param"].(string)
	switch op {
	case "mldsa.keygen", "mldsa.sign", "mldsa.verify":
		return unsup(id, noMLDSA)
	case "lms.verify":
		return unsup(id, "Go stdlib has no LMS/HSS implementation")
	}
	if param != "ML-KEM-768" && param != "ML-KEM-1024" {
		if param == "ML-KEM-512" {
			return unsup(id, noKEM512)
		}
		return unsup(id, "unknown param "+param)
	}
	is1024 := param == "ML-KEM-1024"
	switch op {
	case "mlkem.keygen":
		d, err := hexField(c, "d")
		if err != nil {
			return fail(id, err)
		}
		z, err := hexField(c, "z")
		if err != nil {
			return fail(id, err)
		}
		seed := append(append([]byte{}, d...), z...)
		var ek, dkSeed []byte
		if is1024 {
			dk, err := mlkem.NewDecapsulationKey1024(seed)
			if err != nil {
				return fail(id, err)
			}
			ek, dkSeed = dk.EncapsulationKey().Bytes(), dk.Bytes()
		} else {
			dk, err := mlkem.NewDecapsulationKey768(seed)
			if err != nil {
				return fail(id, err)
			}
			ek, dkSeed = dk.EncapsulationKey().Bytes(), dk.Bytes()
		}
		return out{"id": id, "status": "ok", "ek": hex.EncodeToString(ek), "dk_seed": hex.EncodeToString(dkSeed)}
	case "mlkem.encap":
		ekb, err := hexField(c, "ek")
		if err != nil {
			return fail(id, err)
		}
		m, err := hexField(c, "m")
		if err != nil {
			return fail(id, err)
		}
		var k, ct []byte
		if is1024 {
			ek, err := mlkem.NewEncapsulationKey1024(ekb)
			if err != nil {
				return fail(id, err)
			}
			k, ct, err = mlkemtest.Encapsulate1024(ek, m)
			if err != nil {
				return fail(id, err)
			}
		} else {
			ek, err := mlkem.NewEncapsulationKey768(ekb)
			if err != nil {
				return fail(id, err)
			}
			k, ct, err = mlkemtest.Encapsulate768(ek, m)
			if err != nil {
				return fail(id, err)
			}
		}
		return out{"id": id, "status": "ok", "c": hex.EncodeToString(ct), "k": hex.EncodeToString(k)}
	case "mlkem.ekcheck":
		ekb, err := hexField(c, "ek")
		if err != nil {
			return fail(id, err)
		}
		if is1024 {
			_, err = mlkem.NewEncapsulationKey1024(ekb)
		} else {
			_, err = mlkem.NewEncapsulationKey768(ekb)
		}
		return out{"id": id, "status": "ok", "accepted": err == nil}
	case "mlkem.decap", "mlkem.dkcheck":
		return unsup(id, noExpDK)
	}
	return unsup(id, "unknown op "+op)
}

func main() {
	w := bufio.NewWriter(os.Stdout)
	defer w.Flush()
	enc := json.NewEncoder(w)
	enc.Encode(out{"id": "__meta__", "library": "go-stdlib", "version": runtime.Version()})
	sc := bufio.NewScanner(os.Stdin)
	sc.Buffer(make([]byte, 1<<20), 64<<20)
	for sc.Scan() {
		line := sc.Bytes()
		if len(line) == 0 {
			continue
		}
		var c map[string]any
		if err := json.Unmarshal(line, &c); err != nil {
			enc.Encode(out{"id": nil, "status": "error", "detail": "bad json: " + err.Error()})
			continue
		}
		enc.Encode(handle(c))
	}
}
