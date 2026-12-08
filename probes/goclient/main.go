// Minimal Go crypto/tls client: connects with exactly one key-exchange group and reports the negotiated group.
package main

import (
	"crypto/tls"
	"fmt"
	"os"
	"runtime"
)

func main() {
	groups := map[string]tls.CurveID{"SecP384r1MLKEM1024": tls.SecP384r1MLKEM1024, "X25519MLKEM768": tls.X25519MLKEM768, "MLKEM1024": tls.CurveID(0x0202)}
	g, ok := groups[os.Args[2]]
	if !ok {
		fmt.Println("unknown group"); os.Exit(2)
	}
	cfg := &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{g}}
	c, err := tls.Dial("tcp", os.Args[1], cfg)
	if err != nil {
		fmt.Println(runtime.Version(), "handshake error:", err); os.Exit(1)
	}
	defer c.Close()
	st := c.ConnectionState()
	fmt.Printf("%s group=%s\n", runtime.Version(), st.CurveID)
}
