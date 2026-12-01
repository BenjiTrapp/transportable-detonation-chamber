// The harmless test program of the Phase 2 smoke test (scripts/smoke-phase2.py).
//
// It is built at run time (GOOS=windows, the VM's GOARCH) and submitted in the isolated mode instead of a sample.
// It only talks to the network and prints what happened: a few DNS lookups, an HTTP GET, an HTTPS GET and a small
// HTTPS POST with Go's default certificate verification (on Windows the system root store, so the session CA has to
// make it succeed), one direct TCP connect to a hard-coded TEST-NET-3 address with no DNS (Review Focus 1), and three
// periodic GETs five seconds apart. Then it exits 0. It writes no file, starts no process and changes nothing on
// the machine; every line it prints starts with "PROBE ".
package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"time"
)

const (
	normalName   = "updates.smoke-probe.example"
	beaconName   = "beacon.smoke-probe.example"
	hardcodedIP  = "203.0.113.7:443" // TEST-NET-3 (RFC 5737): routable nowhere, never looked up
	stepTimeout  = 10 * time.Second
	beats        = 3
	beatInterval = 5 * time.Second
)

func say(format string, args ...interface{}) {
	fmt.Fprintf(os.Stdout, "PROBE "+format+"\n", args...)
}

func randomName() string {
	b := make([]byte, 8)
	if _, err := rand.Read(b); err != nil {
		return "k0000000000000000.example"
	}
	return "k" + hex.EncodeToString(b) + ".example"
}

func lookup(name string) {
	ctx, cancel := context.WithTimeout(context.Background(), stepTimeout)
	defer cancel()
	start := time.Now()
	addrs, err := net.DefaultResolver.LookupHost(ctx, name)
	if err != nil {
		say("dns name=%s ok=false ms=%d err=%q", name, time.Since(start).Milliseconds(), err.Error())
		return
	}
	say("dns name=%s ok=true ms=%d addrs=%s", name, time.Since(start).Milliseconds(), strings.Join(addrs, ","))
}

func client() *http.Client {
	transport := &http.Transport{
		Proxy:               nil, // never a proxy: the fake internet answers directly
		DialContext:         (&net.Dialer{Timeout: stepTimeout}).DialContext,
		TLSHandshakeTimeout: stepTimeout,
		DisableKeepAlives:   true,
	}
	return &http.Client{Transport: transport, Timeout: stepTimeout}
}

func request(what, method, url, body string) {
	var reader io.Reader
	if body != "" {
		reader = strings.NewReader(body)
	}
	req, err := http.NewRequest(method, url, reader)
	if err != nil {
		say("%s url=%s ok=false err=%q", what, url, err.Error())
		return
	}
	req.Header.Set("User-Agent", "tdc-smoke-probe/1")
	if body != "" {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	start := time.Now()
	resp, err := client().Do(req)
	if err != nil {
		say("%s url=%s ok=false ms=%d err=%q", what, url, time.Since(start).Milliseconds(), err.Error())
		return
	}
	n, _ := io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))
	resp.Body.Close()
	verified := resp.TLS != nil && len(resp.TLS.VerifiedChains) > 0
	say("%s url=%s ok=true ms=%d status=%d bytes=%d tls=%t verified=%t", what, url,
		time.Since(start).Milliseconds(), resp.StatusCode, n, resp.TLS != nil, verified)
}

func directConnect() {
	start := time.Now()
	conn, err := net.DialTimeout("tcp", hardcodedIP, 5*time.Second)
	if err != nil {
		say("direct addr=%s ok=false ms=%d err=%q", hardcodedIP, time.Since(start).Milliseconds(), err.Error())
		return
	}
	conn.Close()
	say("direct addr=%s ok=true ms=%d", hardcodedIP, time.Since(start).Milliseconds())
}

func main() {
	say("start pid=%d", os.Getpid())
	random := randomName()
	lookup(normalName)
	lookup(random)
	lookup(beaconName)
	request("http_get", "GET", "http://"+normalName+"/smoke?x=1", "")
	request("https_get", "GET", "https://"+normalName+"/tls-get?x=2", "")
	request("https_post", "POST", "https://"+normalName+"/tls-post", "probe=tdc-smoke&n=1")
	request("http_get_random", "GET", "http://"+random+"/smoke?x=3", "")
	directConnect()
	for i := 1; i <= beats; i++ {
		request("beat", "GET", fmt.Sprintf("http://%s/beat?n=%d", beaconName, i), "")
		if i < beats {
			time.Sleep(beatInterval)
		}
	}
	say("done")
	os.Exit(0)
}
