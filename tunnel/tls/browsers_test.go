package tls

import (
	"bytes"
	"context"
	"encoding/hex"
	"io"
	"net"
	"os"
	"reflect"
	"sync"
	"testing"

	utls "github.com/refraction-networking/utls"

	"github.com/p4gefau1t/trojan-go/common"
	"github.com/p4gefau1t/trojan-go/config"
	"github.com/p4gefau1t/trojan-go/test/util"
	"github.com/p4gefau1t/trojan-go/tunnel/freedom"
	"github.com/p4gefau1t/trojan-go/tunnel/transport"
)

const (
	// Chrome/Edge 159 initial handshake (15 ciphers, 16 non-GREASE extensions, without pre_shared_key 0x0029).
	expectedChrome159FirstJA4    = "t13d1516h2_8daaf6152771_806a8c22fdea"
	expectedChrome159FirstJA4Raw = "t13d1516h2_002f,0035,009c,009d,1301,1302,1303,c013,c014,c02b,c02c,c02f,c030,cca8,cca9_0005,000a,000b,000d,0012,0017,001b,0023,002b,002d,0033,44cd,fe0d,ff01_0904,0905,0906,0403,0804,0401,0503,0805,0501,0806,0601"

	// Firefox 162.0 initial handshake (15 ciphers, 17 non-GREASE extensions, without pre_shared_key 0x0029).
	expectedFirefox162JA3     = "771,4865-4867-4866-49195-49199-52393-52392-49196-49200-49171-49172-156-157-47-53,0-23-65281-10-11-35-16-5-34-18-51-43-13-45-28-27-65037,4588-29-23-24-25,0"
	expectedFirefox162JA3Hash = "9d42e90b0225e779f03141ddcd699df2"
	expectedFirefox162JA4     = "t13d1517h2_8daaf6152771_3cbfd9057e0d"
	expectedFirefox162JA4Raw  = "t13d1517h2_002f,0035,009c,009d,1301,1302,1303,c013,c014,c02b,c02c,c02f,c030,cca8,cca9_0005,000a,000b,000d,0012,0017,001b,001c,0022,0023,002b,002d,0033,fe0d,ff01_0403,0503,0603,0804,0805,0806,0401,0501,0601,0203,0201"
)

func assertChrome159ClientHello(t *testing.T, ch *parsedClientHello, expectedSNI string) {
	t.Helper()

	if ch.clientVersion != utls.VersionTLS12 {
		t.Fatalf("client_version = 0x%04x, want 0x0303 (771)", ch.clientVersion)
	}
	if len(ch.random) != 32 || len(ch.sessionID) != 32 {
		t.Fatalf("unexpected random/sessionID lengths: %d / %d", len(ch.random), len(ch.sessionID))
	}
	if !bytes.Equal(ch.compressionMethods, []byte{0x00}) {
		t.Fatalf("compression_methods = %x, want [00]", ch.compressionMethods)
	}

	// 16 cipher suites = 1 leading GREASE + 15 real ciphers in exact Chromium 159 order.
	wantCiphers := []uint16{
		0x1301, 0x1302, 0x1303,
		0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8,
		0xc013, 0xc014, 0x009c, 0x009d, 0x002f, 0x0035,
	}
	if len(ch.cipherSuites) != 16 || !isGREASE(ch.cipherSuites[0]) {
		t.Fatalf("cipher_suites = %x, want 16 entries starting with GREASE", ch.cipherSuites)
	}
	if !reflect.DeepEqual(ch.cipherSuites[1:], wantCiphers) {
		t.Fatalf("cipher_suites[1:] = %x, want %x", ch.cipherSuites[1:], wantCiphers)
	}

	// 18 extensions = leading GREASE (empty) + 16 shuffled real + trailing GREASE ({0x00}).
	if len(ch.extensions) != 18 {
		t.Fatalf("extensions len = %d, want 18", len(ch.extensions))
	}
	firstExt := ch.extensions[0]
	lastExt := ch.extensions[len(ch.extensions)-1]
	if !isGREASE(firstExt.id) || len(firstExt.data) != 0 {
		t.Fatalf("first extension = (0x%04x, len=%d), want GREASE with empty body", firstExt.id, len(firstExt.data))
	}
	if !isGREASE(lastExt.id) || !bytes.Equal(lastExt.data, []byte{0x00}) {
		t.Fatalf("last extension = (0x%04x, data=%x), want GREASE with [00]", lastExt.id, lastExt.data)
	}
	if firstExt.id == lastExt.id {
		t.Fatalf("leading and trailing GREASE extensions must be distinct, both 0x%04x", firstExt.id)
	}

	wantExtSet := map[uint16]bool{
		0x0000: true, 0x0017: true, 0xff01: true, 0x000a: true,
		0x000b: true, 0x0023: true, 0x0010: true, 0x0005: true,
		0x000d: true, 0x0012: true, 0x0033: true, 0x002d: true,
		0x002b: true, 0x001b: true, 0x44cd: true, 0xfe0d: true,
	}
	gotExtSet := make(map[uint16]bool, 16)
	for _, e := range ch.extensions[1 : len(ch.extensions)-1] {
		if isGREASE(e.id) {
			t.Fatalf("unexpected GREASE extension 0x%04x in middle", e.id)
		}
		if e.id == 0x0029 {
			t.Fatalf("unexpected pre_shared_key (0x0029) on initial handshake")
		}
		gotExtSet[e.id] = true
	}
	if !reflect.DeepEqual(gotExtSet, wantExtSet) {
		t.Fatalf("extension set mismatch:\ngot:  %v\nwant: %v", gotExtSet, wantExtSet)
	}

	if ch.sni != expectedSNI {
		t.Fatalf("SNI = %q, want %q", ch.sni, expectedSNI)
	}
	wantCurves := []uint16{uint16(utls.X25519MLKEM768), uint16(utls.X25519), uint16(utls.CurveP256), uint16(utls.CurveP384)}
	if len(ch.curves) != 5 || !isGREASE(ch.curves[0]) || !reflect.DeepEqual(ch.curves[1:], wantCurves) {
		t.Fatalf("supported_groups = %x, want [GREASE, %x]", ch.curves, wantCurves)
	}
	if !bytes.Equal(ch.points, []byte{0x00}) {
		t.Fatalf("ec_point_formats = %x, want [00]", ch.points)
	}
	if !reflect.DeepEqual(ch.alpn, []string{"h2", "http/1.1"}) {
		t.Fatalf("ALPN = %v, want [h2 http/1.1]", ch.alpn)
	}

	// SignatureAlgorithms: 1 random GREASE + ML-DSA (0x0904, 0x0905, 0x0906) + 8 classical algorithms.
	wantSigAlgs := []uint16{
		0x0904, 0x0905, 0x0906,
		0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601,
	}
	if len(ch.sigAlgs) != 12 || !isGREASE(ch.sigAlgs[0]) || !reflect.DeepEqual(ch.sigAlgs[1:], wantSigAlgs) {
		t.Fatalf("signature_algorithms = %x, want [GREASE, %x]", ch.sigAlgs, wantSigAlgs)
	}

	// KeyShare: GREASE({0}), X25519MLKEM768(1216B), X25519(32B).
	if len(ch.keyShares) != 3 {
		t.Fatalf("key_shares len = %d, want 3", len(ch.keyShares))
	}
	if ch.keyShares[0].group != ch.curves[0] || !bytes.Equal(ch.keyShares[0].data, []byte{0x00}) {
		t.Fatalf("key_shares[0] = (0x%04x, %x), want GREASE 0x%04x with [00]", ch.keyShares[0].group, ch.keyShares[0].data, ch.curves[0])
	}
	if ch.keyShares[1].group != uint16(utls.X25519MLKEM768) || len(ch.keyShares[1].data) != 1216 {
		t.Fatalf("key_shares[1] = (0x%04x, len=%d), want X25519MLKEM768 (1216)", ch.keyShares[1].group, len(ch.keyShares[1].data))
	}
	if ch.keyShares[2].group != uint16(utls.X25519) || len(ch.keyShares[2].data) != 32 {
		t.Fatalf("key_shares[2] = (0x%04x, len=%d), want X25519 (32)", ch.keyShares[2].group, len(ch.keyShares[2].data))
	}

	if !bytes.Equal(ch.pskModes, []byte{utls.PskModeDHE}) {
		t.Fatalf("psk_key_exchange_modes = %x, want [01]", ch.pskModes)
	}
	if len(ch.supportedVersions) != 3 || !isGREASE(ch.supportedVersions[0]) ||
		ch.supportedVersions[1] != utls.VersionTLS13 || ch.supportedVersions[2] != utls.VersionTLS12 {
		t.Fatalf("supported_versions = %x, want [GREASE, 0304, 0303]", ch.supportedVersions)
	}
	if !reflect.DeepEqual(ch.certCompression, []uint16{uint16(utls.CertCompressionBrotli)}) {
		t.Fatalf("compress_certificate = %x, want [0002]", ch.certCompression)
	}
	if !reflect.DeepEqual(ch.alpsNewProtocols, []string{"h2"}) {
		t.Fatalf("application_settings_new (0x44cd) = %v, want [h2]", ch.alpsNewProtocols)
	}
	if ch.echKdfID != 0x0001 || ch.echAeadID != 0x0001 {
		t.Fatalf("ECH HPKE suite = (kdf=0x%04x, aead=0x%04x), want (0x0001, 0x0001)", ch.echKdfID, ch.echAeadID)
	}
	switch ch.echPayloadLen {
	case 144, 176, 208, 240:
	default:
		t.Fatalf("ECH payload_len = %d, want one of {144, 176, 208, 240}", ch.echPayloadLen)
	}

	ja4, ja4Raw := ch.ja4()
	if ja4Raw != expectedChrome159FirstJA4Raw {
		t.Fatalf("Chrome 159 JA4_r mismatch:\ngot:  %s\nwant: %s", ja4Raw, expectedChrome159FirstJA4Raw)
	}
	if ja4 != expectedChrome159FirstJA4 {
		t.Fatalf("Chrome 159 JA4 = %s, want %s", ja4, expectedChrome159FirstJA4)
	}
}

func assertFirefox162ClientHello(t *testing.T, ch *parsedClientHello, expectedSNI string) {
	t.Helper()

	if ch.clientVersion != utls.VersionTLS12 {
		t.Fatalf("client_version = 0x%04x, want 0x0303 (771)", ch.clientVersion)
	}
	if len(ch.random) != 32 || len(ch.sessionID) != 32 {
		t.Fatalf("unexpected random/sessionID lengths: %d / %d", len(ch.random), len(ch.sessionID))
	}
	if !bytes.Equal(ch.compressionMethods, []byte{0x00}) {
		t.Fatalf("compression_methods = %x, want [00]", ch.compressionMethods)
	}

	// 15 cipher suites, no GREASE, exact Firefox 162 order.
	wantCiphers := []uint16{
		0x1301, 0x1303, 0x1302,
		0xc02b, 0xc02f, 0xcca9, 0xcca8, 0xc02c, 0xc030,
		0xc013, 0xc014, 0x009c, 0x009d, 0x002f, 0x0035,
	}
	if !reflect.DeepEqual(ch.cipherSuites, wantCiphers) {
		t.Fatalf("cipher_suites = %x, want %x", ch.cipherSuites, wantCiphers)
	}

	// 17 extensions, no GREASE, strict fixed order.
	wantExtOrder := []uint16{
		0x0000, 0x0017, 0xff01, 0x000a, 0x000b, 0x0023, 0x0010, 0x0005,
		0x0022, 0x0012, 0x0033, 0x002b, 0x000d, 0x002d, 0x001c, 0x001b, 0xfe0d,
	}
	if len(ch.extensions) != len(wantExtOrder) {
		t.Fatalf("extensions len = %d, want %d", len(ch.extensions), len(wantExtOrder))
	}
	gotExtOrder := make([]uint16, len(ch.extensions))
	for i, e := range ch.extensions {
		gotExtOrder[i] = e.id
	}
	if !reflect.DeepEqual(gotExtOrder, wantExtOrder) {
		t.Fatalf("extension order = %x, want %x", gotExtOrder, wantExtOrder)
	}

	if ch.sni != expectedSNI {
		t.Fatalf("SNI = %q, want %q", ch.sni, expectedSNI)
	}
	wantCurves := []uint16{uint16(utls.X25519MLKEM768), uint16(utls.X25519), uint16(utls.CurveP256), uint16(utls.CurveP384), uint16(utls.CurveP521)}
	if !reflect.DeepEqual(ch.curves, wantCurves) {
		t.Fatalf("supported_groups = %x, want %x", ch.curves, wantCurves)
	}
	if !bytes.Equal(ch.points, []byte{0x00}) {
		t.Fatalf("ec_point_formats = %x, want [00]", ch.points)
	}
	if !reflect.DeepEqual(ch.alpn, []string{"h2", "http/1.1"}) {
		t.Fatalf("ALPN = %v, want [h2 http/1.1]", ch.alpn)
	}
	wantDelegated := []uint16{0x0403, 0x0503, 0x0603, 0x0203}
	if !reflect.DeepEqual(ch.delegatedCredSigAlgs, wantDelegated) {
		t.Fatalf("delegated_credentials = %x, want %x", ch.delegatedCredSigAlgs, wantDelegated)
	}

	// KeyShare: X25519MLKEM768(1216B), X25519(32B), P256(65B).
	if len(ch.keyShares) != 3 {
		t.Fatalf("key_shares len = %d, want 3", len(ch.keyShares))
	}
	if ch.keyShares[0].group != uint16(utls.X25519MLKEM768) || len(ch.keyShares[0].data) != 1216 {
		t.Fatalf("key_shares[0] = (0x%04x, len=%d), want X25519MLKEM768 (1216)", ch.keyShares[0].group, len(ch.keyShares[0].data))
	}
	if ch.keyShares[1].group != uint16(utls.X25519) || len(ch.keyShares[1].data) != 32 {
		t.Fatalf("key_shares[1] = (0x%04x, len=%d), want X25519 (32)", ch.keyShares[1].group, len(ch.keyShares[1].data))
	}
	if ch.keyShares[2].group != uint16(utls.CurveP256) || len(ch.keyShares[2].data) != 65 {
		t.Fatalf("key_shares[2] = (0x%04x, len=%d), want P256 (65)", ch.keyShares[2].group, len(ch.keyShares[2].data))
	}

	if !reflect.DeepEqual(ch.supportedVersions, []uint16{utls.VersionTLS13, utls.VersionTLS12}) {
		t.Fatalf("supported_versions = %x, want [0304 0303]", ch.supportedVersions)
	}
	wantSigAlgs := []uint16{0x0403, 0x0503, 0x0603, 0x0804, 0x0805, 0x0806, 0x0401, 0x0501, 0x0601, 0x0203, 0x0201}
	if !reflect.DeepEqual(ch.sigAlgs, wantSigAlgs) {
		t.Fatalf("signature_algorithms = %x, want %x", ch.sigAlgs, wantSigAlgs)
	}
	if !bytes.Equal(ch.pskModes, []byte{utls.PskModeDHE}) {
		t.Fatalf("psk_key_exchange_modes = %x, want [01]", ch.pskModes)
	}
	if ch.recordSizeLimit != 0x4001 {
		t.Fatalf("record_size_limit = 0x%04x, want 0x4001", ch.recordSizeLimit)
	}
	wantComp := []uint16{uint16(utls.CertCompressionZlib), uint16(utls.CertCompressionBrotli), uint16(utls.CertCompressionZstd)}
	if !reflect.DeepEqual(ch.certCompression, wantComp) {
		t.Fatalf("compress_certificate = %x, want %x", ch.certCompression, wantComp)
	}
	if ch.echKdfID != 0x0001 || ch.echAeadID != 0x0001 {
		t.Fatalf("ECH HPKE suite = (kdf=0x%04x, aead=0x%04x), want (0x0001, 0x0001)", ch.echKdfID, ch.echAeadID)
	}
	if ch.echPayloadLen != 240 && ch.echPayloadLen != 400 {
		t.Fatalf("ECH payload_len = %d, want 240 or 400", ch.echPayloadLen)
	}

	ja3Str, ja3Hash := ch.ja3()
	if ja3Str != expectedFirefox162JA3 {
		t.Fatalf("Firefox 162 JA3 mismatch:\ngot:  %s\nwant: %s", ja3Str, expectedFirefox162JA3)
	}
	if ja3Hash != expectedFirefox162JA3Hash {
		t.Fatalf("Firefox 162 JA3 hash = %s, want %s", ja3Hash, expectedFirefox162JA3Hash)
	}

	ja4, ja4Raw := ch.ja4()
	if ja4Raw != expectedFirefox162JA4Raw {
		t.Fatalf("Firefox 162 JA4_r mismatch:\ngot:  %s\nwant: %s", ja4Raw, expectedFirefox162JA4Raw)
	}
	if ja4 != expectedFirefox162JA4 {
		t.Fatalf("Firefox 162 JA4 = %s, want %s", ja4, expectedFirefox162JA4)
	}
}

func TestChrome159ClientHelloFingerprint(t *testing.T) {
	ctx := config.WithConfig(context.Background(), Name, &Config{
		TLS: TLSConfig{
			Verify:      false,
			SNI:         "example.com",
			Fingerprint: "chrome",
		},
	})
	seenSigGREASE := make(map[uint16]bool)
	seenJA3 := make(map[string]bool)
	for i := 0; i < 12; i++ {
		ch := captureClientHello(t, ctx)
		assertChrome159ClientHello(t, ch, "example.com")
		seenSigGREASE[ch.sigAlgs[0]] = true
		ja3Str, _ := ch.ja3()
		seenJA3[ja3Str] = true
	}
	if len(seenSigGREASE) < 2 {
		t.Fatalf("expected randomized GREASE in Chrome signature_algorithms across 12 dials, got only %v", seenSigGREASE)
	}
	if len(seenJA3) < 2 {
		t.Fatalf("expected shuffled Chrome extension order across 12 dials, got only 1 order")
	}
}

func TestFirefox162ClientHelloFingerprint(t *testing.T) {
	ctx := config.WithConfig(context.Background(), Name, &Config{
		TLS: TLSConfig{
			Verify:      false,
			SNI:         "example.com",
			Fingerprint: "firefox",
		},
	})
	ch := captureClientHello(t, ctx)
	assertFirefox162ClientHello(t, ch, "example.com")
}

func TestChromeAndFirefoxConcurrentDialNoSharedMutation(t *testing.T) {
	presets := []struct {
		name     string
		assertFn func(t *testing.T, ch *parsedClientHello, sni string)
		mlkemIdx int
	}{
		{name: "chrome", assertFn: assertChrome159ClientHello, mlkemIdx: 1},
		{name: "firefox", assertFn: assertFirefox162ClientHello, mlkemIdx: 0},
	}

	for _, preset := range presets {
		t.Run(preset.name, func(t *testing.T) {
			const workers = 16
			captured := make([]*parsedClientHello, workers)
			var (
				mu   sync.Mutex
				idx  int
				done sync.WaitGroup
			)
			done.Add(workers)

			underlay := &pipeUnderlayClient{
				captureFn: func(b []byte) {
					ch := parseRawClientHello(t, b)
					mu.Lock()
					captured[idx] = ch
					idx++
					mu.Unlock()
					done.Done()
				},
			}
			ctx := config.WithConfig(context.Background(), Name, &Config{
				TLS: TLSConfig{
					Verify:      false,
					SNI:         "example.com",
					Fingerprint: preset.name,
				},
			})
			c, err := NewClient(ctx, underlay)
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()

			var dialWG sync.WaitGroup
			dialWG.Add(workers)
			for i := 0; i < workers; i++ {
				go func() {
					defer dialWG.Done()
					_, _ = c.DialConn(nil, nil)
				}()
			}
			dialWG.Wait()
			done.Wait()

			seenKeyShares := make(map[string]struct{}, workers)
			for i, ch := range captured {
				if ch == nil {
					t.Fatalf("worker %d did not capture ClientHello", i)
				}
				preset.assertFn(t, ch, "example.com")
				ksHex := hex.EncodeToString(ch.keyShares[preset.mlkemIdx].data)
				if _, dup := seenKeyShares[ksHex]; dup {
					t.Fatalf("duplicate X25519MLKEM768 key share across concurrent %s connections", preset.name)
				}
				seenKeyShares[ksHex] = struct{}{}
			}
		})
	}
}

func TestChromeAndFirefoxServerHandshakeAndALPN(t *testing.T) {
	cases := []struct {
		name        string
		fingerprint string
		certFile    string
		keyFile     string
		certData    []byte
		keyData     []byte
		serverALPN  []string
		wantALPN    string
	}{
		{"chrome rsa2048 default http/1.1", "chrome", "server-rsa2048.crt", "server-rsa2048.key", rsa2048Cert, rsa2048Key, []string{"http/1.1"}, "http/1.1"},
		{"chrome ecc default http/1.1", "chrome", "server-ecc.crt", "server-ecc.key", eccCert, eccKey, []string{"http/1.1"}, "http/1.1"},
		{"firefox rsa2048 default http/1.1", "firefox", "server-rsa2048.crt", "server-rsa2048.key", rsa2048Cert, rsa2048Key, []string{"http/1.1"}, "http/1.1"},
		{"firefox ecc default http/1.1", "firefox", "server-ecc.crt", "server-ecc.key", eccCert, eccKey, []string{"http/1.1"}, "http/1.1"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			common.Must(os.WriteFile(tc.certFile, tc.certData, 0o600))
			common.Must(os.WriteFile(tc.keyFile, tc.keyData, 0o600))

			serverCfg := &Config{
				TLS: TLSConfig{
					VerifyHostName: true,
					CertCheckRate:  1,
					KeyPath:        tc.keyFile,
					CertPath:       tc.certFile,
					ALPN:           tc.serverALPN,
				},
			}
			clientCfg := &Config{
				TLS: TLSConfig{
					Verify:      true,
					CertPath:    tc.certFile,
					SNI:         "localhost",
					Fingerprint: tc.fingerprint,
				},
			}
			sctx := config.WithConfig(context.Background(), Name, serverCfg)
			cctx := config.WithConfig(context.Background(), Name, clientCfg)

			port := common.PickPort("tcp", "127.0.0.1")
			transportConfig := &transport.Config{
				LocalHost:  "127.0.0.1",
				LocalPort:  port,
				RemoteHost: "127.0.0.1",
				RemotePort: port,
			}
			ctx := config.WithConfig(context.Background(), transport.Name, transportConfig)
			ctx = config.WithConfig(ctx, freedom.Name, &freedom.Config{})
			tcpClient, err := transport.NewClient(ctx, nil)
			common.Must(err)
			tcpServer, err := transport.NewServer(ctx, nil)
			common.Must(err)

			s, err := NewServer(sctx, tcpServer)
			common.Must(err)
			defer s.Close()
			c, err := NewClient(cctx, tcpClient)
			common.Must(err)
			defer c.Close()

			var (
				conn2     net.Conn
				acceptErr error
				wg        sync.WaitGroup
			)
			wg.Add(1)
			go func() {
				defer wg.Done()
				conn2, acceptErr = s.AcceptConn(nil)
			}()

			conn1, err := c.DialConn(nil, nil)
			if err != nil {
				t.Fatalf("DialConn failed: %v", err)
			}
			defer conn1.Close()

			uconn, ok := conn1.(*transport.Conn).Conn.(*utls.UConn)
			if !ok {
				t.Fatalf("expected *utls.UConn, got %T", conn1.(*transport.Conn).Conn)
			}
			state := uconn.ConnectionState()
			if state.Version != utls.VersionTLS13 {
				t.Fatalf("negotiated TLS version = 0x%04x, want TLS 1.3 (0x0304)", state.Version)
			}
			if state.NegotiatedProtocol != tc.wantALPN {
				t.Fatalf("negotiated ALPN = %q, want %q", state.NegotiatedProtocol, tc.wantALPN)
			}

			common.Must2(conn1.Write([]byte("12345678\r\n")))
			wg.Wait()
			if acceptErr != nil {
				t.Fatalf("AcceptConn failed: %v", acceptErr)
			}
			defer conn2.Close()

			buf := [10]byte{}
			if _, err := io.ReadFull(conn2, buf[:]); err != nil {
				t.Fatalf("ReadFull failed: %v", err)
			}
			if !util.CheckConn(conn1, conn2) {
				t.Fatal("bidirectional data transfer failed")
			}
		})
	}
}
