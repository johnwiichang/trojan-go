package tls

import (
	"bytes"
	"context"
	"crypto/md5"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"

	utls "github.com/refraction-networking/utls"

	"github.com/p4gefau1t/trojan-go/common"
	"github.com/p4gefau1t/trojan-go/config"
	"github.com/p4gefau1t/trojan-go/test/util"
	"github.com/p4gefau1t/trojan-go/tunnel"
	"github.com/p4gefau1t/trojan-go/tunnel/freedom"
	"github.com/p4gefau1t/trojan-go/tunnel/transport"
)

const (
	expectedIOS27JA3     = "771,4866-4867-4865-49196-49195-52393-49200-49199-52392-49162-49161-49172-49171-157-156-53-47-49160-49170-10,0-23-65281-10-11-16-5-13-18-51-45-43-27,4588-29-23-24-25,0"
	expectedIOS27JA3Hash = "ecdf4f49dd59effc439639da29186671"
	expectedIOS27JA4     = "t13d2013h2_a09f3c656075_7f0f34a4126d"
	expectedIOS27JA4Raw  = "t13d2013h2_000a,002f,0035,009c,009d,1301,1302,1303,c008,c009,c00a,c012,c013,c014,c02b,c02c,c02f,c030,cca8,cca9_0005,000a,000b,000d,0012,0017,001b,002b,002d,0033,ff01_0403,0804,0401,0503,0805,0805,0501,0806,0601,0201"
)

type pipeUnderlayClient struct {
	captureFn func(rawRecord []byte)
}

func (p *pipeUnderlayClient) DialConn(_ *tunnel.Address, _ tunnel.Tunnel) (tunnel.Conn, error) {
	cSide, sSide := net.Pipe()
	go func() {
		defer sSide.Close()
		var hdr [5]byte
		if _, err := io.ReadFull(sSide, hdr[:]); err != nil {
			return
		}
		recordLen := int(binary.BigEndian.Uint16(hdr[3:5]))
		payload := make([]byte, recordLen)
		if _, err := io.ReadFull(sSide, payload); err != nil {
			return
		}
		raw := make([]byte, 5+recordLen)
		copy(raw[:5], hdr[:])
		copy(raw[5:], payload)
		p.captureFn(raw)
	}()
	return &transport.Conn{Conn: cSide}, nil
}

func (p *pipeUnderlayClient) DialPacket(tunnel.Tunnel) (tunnel.PacketConn, error) {
	panic("not supported")
}

func (p *pipeUnderlayClient) Close() error {
	return nil
}

type parsedExtension struct {
	id   uint16
	data []byte
}

type parsedKeyShare struct {
	group uint16
	data  []byte
}

type parsedClientHello struct {
	recordVersion      uint16
	recordLen          int
	clientVersion      uint16
	random             []byte
	sessionID          []byte
	cipherSuites       []uint16
	compressionMethods []uint8
	extensions         []parsedExtension

	sni                  string
	curves               []uint16
	points               []uint8
	alpn                 []string
	sigAlgs              []uint16
	keyShares            []parsedKeyShare
	pskModes             []uint8
	supportedVersions    []uint16
	certCompression      []uint16
	recordSizeLimit      uint16
	delegatedCredSigAlgs []uint16
	alpsNewProtocols     []string
	echKdfID             uint16
	echAeadID            uint16
	echPayloadLen        int
}

func isGREASE(v uint16) bool {
	return (v&0x0f0f) == 0x0a0a && (v>>8) == (v&0xff)
}

func parseRawClientHello(t *testing.T, raw []byte) *parsedClientHello {
	t.Helper()
	if len(raw) < 9 {
		t.Fatalf("client hello record too short: %d bytes", len(raw))
	}
	if raw[0] != 0x16 {
		t.Fatalf("expected TLS handshake record type 0x16, got 0x%02x", raw[0])
	}
	res := &parsedClientHello{
		recordVersion: binary.BigEndian.Uint16(raw[1:3]),
		recordLen:     int(binary.BigEndian.Uint16(raw[3:5])),
	}
	if res.recordLen != len(raw)-5 {
		t.Fatalf("record length mismatch: header=%d actual=%d", res.recordLen, len(raw)-5)
	}

	hs := raw[5:]
	if hs[0] != 0x01 {
		t.Fatalf("expected ClientHello handshake type 0x01, got 0x%02x", hs[0])
	}
	hsLen := int(hs[1])<<16 | int(hs[2])<<8 | int(hs[3])
	if hsLen != len(hs)-4 {
		t.Fatalf("handshake length mismatch: header=%d actual=%d", hsLen, len(hs)-4)
	}

	b := hs[4:]
	off := 0
	readU8 := func() uint8 {
		v := b[off]
		off++
		return v
	}
	readU16 := func() uint16 {
		v := binary.BigEndian.Uint16(b[off : off+2])
		off += 2
		return v
	}
	readBytes := func(n int) []byte {
		v := make([]byte, n)
		copy(v, b[off:off+n])
		off += n
		return v
	}

	res.clientVersion = readU16()
	res.random = readBytes(32)
	sidLen := int(readU8())
	res.sessionID = readBytes(sidLen)

	csLen := int(readU16())
	if csLen%2 != 0 {
		t.Fatalf("odd cipher suites byte length: %d", csLen)
	}
	for i := 0; i < csLen/2; i++ {
		res.cipherSuites = append(res.cipherSuites, readU16())
	}

	compLen := int(readU8())
	res.compressionMethods = readBytes(compLen)

	if off < len(b) {
		extsLen := int(readU16())
		extsEnd := off + extsLen
		if extsEnd != len(b) {
			t.Fatalf("extensions end mismatch: %d != %d", extsEnd, len(b))
		}
		for off < extsEnd {
			extID := readU16()
			extLen := int(readU16())
			extData := readBytes(extLen)
			res.extensions = append(res.extensions, parsedExtension{id: extID, data: extData})
			parseExtensionPayload(t, res, extID, extData)
		}
	}
	return res
}

func parseExtensionPayload(t *testing.T, res *parsedClientHello, id uint16, data []byte) {
	t.Helper()
	switch id {
	case 0x0000: // server_name
		if len(data) < 5 {
			t.Fatalf("invalid SNI extension length: %d", len(data))
		}
		listLen := int(binary.BigEndian.Uint16(data[0:2]))
		if listLen != len(data)-2 || data[2] != 0x00 {
			t.Fatalf("invalid SNI payload: %x", data)
		}
		nameLen := int(binary.BigEndian.Uint16(data[3:5]))
		res.sni = string(data[5 : 5+nameLen])
	case 0x000a: // supported_groups
		listLen := int(binary.BigEndian.Uint16(data[0:2]))
		for i := 2; i < 2+listLen; i += 2 {
			res.curves = append(res.curves, binary.BigEndian.Uint16(data[i:i+2]))
		}
	case 0x000b: // ec_point_formats
		n := int(data[0])
		res.points = append(res.points, data[1:1+n]...)
	case 0x000d: // signature_algorithms
		listLen := int(binary.BigEndian.Uint16(data[0:2]))
		for i := 2; i < 2+listLen; i += 2 {
			res.sigAlgs = append(res.sigAlgs, binary.BigEndian.Uint16(data[i:i+2]))
		}
	case 0x0010: // ALPN
		listLen := int(binary.BigEndian.Uint16(data[0:2]))
		for i := 2; i < 2+listLen; {
			l := int(data[i])
			i++
			res.alpn = append(res.alpn, string(data[i:i+l]))
			i += l
		}
	case 0x001b: // compress_certificate
		n := int(data[0])
		for i := 1; i < 1+n; i += 2 {
			res.certCompression = append(res.certCompression, binary.BigEndian.Uint16(data[i:i+2]))
		}
	case 0x001c: // record_size_limit
		if len(data) != 2 {
			t.Fatalf("invalid record_size_limit length: %d", len(data))
		}
		res.recordSizeLimit = binary.BigEndian.Uint16(data[0:2])
	case 0x0022: // delegated_credentials
		listLen := int(binary.BigEndian.Uint16(data[0:2]))
		for i := 2; i < 2+listLen; i += 2 {
			res.delegatedCredSigAlgs = append(res.delegatedCredSigAlgs, binary.BigEndian.Uint16(data[i:i+2]))
		}
	case 0x002b: // supported_versions
		n := int(data[0])
		for i := 1; i < 1+n; i += 2 {
			res.supportedVersions = append(res.supportedVersions, binary.BigEndian.Uint16(data[i:i+2]))
		}
	case 0x002d: // psk_key_exchange_modes
		n := int(data[0])
		res.pskModes = append(res.pskModes, data[1:1+n]...)
	case 0x0033: // key_share
		listLen := int(binary.BigEndian.Uint16(data[0:2]))
		for i := 2; i < 2+listLen; {
			group := binary.BigEndian.Uint16(data[i : i+2])
			kLen := int(binary.BigEndian.Uint16(data[i+2 : i+4]))
			kData := make([]byte, kLen)
			copy(kData, data[i+4:i+4+kLen])
			res.keyShares = append(res.keyShares, parsedKeyShare{group: group, data: kData})
			i += 4 + kLen
		}
	case 0x44cd: // application_settings_new
		listLen := int(binary.BigEndian.Uint16(data[0:2]))
		for i := 2; i < 2+listLen; {
			l := int(data[i])
			i++
			res.alpsNewProtocols = append(res.alpsNewProtocols, string(data[i:i+l]))
			i += l
		}
	case 0xfe0d: // encrypted_client_hello (GREASE outer)
		if len(data) < 10 {
			t.Fatalf("invalid ECH extension length: %d", len(data))
		}
		// type(1) + kdf_id(2) + aead_id(2) + config_id(1) + enc_len(2) + enc + payload_len(2) + payload
		res.echKdfID = binary.BigEndian.Uint16(data[1:3])
		res.echAeadID = binary.BigEndian.Uint16(data[3:5])
		encLen := int(binary.BigEndian.Uint16(data[6:8]))
		payloadOff := 8 + encLen
		if payloadOff+2 > len(data) {
			t.Fatalf("truncated ECH extension: len=%d encLen=%d", len(data), encLen)
		}
		res.echPayloadLen = int(binary.BigEndian.Uint16(data[payloadOff : payloadOff+2]))
	}
}

func (p *parsedClientHello) ja3() (string, string) {
	var ciphers, exts, curves, points []string
	for _, c := range p.cipherSuites {
		if !isGREASE(c) {
			ciphers = append(ciphers, strconv.Itoa(int(c)))
		}
	}
	for _, e := range p.extensions {
		if !isGREASE(e.id) {
			exts = append(exts, strconv.Itoa(int(e.id)))
		}
	}
	for _, g := range p.curves {
		if !isGREASE(g) {
			curves = append(curves, strconv.Itoa(int(g)))
		}
	}
	for _, pt := range p.points {
		points = append(points, strconv.Itoa(int(pt)))
	}
	ja3Str := fmt.Sprintf("%d,%s,%s,%s,%s",
		p.clientVersion,
		strings.Join(ciphers, "-"),
		strings.Join(exts, "-"),
		strings.Join(curves, "-"),
		strings.Join(points, "-"),
	)
	sum := md5.Sum([]byte(ja3Str))
	return ja3Str, hex.EncodeToString(sum[:])
}

func (p *parsedClientHello) ja4() (string, string) {
	maxVer := p.clientVersion
	for _, v := range p.supportedVersions {
		if !isGREASE(v) && v > maxVer {
			maxVer = v
		}
	}
	verStr := "00"
	switch maxVer {
	case utls.VersionTLS13:
		verStr = "13"
	case utls.VersionTLS12:
		verStr = "12"
	case utls.VersionTLS11:
		verStr = "11"
	case utls.VersionTLS10:
		verStr = "10"
	}

	sniFlag := "i"
	if p.sni != "" {
		sniFlag = "d"
	}

	var nonGreaseCiphers []string
	for _, c := range p.cipherSuites {
		if !isGREASE(c) {
			nonGreaseCiphers = append(nonGreaseCiphers, fmt.Sprintf("%04x", c))
		}
	}

	nonGreaseExtCount := 0
	var ja4Exts []string
	for _, e := range p.extensions {
		if isGREASE(e.id) {
			continue
		}
		nonGreaseExtCount++
		if e.id == 0x0000 || e.id == 0x0010 {
			continue
		}
		ja4Exts = append(ja4Exts, fmt.Sprintf("%04x", e.id))
	}

	alpnTag := "00"
	if len(p.alpn) > 0 && len(p.alpn[0]) > 0 {
		first := p.alpn[0]
		alpnTag = string([]byte{first[0], first[len(first)-1]})
	}

	ja4a := fmt.Sprintf("t%s%s%02d%02d%s", verStr, sniFlag, len(nonGreaseCiphers), nonGreaseExtCount, alpnTag)

	sort.Strings(nonGreaseCiphers)
	ja4bRaw := strings.Join(nonGreaseCiphers, ",")
	ja4bSum := sha256.Sum256([]byte(ja4bRaw))
	ja4b := hex.EncodeToString(ja4bSum[:])[:12]

	sort.Strings(ja4Exts)
	var sigAlgs []string
	for _, s := range p.sigAlgs {
		if isGREASE(s) {
			continue
		}
		sigAlgs = append(sigAlgs, fmt.Sprintf("%04x", s))
	}
	ja4cRaw := strings.Join(ja4Exts, ",")
	if len(sigAlgs) > 0 {
		ja4cRaw += "_" + strings.Join(sigAlgs, ",")
	}
	ja4cSum := sha256.Sum256([]byte(ja4cRaw))
	ja4c := hex.EncodeToString(ja4cSum[:])[:12]

	return fmt.Sprintf("%s_%s_%s", ja4a, ja4b, ja4c), fmt.Sprintf("%s_%s_%s", ja4a, ja4bRaw, ja4cRaw)
}

func captureClientHello(t *testing.T, ctx context.Context) *parsedClientHello {
	t.Helper()
	var (
		raw []byte
		wg  sync.WaitGroup
	)
	wg.Add(1)
	underlay := &pipeUnderlayClient{
		captureFn: func(b []byte) {
			raw = b
			wg.Done()
		},
	}
	c, err := NewClient(ctx, underlay)
	if err != nil {
		t.Fatalf("NewClient failed: %v", err)
	}
	defer c.Close()

	_, _ = c.DialConn(nil, nil)
	wg.Wait()
	return parseRawClientHello(t, raw)
}

func assertIOS27ClientHello(t *testing.T, ch *parsedClientHello, expectedSNI string) {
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
	if ch.recordLen >= 2048 {
		t.Fatalf("client hello record length %d exceeds server rewind buffer (2048)", ch.recordLen)
	}

	// Verify 21 cipher suites = 1 leading GREASE + 20 real ciphers in exact order.
	if len(ch.cipherSuites) != 21 {
		t.Fatalf("cipher_suites len = %d, want 21", len(ch.cipherSuites))
	}
	if !isGREASE(ch.cipherSuites[0]) {
		t.Fatalf("cipher_suites[0] = 0x%04x is not GREASE", ch.cipherSuites[0])
	}

	// Verify 15 extensions = leading GREASE (empty) + 13 real + trailing GREASE ({0x00}).
	if len(ch.extensions) != 15 {
		t.Fatalf("extensions len = %d, want 15", len(ch.extensions))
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

	if ch.sni != expectedSNI {
		t.Fatalf("SNI = %q, want %q", ch.sni, expectedSNI)
	}
	if len(ch.curves) != 6 || !isGREASE(ch.curves[0]) {
		t.Fatalf("supported_groups = %x, want 6 entries starting with GREASE", ch.curves)
	}
	if len(ch.alpn) != 2 || ch.alpn[0] != "h2" || ch.alpn[1] != "http/1.1" {
		t.Fatalf("ALPN = %v, want [h2 http/1.1]", ch.alpn)
	}
	wantSigAlgs := []uint16{0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0805, 0x0501, 0x0806, 0x0601, 0x0201}
	if len(ch.sigAlgs) != len(wantSigAlgs) {
		t.Fatalf("sigAlgs len = %d, want %d", len(ch.sigAlgs), len(wantSigAlgs))
	}
	for i := range wantSigAlgs {
		if ch.sigAlgs[i] != wantSigAlgs[i] {
			t.Fatalf("sigAlgs[%d] = 0x%04x, want 0x%04x", i, ch.sigAlgs[i], wantSigAlgs[i])
		}
	}

	// Verify key_share: GREASE({0}), X25519MLKEM768(1216 bytes), X25519(32 bytes).
	if len(ch.keyShares) != 3 {
		t.Fatalf("key_shares len = %d, want 3", len(ch.keyShares))
	}
	if ch.keyShares[0].group != ch.curves[0] || !bytes.Equal(ch.keyShares[0].data, []byte{0x00}) {
		t.Fatalf("key_shares[0] = (0x%04x, %x), want GREASE matching supported_groups[0]=0x%04x with [00]",
			ch.keyShares[0].group, ch.keyShares[0].data, ch.curves[0])
	}
	if ch.keyShares[1].group != uint16(utls.X25519MLKEM768) || len(ch.keyShares[1].data) != 1216 {
		t.Fatalf("key_shares[1] = (0x%04x, len=%d), want X25519MLKEM768 (len=1216)", ch.keyShares[1].group, len(ch.keyShares[1].data))
	}
	if ch.keyShares[2].group != uint16(utls.X25519) || len(ch.keyShares[2].data) != 32 {
		t.Fatalf("key_shares[2] = (0x%04x, len=%d), want X25519 (len=32)", ch.keyShares[2].group, len(ch.keyShares[2].data))
	}

	if !bytes.Equal(ch.pskModes, []byte{utls.PskModeDHE}) {
		t.Fatalf("psk_key_exchange_modes = %x, want [01]", ch.pskModes)
	}
	if len(ch.supportedVersions) != 3 || !isGREASE(ch.supportedVersions[0]) ||
		ch.supportedVersions[1] != utls.VersionTLS13 || ch.supportedVersions[2] != utls.VersionTLS12 {
		t.Fatalf("supported_versions = %x, want [GREASE, 0304, 0303]", ch.supportedVersions)
	}
	for _, v := range ch.supportedVersions {
		if v == utls.VersionTLS11 || v == utls.VersionTLS10 {
			t.Fatalf("supported_versions must not advertise TLS 1.0/1.1, got %x", ch.supportedVersions)
		}
	}
	if len(ch.certCompression) != 1 || ch.certCompression[0] != uint16(utls.CertCompressionZlib) {
		t.Fatalf("compress_certificate = %x, want [0001]", ch.certCompression)
	}

	ja3Str, ja3Hash := ch.ja3()
	if ja3Str != expectedIOS27JA3 {
		t.Fatalf("JA3 mismatch:\ngot:  %s\nwant: %s", ja3Str, expectedIOS27JA3)
	}
	if ja3Hash != expectedIOS27JA3Hash {
		t.Fatalf("JA3 hash = %s, want %s", ja3Hash, expectedIOS27JA3Hash)
	}

	ja4, ja4Raw := ch.ja4()
	if ja4Raw != expectedIOS27JA4Raw {
		t.Fatalf("JA4_r mismatch:\ngot:  %s\nwant: %s", ja4Raw, expectedIOS27JA4Raw)
	}
	if ja4 != expectedIOS27JA4 {
		t.Fatalf("JA4 = %s, want %s", ja4, expectedIOS27JA4)
	}
}

func TestIOSClientHelloFingerprint(t *testing.T) {
	ctx := config.WithConfig(context.Background(), Name, &Config{
		TLS: TLSConfig{
			Verify:      false,
			SNI:         "example.com",
			Fingerprint: "ios",
		},
	})
	ch := captureClientHello(t, ctx)
	assertIOS27ClientHello(t, ch, "example.com")
}

func TestIOSDefaultConfigAndOverride(t *testing.T) {
	t.Run("json omitted defaults to empty stdlib tls", func(t *testing.T) {
		ctx, err := config.WithJSONConfig(context.Background(), []byte(`{
			"remote_addr": "example.com",
			"remote_port": 443,
			"ssl": { "sni": "example.com", "verify": false }
		}`))
		if err != nil {
			t.Fatal(err)
		}
		cfg := config.FromContext(ctx, Name).(*Config)
		if cfg.TLS.Fingerprint != "" {
			t.Fatalf("default fingerprint = %q, want empty", cfg.TLS.Fingerprint)
		}
		ch := captureClientHello(t, ctx)
		_, hash := ch.ja3()
		if hash == expectedIOS27JA3Hash {
			t.Fatalf("expected Go stdlib crypto/tls ClientHello by default, unexpectedly got ios27 JA3 hash")
		}
	})

	t.Run("yaml omitted defaults to empty stdlib tls", func(t *testing.T) {
		ctx, err := config.WithYAMLConfig(context.Background(), []byte("remote-addr: example.com\nremote-port: 443\nssl:\n  sni: example.com\n  verify: false\n"))
		if err != nil {
			t.Fatal(err)
		}
		cfg := config.FromContext(ctx, Name).(*Config)
		if cfg.TLS.Fingerprint != "" {
			t.Fatalf("default fingerprint = %q, want empty", cfg.TLS.Fingerprint)
		}
	})

	t.Run("json explicit ios uses iOS 27.3 fingerprint", func(t *testing.T) {
		ctx, err := config.WithJSONConfig(context.Background(), []byte(`{
			"remote_addr": "example.com",
			"remote_port": 443,
			"ssl": { "sni": "example.com", "verify": false, "fingerprint": "ios" }
		}`))
		if err != nil {
			t.Fatal(err)
		}
		assertIOS27ClientHello(t, captureClientHello(t, ctx), "example.com")
	})

	t.Run("yaml explicit ios uses iOS 27.3 fingerprint", func(t *testing.T) {
		ctx, err := config.WithYAMLConfig(context.Background(), []byte("remote-addr: example.com\nremote-port: 443\nssl:\n  sni: example.com\n  verify: false\n  fingerprint: ios\n"))
		if err != nil {
			t.Fatal(err)
		}
		assertIOS27ClientHello(t, captureClientHello(t, ctx), "example.com")
	})

	t.Run("ios27 option is not registered", func(t *testing.T) {
		ctx := config.WithConfig(context.Background(), Name, &Config{
			TLS: TLSConfig{
				Verify:      false,
				SNI:         "example.com",
				Fingerprint: "ios27",
			},
		})
		if _, err := NewClient(ctx, &pipeUnderlayClient{}); err == nil {
			t.Fatalf("expected error for unsupported fingerprint \"ios27\", got nil")
		}
	})
}

func TestIOSConcurrentDialNoSharedMutation(t *testing.T) {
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
			Fingerprint: "ios",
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
		assertIOS27ClientHello(t, ch, "example.com")
		ksHex := hex.EncodeToString(ch.keyShares[1].data)
		if _, dup := seenKeyShares[ksHex]; dup {
			t.Fatalf("duplicate X25519MLKEM768 key share across concurrent connections")
		}
		seenKeyShares[ksHex] = struct{}{}
	}
}

func TestIOSServerHandshakeAndALPN(t *testing.T) {
	cases := []struct {
		name         string
		certFile     string
		keyFile      string
		certData     []byte
		keyData      []byte
		serverALPN   []string
		expectedALPN string
	}{
		{
			name:         "rsa2048 default server ALPN http/1.1",
			certFile:     "server-rsa2048.crt",
			keyFile:      "server-rsa2048.key",
			certData:     rsa2048Cert,
			keyData:      rsa2048Key,
			serverALPN:   []string{"http/1.1"},
			expectedALPN: "http/1.1",
		},
		{
			name:         "ecc default server ALPN http/1.1",
			certFile:     "server-ecc.crt",
			keyFile:      "server-ecc.key",
			certData:     eccCert,
			keyData:      eccKey,
			serverALPN:   []string{"http/1.1"},
			expectedALPN: "http/1.1",
		},
		{
			name:         "rsa2048 server ALPN h2 preferred",
			certFile:     "server-rsa2048.crt",
			keyFile:      "server-rsa2048.key",
			certData:     rsa2048Cert,
			keyData:      rsa2048Key,
			serverALPN:   []string{"h2", "http/1.1"},
			expectedALPN: "h2",
		},
		{
			name:         "rsa2048 server empty ALPN",
			certFile:     "server-rsa2048.crt",
			keyFile:      "server-rsa2048.key",
			certData:     rsa2048Cert,
			keyData:      rsa2048Key,
			serverALPN:   nil,
			expectedALPN: "",
		},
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
					Fingerprint: "ios",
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
				t.Fatalf("expected underlying *utls.UConn, got %T", conn1.(*transport.Conn).Conn)
			}
			state := uconn.ConnectionState()
			if state.Version != utls.VersionTLS13 {
				t.Fatalf("negotiated TLS version = 0x%04x, want TLS 1.3 (0x0304)", state.Version)
			}
			if state.NegotiatedProtocol != tc.expectedALPN {
				t.Fatalf("negotiated ALPN = %q, want %q", state.NegotiatedProtocol, tc.expectedALPN)
			}

			// Send non-HTTP payload so server routes it to trojan connChan.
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
