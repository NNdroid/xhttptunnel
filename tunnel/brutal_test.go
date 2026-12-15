package tunnel

import (
	"encoding/binary"
	"encoding/hex"
	"errors"
	"net"
	"strconv"
	"strings"
	"testing"
	"time"

	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"
)

// ---------------------------------------------------------------------------
// Wire formats
// ---------------------------------------------------------------------------

func TestPackBrutalParams(t *testing.T) {
	// Typed, never untyped: an untyped constant this wide defaults to int and
	// overflows on a 32-bit target, which fails the whole test package to
	// compile on linux/386 and linux/arm. A typed constant is boxed into the
	// variadic args without a width conversion.
	const rate uint64 = 0x0102030405060708
	const group uint64 = 0x1122334455667788
	const gain uint32 = 20

	// {u64 rate; u32 cwnd_gain; u64 group_id} __packed is 8 + 4 + 8 = 20 bytes.
	// There is no alignment padding after the u32; an unpacked layout would be
	// 24 and would hand the kernel a struct it has never seen.
	out := packBrutalParams(rate, group, gain)
	if len(out) != brutalParamsLen {
		t.Fatalf("length = %d, want %d", len(out), brutalParamsLen)
	}
	const want = "0807060504030201140000008877665544332211"
	if got := hex.EncodeToString(out); got != want {
		t.Errorf("bytes = %s, want %s", got, want)
	}
	if got := binary.LittleEndian.Uint64(out[:8]); got != rate {
		t.Errorf("rate field = %#x, want %#x", got, rate)
	}
	if got := binary.LittleEndian.Uint32(out[8:12]); got != gain {
		t.Errorf("cwnd_gain field = %d, want %d", got, gain)
	}
	if got := binary.LittleEndian.Uint64(out[12:20]); got != group {
		t.Errorf("group_id field = %#x, want %#x", got, group)
	}
	// The group id must always travel: the module's per-connection behaviour
	// comes from sending zero, so omitting the field would silently change it.
	if got := packBrutalParams(1, 0, 15); len(got) != brutalParamsLen {
		t.Errorf("a zero group id still occupies %d bytes, got %d", brutalParamsLen, len(got))
	}
}

// ---------------------------------------------------------------------------
// The degradation ladder
// ---------------------------------------------------------------------------

// brutalFakeOps drives every branch of enableBrutal without a kernel module.
type brutalFakeOps struct {
	congestionErr  error
	congestionAlgo string
	paramsErr      error
	paramsCalls    int
	gotParams      []byte
}

func (s *brutalFakeOps) setCongestion(fd uintptr) error { return s.congestionErr }
func (s *brutalFakeOps) getCongestion(fd uintptr) (string, error) {
	return s.congestionAlgo, nil
}
func (s *brutalFakeOps) setParams(fd uintptr, data []byte) error {
	s.paramsCalls++
	s.gotParams = append([]byte(nil), data...)
	return s.paramsErr
}

func TestEnableBrutalLadder(t *testing.T) {
	p := brutalParams{rate: 1_000_000, cwndGain: 20, groupID: 0xdead}
	errCubic := errors.New("invalid argument")
	errTransient := errors.New("temporary failure")

	cases := []struct {
		name      string
		ops       *brutalFakeOps
		wantErr   bool
		wantCalls int
		wantLen   int
	}{
		{
			name:      "happy path carries the group id",
			ops:       &brutalFakeOps{},
			wantCalls: 1,
			wantLen:   brutalParamsLen,
		},
		{
			name:      "congestion locked onto brutal leaves the rule alone",
			ops:       &brutalFakeOps{congestionErr: errLocked, congestionAlgo: "brutal"},
			wantCalls: 0,
			wantLen:   0,
		},
		{
			name:      "a locked route on another algorithm is a real failure",
			ops:       &brutalFakeOps{congestionErr: errLocked, congestionAlgo: "cubic"},
			wantErr:   true,
			wantCalls: 0,
			wantLen:   0,
		},
		{
			name:      "congestion refused for another reason propagates",
			ops:       &brutalFakeOps{congestionErr: errCubic},
			wantErr:   true,
			wantCalls: 0,
			wantLen:   0,
		},
		{
			name:      "params locked by a rule is a success",
			ops:       &brutalFakeOps{paramsErr: errLocked},
			wantCalls: 1,
			wantLen:   brutalParamsLen,
		},
		{
			name:      "an unexplained params failure propagates",
			ops:       &brutalFakeOps{paramsErr: errTransient},
			wantErr:   true,
			wantCalls: 1,
			wantLen:   brutalParamsLen,
		},
		{
			name: "a module that refuses the 20-byte struct is reported, not fatal",
			// The algorithm name was accepted, so the module is loaded; a
			// refusal of the struct itself means a brutal version predating
			// group_id. There is no 12-byte fallback: the error is returned and
			// the caller reports it once, leaving the connection uncapped.
			ops:       &brutalFakeOps{paramsErr: errors.New("invalid argument")},
			wantErr:   true,
			wantCalls: 1,
			wantLen:   brutalParamsLen,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := enableBrutal(3, p, tc.ops)
			if got := err != nil; got != tc.wantErr {
				t.Fatalf("enableBrutal returned %v, want error = %v", err, tc.wantErr)
			}
			if tc.ops.paramsCalls != tc.wantCalls {
				t.Errorf("setsockopt(TCP_BRUTAL_PARAMS) called %d times, want %d", tc.ops.paramsCalls, tc.wantCalls)
			}
			if tc.wantCalls == 0 {
				return
			}
			if len(tc.ops.gotParams) != tc.wantLen {
				t.Fatalf("params length = %d, want %d", len(tc.ops.gotParams), tc.wantLen)
			}
			if got := binary.LittleEndian.Uint64(tc.ops.gotParams[:8]); got != p.rate {
				t.Errorf("rate = %d, want %d", got, p.rate)
			}
			if got := binary.LittleEndian.Uint32(tc.ops.gotParams[8:12]); got != p.cwndGain {
				t.Errorf("cwnd_gain = %d, want %d", got, p.cwndGain)
			}
			if got := binary.LittleEndian.Uint64(tc.ops.gotParams[12:20]); got != p.groupID {
				t.Errorf("group_id = %x, want %x", tc.ops.gotParams[12:20], p.groupID)
			}
		})
	}
}

// TestEnableBrutalNeverWritesARatelessStruct pins the zero-rate guard: a zero
// rate means "not configured yet", and passing one to the kernel would cap the
// connection at zero, which stalls it rather than leaving it uncapped.
func TestBrutalParamsValid(t *testing.T) {
	// Parentheses are mandatory: "if brutalParams{}" is not a parseable
	// expression in Go, so the composite literal needs grouping.
	if (brutalParams{}).valid() {
		t.Error("an unset rate must not be considered valid")
	}
	if (brutalParams{rate: 1}).valid() {
		t.Error("a zero cwnd_gain must not be considered valid")
	}
	if !(brutalParams{rate: 1, cwndGain: 20}).valid() {
		t.Error("a rate and a cwnd_gain together are valid")
	}
}

// ---------------------------------------------------------------------------
// Warning dedup
// ---------------------------------------------------------------------------

func TestWarnGateReportsEachKeyOnce(t *testing.T) {
	core, obs := observer.New(zap.WarnLevel)
	lg := zap.New(core)
	g := newWarnGate()

	g.warnOnce("a", "first", lg)
	g.warnOnce("a", "first again", lg)
	g.warnOnce("b", "second", lg)
	if got := obs.Len(); got != 2 {
		t.Fatalf("gate logged %d warnings, want 2 (one per key)", got)
	}
	if got := obs.All()[1].Message; got != "second" {
		t.Errorf("second warning = %q, want the distinct message", got)
	}

	// A nil gate and a nil logger must both be inert, not a panic: applyBrutal
	// is called from the dial hot path with whatever a caller hands over.
	(*warnGate)(nil).warnOnce("c", "nil gate", lg)
	g.warnOnce("d", "nil logger", nil)
	if got := obs.Len(); got != 2 {
		t.Errorf("nil gate or nil logger added %d warnings", got-2)
	}
}

// ---------------------------------------------------------------------------
// The listener wrapper and the non-TCP paths
// ---------------------------------------------------------------------------

// TestBrutalListenerNeverFailsAnAccept is the cardinal invariant of the whole
// feature: an optimisation that cannot be applied must not take a tunnel
// connection down.
func TestBrutalListenerNeverFailsAnAccept(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	wrapped := newBrutalListener(ln, func(net.Conn) {})
	if wrapped.Addr() != ln.Addr() {
		t.Fatalf("Addr() = %v, want the wrapped listener's %v", wrapped.Addr(), ln.Addr())
	}

	dialer, err := net.Dial("tcp4", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer dialer.Close()

	conn, err := wrapped.Accept()
	if err != nil {
		t.Fatalf("Accept() failed: %v 鈥?an accept must never fail because brutal could not be applied", err)
	}
	conn.Close()

	// Close propagates, so the wrapper is a drop-in.
	if err := wrapped.Close(); err != nil {
		t.Errorf("Close: %v", err)
	}
	if _, err := wrapped.Accept(); err == nil {
		t.Error("Accept after Close returned no error")
	}

	// A nil apply hook is the "brutal is off" shape: still a plain pass-through.
	plain := newBrutalListener(ln, nil)
	plain.Close()
}

// TestApplyBrutalNeverTouchesANonTCPConn covers HTTP/3 (QUIC over UDP) and an
// embedder that injected a DialContext returning something that is not a TCP
// socket. Neither is a failure, so neither may panic or log.
func TestApplyBrutalNeverTouchesANonTCPConn(t *testing.T) {
	core, obs := observer.New(zap.WarnLevel)
	lg := zap.New(core)
	p := brutalParams{rate: 1_000_000, cwndGain: 20}

	udpLn, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer udpLn.Close()
	// A round trip turns the listener into a real *net.UDPConn holding a live
	// socket descriptor, so applyBrutal runs its full non-TCP check and finds
	// nothing to set.
	// Dial the listener itself: port 0 on the peer side means "throw this
	// packet away", not "bind me and match it with the listener".
	udp, err := net.Dial("udp4", udpLn.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer udp.Close()
	udp.SetWriteDeadline(time.Now().Add(2 * time.Second))
	if _, err := udp.Write([]byte("probe")); err != nil {
		t.Fatal(err)
	}
	udpSrv, ok := udpLn.(*net.UDPConn)
	if !ok {
		t.Fatalf("ListenPacket returned %T, want *net.UDPConn", udpLn)
	}
	udpSrv.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 5)
	if _, _, err := udpSrv.ReadFrom(buf); err != nil {
		t.Fatal(err)
	}
	if _, err := udpSrv.WriteTo([]byte("reply"), udp.RemoteAddr()); err != nil {
		t.Fatal(err)
	}
	applyBrutal(p, udpSrv, newWarnGate(), lg)

	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	applyBrutal(p, a, newWarnGate(), lg)

	if got := obs.Len(); got != 0 {
		t.Errorf("a non-TCP connection produced %d warnings, want none", got)
	}
}

// TestApplyBrutalWarnsAtMostOncePerGate is the log-flood guard on a real TCP
// socket. On a host without the module this warns and moves on; on a host with
// it the socket is capped and nothing is logged. Either way the second call
// must be silent.
func TestApplyBrutalWarnsAtMostOncePerGate(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		c, err := ln.Accept()
		if err == nil {
			c.Close()
		}
	}()
	conn, err := net.Dial("tcp4", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	core, obs := observer.New(zap.WarnLevel)
	g := newWarnGate()
	applyBrutal(brutalParams{rate: 1_000_000, cwndGain: 20}, conn, g, zap.New(core))
	applyBrutal(brutalParams{rate: 1_000_000, cwndGain: 20}, conn, g, zap.New(core))
	if got := obs.Len(); got > 1 {
		t.Errorf("two attempts on one gate logged %d warnings, want at most 1", got)
	}

	// A second gate is a second socket's worth of reporting.
	core2, obs2 := observer.New(zap.WarnLevel)
	applyBrutal(brutalParams{rate: 1_000_000, cwndGain: 20}, conn, newWarnGate(), zap.New(core2))
	if obs2.Len() == 0 && obs.Len() > 0 {
		t.Error("a fresh gate should report the same failure again")
	}
}

// ---------------------------------------------------------------------------
// Connection groups
// ---------------------------------------------------------------------------

func TestGroupIDFromRemote(t *testing.T) {
	samePort := groupIDFromRemote("127.0.0.1:5000")
	if samePort == 0 {
		t.Fatal("a group id must never be zero: zero means per-connection, no group")
	}
	// The key assertion: a source port is ephemeral, so hashing "ip:port"
	// would make every connection its own group and defeat the aggregate cap.
	if otherPort := groupIDFromRemote("127.0.0.1:5001"); otherPort != samePort {
		t.Errorf("127.0.0.1:5000 -> %d but 127.0.0.1:5001 -> %d; only the host is hashed", samePort, otherPort)
	}
	if again := groupIDFromRemote("127.0.0.1:5000"); again != samePort {
		t.Errorf("not stable: %d then %d", samePort, again)
	}
	if other := groupIDFromRemote("10.0.0.7:5000"); other == samePort {
		t.Error("two different hosts shared one group")
	}
	// Peers behind one NAT deliberately share a group; that is intended.
	if groupIDFromRemote("192.168.1.20:40000") != groupIDFromRemote("192.168.1.20:55000") {
		t.Error("a NAT address must yield one group for all of its connections")
	}
	// An address with no port is used verbatim rather than rejected.
	if groupIDFromRemote("10.0.0.7") == 0 {
		t.Error("a bare host must still yield a non-zero group id")
	}
	// Bracketed IPv6 literals must hash the bare address, so ports vary freely.
	if groupIDFromRemote("[::1]:443") == 0 {
		t.Fatal("an IPv6 literal must yield a non-zero group id")
	}
	if groupIDFromRemote("[::1]:443") != groupIDFromRemote("[::1]:51234") {
		t.Error("an IPv6 source port split the group")
	}
	if groupIDFromRemote("[::1]:443") == groupIDFromRemote("127.0.0.1:443") {
		t.Error("::1 and 127.0.0.1 must not share a group")
	}
}

func TestMergeBrutalRate(t *testing.T) {
	cases := []struct {
		configured, advertised, want uint64
	}{
		{0, 0, 0},                 // neither side offers anything
		{5, 0, 5},                 // peer declined to advertise
		{0, 3, 3},                 // static is unset, so the peer's value stands
		{10, 3, 3},                // peer lowers the ceiling
		{3, 10, 3},                // a peer may never raise it
		{5, 5, 5},                 // equal values
		{1_000_000_000_000, 1, 1}, // the hostile case: a tiny value wins
	}
	for _, tc := range cases {
		if got := mergeBrutalRate(tc.configured, tc.advertised); got != tc.want {
			t.Errorf("mergeBrutalRate(%d, %d) = %d, want %d", tc.configured, tc.advertised, got, tc.want)
		}
	}
}

func TestParseBwValue(t *testing.T) {
	for _, s := range []string{"1", "1000000", "  1000000  ", strconv.FormatUint(bwWireMax, 10)} {
		v, ok := parseBwValue(s)
		if !ok {
			t.Errorf("parseBwValue(%q) rejected a valid value", s)
			continue
		}
		want, _ := strconv.ParseUint(strings.TrimSpace(s), 10, 64)
		if v != want {
			t.Errorf("parseBwValue(%q) = %d, want %d", s, v, want)
		}
	}
	for _, s := range []string{
		"", "0", "-1", "abc", "1e12", "1.5", "0x10",
		strconv.FormatUint(bwWireMax+1, 10), // just over the wire bound
		"99999999999999999999999999",        // overflow
		"1000000 1000000",
	} {
		if _, ok := parseBwValue(s); ok {
			t.Errorf("parseBwValue(%q) accepted an invalid value", s)
		}
	}
}

func TestHasBrutalBwCap(t *testing.T) {
	for _, s := range []string{
		CapBrutalBw,
		"foo, " + CapBrutalBw + " ,bar",
		"  " + CapBrutalBw + "  ",
		CapBrutalBw + ",foo",
	} {
		if !hasBrutalBwCap(s) {
			t.Errorf("hasBrutalBwCap(%q) = false, want true", s)
		}
	}
	for _, s := range []string{"", "foo,bar", CapBrutalBw + "X", "brutal-bwX,foo"} {
		if hasBrutalBwCap(s) {
			t.Errorf("hasBrutalBwCap(%q) = true, want false", s)
		}
	}
}

// ---------------------------------------------------------------------------
// Configuration
// ---------------------------------------------------------------------------

func TestBrutalConfigValidate(t *testing.T) {
	off := func() BrutalConfig { return BrutalConfig{} }
	cases := []struct {
		name     string
		mode     string
		mutate   func(*BrutalConfig)
		wantErr  string
		wantGain uint32
		wantIntv int
	}{
		{name: "fully off is always legal", mode: "client", mutate: func(*BrutalConfig) {}},
		{
			name: "enabled with a static rate", mode: "client",
			mutate: func(c *BrutalConfig) { c.Enabled, c.Rate = true, 1_000_000 },
		},
		{
			name: "enabled with no rate is rejected",
			mode: "client", mutate: func(c *BrutalConfig) { c.Enabled = true },
			wantErr: "brutal.rate is 0",
		},
		{
			name: "bw_exchange is rejected in v6",
			mode: "client", mutate: func(c *BrutalConfig) { c.Enabled, c.Rate, c.BWExchange = true, 1_000_000, true },
			wantErr: "brutal.bw_exchange is not supported",
		},
		{
			name: "bw_advertise is rejected in v6",
			mode: "server", mutate: func(c *BrutalConfig) { c.BWAdvertise = 1 },
			wantErr: "brutal.bw_exchange is not supported",
		},
		{
			name: "a rate over the wire bound is rejected",
			mode: "client", mutate: func(c *BrutalConfig) { c.Enabled, c.Rate = true, bwWireMax+1 },
			wantErr: "brutal.rate",
		},
		{
			name: "a rate at the wire bound is accepted",
			mode: "client", mutate: func(c *BrutalConfig) { c.Enabled, c.Rate = true, bwWireMax },
		},
		{
			name: "a cwnd_gain above the range is rejected",
			mode: "client", mutate: func(c *BrutalConfig) { c.CwndGain = brutalGainMax + 1 },
			wantErr: "brutal.cwnd_gain",
		},
		{
			name: "a cwnd_gain at the range is accepted", mode: "client",
			mutate: func(c *BrutalConfig) { c.CwndGain = brutalGainMax }, wantGain: brutalGainMax,
		},
		{
			name: "a negative bw_interval is rejected",
			mode: "client", mutate: func(c *BrutalConfig) { c.BWInterval = -1 },
			wantErr: "brutal.bw_interval",
		},
		{
			name: "group_from_remote is server only",
			mode: "client", mutate: func(c *BrutalConfig) { c.GroupFromRemote = true },
			wantErr: "server-side option",
		},
		{
			name: "group_from_remote on a server is legal",
			mode: "server", mutate: func(c *BrutalConfig) { c.GroupFromRemote = true },
		},
		{
			name:     "zero values normalise even when brutal is off",
			mode:     "client",
			mutate:   func(*BrutalConfig) {},
			wantGain: brutalGainDefault,
			wantIntv: bwIntervalDefault,
		},
		{
			name:     "an explicit bw_interval is kept",
			mode:     "client",
			mutate:   func(c *BrutalConfig) { c.BWInterval = 7 },
			wantIntv: 7,
		},
		{
			name:    "a negative bw_interval is rejected even when brutal is off",
			mode:    "client",
			mutate:  func(c *BrutalConfig) { c.BWInterval = -3 },
			wantErr: "brutal.bw_interval",
		},
		{
			name:    "an invalid cwnd_gain is rejected even when brutal is off",
			mode:    "client",
			mutate:  func(c *BrutalConfig) { c.CwndGain = 200 },
			wantErr: "brutal.cwnd_gain",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := off()
			tc.mutate(&c)
			err := c.Validate(tc.mode)
			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("Validate returned %v, want nil", err)
				}
			} else if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("Validate returned %v, want an error containing %q", err, tc.wantErr)
			}
			if tc.wantGain != 0 && c.CwndGain != tc.wantGain {
				t.Errorf("cwnd_gain = %d, want %d", c.CwndGain, tc.wantGain)
			}
			if tc.wantIntv != 0 && c.BWInterval != tc.wantIntv {
				t.Errorf("bw_interval = %d, want %d", c.BWInterval, tc.wantIntv)
			}
		})
	}
}

func bwTestState(cfg BrutalConfig) *serverState {
	st := newServerState(1)
	st.brutalCfg = cfg
	st.customLog = zap.NewNop()
	return st
}

// TestServerGroupRateTable covers the gap the kernel leaves: a brutal group's
// state exists only while at least one member is open, so a value negotiated
// while the group is alive must survive the last member closing and be
// re-applied to the next one.
func TestServerGroupRateTable(t *testing.T) {
	st := bwTestState(BrutalConfig{Enabled: true, Rate: 100, CwndGain: 20})

	if got := st.groupRate(7, 100); got != 100 {
		t.Fatalf("an unrecorded group falls back to the configured rate: got %d, want 100", got)
	}
	st.setGroupRate(7, 42)
	if got := st.groupRate(7, 100); got != 42 {
		t.Fatalf("group 7 = %d, want the negotiated 42", got)
	}
	if got := st.groupRate(8, 100); got != 100 {
		t.Errorf("a rate set for group 7 leaked into group 8: %d", got)
	}
	// A zero group id is the per-connection case; it is still keyed, and it
	// must not collide with a real group.
	st.setGroupRate(0, 5)
	if got := st.groupRate(0, 100); got != 5 {
		t.Errorf("group 0 = %d, want 5", got)
	}
	if got := st.groupRate(7, 100); got != 42 {
		t.Errorf("group 7 = %d after touching group 0, want 42", got)
	}
	// Re-negotiating replaces the value rather than stacking on it.
	st.setGroupRate(7, 99)
	if got := st.groupRate(7, 100); got != 99 {
		t.Errorf("group 7 = %d after re-negotiation, want 99", got)
	}
}

// TestServerGroupRateSurvivesTheLastMember is the reason the table exists at
// all: noteGroupConn forgets a closed connection, and the next accept for the
// same group must still see the negotiated rate.
func TestServerGroupRateSurvivesTheLastMember(t *testing.T) {
	st := bwTestState(BrutalConfig{Enabled: true, Rate: 100, CwndGain: 20})
	gid := groupIDFromRemote("10.0.0.7:51000")

	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	st.noteGroupConn(gid, a)
	st.setGroupRate(gid, 37)
	// The group's only member closes, so the kernel drops its state.
	a.Close()
	b.Close()

	if got := st.groupRate(gid, 100); got != 37 {
		t.Fatalf("after the last member closed, group %d = %d, want the remembered 37", gid, got)
	}
	// The next member is recorded and offered the remembered rate.
	c, d := net.Pipe()
	defer c.Close()
	defer d.Close()
	st.noteGroupConn(gid, c)
	if got := st.groupRate(gid, 100); got != 37 {
		t.Errorf("a new member sees group rate %d, want 37", got)
	}
}
