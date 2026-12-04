package proto

import (
	"math"
	"testing"
)

// constTestString is a string type local to this file. Assigning ProxyListen and RemovedRecord to it, and to string,
// compiles only when the two constants are untyped.
type constTestString string

// Requirement 2 criterion 6: every constant is untyped. Each one is assigned below to two different compatible types
// in the same file. A constant declared with a type (for example `const PortFS int = 1024`) fails to compile in the
// second assignment, so this file builds only for untyped constants.
var (
	constTestPortFSInt    int   = PortFS
	constTestPortFSInt32  int32 = PortFS
	constTestPortS3Int    int   = PortS3
	constTestPortS3Int32  int32 = PortS3
	constTestPortCtlInt   int   = PortCtl
	constTestPortCtlInt32 int32 = PortCtl
	constTestPortPrxInt   int   = PortProxy
	constTestPortPrxInt32 int32 = PortProxy

	constTestMaxFrameInt64   int64  = MaxFrame
	constTestMaxFrameUint32  uint32 = MaxFrame
	constTestSeedHostInt64   int64  = MaxSeedHost
	constTestSeedHostUint32  uint32 = MaxSeedHost
	constTestSeedGuestInt64  int64  = MaxSeedGuest
	constTestSeedGuestUint32 uint32 = MaxSeedGuest

	constTestProxyListenString  string          = ProxyListen
	constTestProxyListenNamed   constTestString = ProxyListen
	constTestRemovedRecordStr   string          = RemovedRecord
	constTestRemovedRecordNamed constTestString = RemovedRecord
)

// TestConstPortValues pins the four vsock ports (Requirement 2 criterion 1).
func TestConstPortValues(t *testing.T) {
	tests := []struct {
		name string
		got  int64
		want int64
	}{
		{"PortFS", PortFS, 1024},
		{"PortS3", PortS3, 1025},
		{"PortCtl", PortCtl, 1026},
		{"PortProxy", PortProxy, 1027},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if tc.got != tc.want {
				t.Errorf("%s = %d, want %d", tc.name, tc.got, tc.want)
			}
		})
	}
}

// TestConstPortsDistinct requires the four ports to be pairwise distinct (Requirement 2 criterion 2).
func TestConstPortsDistinct(t *testing.T) {
	ports := []struct {
		name string
		port int64
	}{
		{"PortFS", PortFS},
		{"PortS3", PortS3},
		{"PortCtl", PortCtl},
		{"PortProxy", PortProxy},
	}
	for i := range ports {
		for j := i + 1; j < len(ports); j++ {
			if ports[i].port == ports[j].port {
				t.Errorf("%s and %s share port %d", ports[i].name, ports[j].name, ports[i].port)
			}
		}
	}
}

// TestConstPortsInVsockRange requires every port to be a usable vsock port: a virtio-vsock port is an unsigned 32-bit
// number, and 0xFFFFFFFF is VMADDR_PORT_ANY, a wildcard and not a port a service can own. These are also above 1023,
// the range that Linux treats as privileged.
func TestConstPortsInVsockRange(t *testing.T) {
	const (
		lowestUnprivileged = 1024
		portAny            = math.MaxUint32 // VMADDR_PORT_ANY
	)
	ports := []struct {
		name string
		port int64
		u32  uint32
	}{
		{"PortFS", PortFS, PortFS},
		{"PortS3", PortS3, PortS3},
		{"PortCtl", PortCtl, PortCtl},
		{"PortProxy", PortProxy, PortProxy},
	}
	for _, p := range ports {
		if p.port < lowestUnprivileged || p.port >= portAny {
			t.Errorf("%s = %d, want %d <= port < %d", p.name, p.port, lowestUnprivileged, int64(portAny))
		}
		if int64(p.u32) != p.port {
			t.Errorf("%s does not round-trip through uint32: %d != %d", p.name, p.u32, p.port)
		}
	}
}

// TestConstProxyListen pins the guest proxy address (Requirement 2 criterion 3).
func TestConstProxyListen(t *testing.T) {
	if got, want := string(ProxyListen), "127.0.0.1:8080"; got != want {
		t.Errorf("ProxyListen = %q, want %q", got, want)
	}
}

// TestConstCapValues pins the three size caps, in both the decimal and the shift form of Requirement 2 criterion 4.
// A changed cap, such as MaxFrame of 1<<21, fails here.
func TestConstCapValues(t *testing.T) {
	tests := []struct {
		name    string
		got     int64
		decimal int64
		shifted int64
	}{
		{"MaxFrame", MaxFrame, 1048576, 1 << 20},
		{"MaxSeedHost", MaxSeedHost, 33554432, 32 << 20},
		{"MaxSeedGuest", MaxSeedGuest, 67108864, 64 << 20},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if tc.got != tc.decimal {
				t.Errorf("%s = %d, want %d", tc.name, tc.got, tc.decimal)
			}
			if tc.got != tc.shifted {
				t.Errorf("%s = %d, want %d", tc.name, tc.got, tc.shifted)
			}
		})
	}
}

// TestConstRemovedRecord pins the clone-mode removal record name (Requirement 2 criterion 5).
func TestConstRemovedRecord(t *testing.T) {
	if got, want := string(RemovedRecord), "AIRLOCK.removed"; got != want {
		t.Errorf("RemovedRecord = %q, want %q", got, want)
	}
}

// TestConstUntyped reads back the conversions declared at the top of this file. The compiler already proves that
// each constant fits both types (Requirement 2 criterion 6); this test checks that neither conversion changes the
// value, so a constant that was typed in a way that still compiled (say, an integer constant that wraps) would show.
func TestConstUntyped(t *testing.T) {
	ints := []struct {
		name string
		a    int64
		b    int64
		want int64
	}{
		{"PortFS", int64(constTestPortFSInt), int64(constTestPortFSInt32), 1024},
		{"PortS3", int64(constTestPortS3Int), int64(constTestPortS3Int32), 1025},
		{"PortCtl", int64(constTestPortCtlInt), int64(constTestPortCtlInt32), 1026},
		{"PortProxy", int64(constTestPortPrxInt), int64(constTestPortPrxInt32), 1027},
		{"MaxFrame", constTestMaxFrameInt64, int64(constTestMaxFrameUint32), 1 << 20},
		{"MaxSeedHost", constTestSeedHostInt64, int64(constTestSeedHostUint32), 32 << 20},
		{"MaxSeedGuest", constTestSeedGuestInt64, int64(constTestSeedGuestUint32), 64 << 20},
	}
	for _, tc := range ints {
		if tc.a != tc.want || tc.b != tc.want {
			t.Errorf("%s converts to %d and %d, want %d for both", tc.name, tc.a, tc.b, tc.want)
		}
	}

	strs := []struct {
		name string
		a    string
		b    constTestString
		want string
	}{
		{"ProxyListen", constTestProxyListenString, constTestProxyListenNamed, "127.0.0.1:8080"},
		{"RemovedRecord", constTestRemovedRecordStr, constTestRemovedRecordNamed, "AIRLOCK.removed"},
	}
	for _, tc := range strs {
		if tc.a != tc.want || string(tc.b) != tc.want {
			t.Errorf("%s converts to %q and %q, want %q for both", tc.name, tc.a, string(tc.b), tc.want)
		}
	}
}
