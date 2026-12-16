/**
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 *
 * This source code is licensed under the MIT license found in the
 * LICENSE file in the root directory of this source tree.
 */

package dhcplb

import (
	"bytes"
	"context"
	"flag"
	"net"
	"sync"
	"testing"

	"github.com/insomniacslk/dhcp/dhcpv4"
	"github.com/insomniacslk/dhcp/dhcpv6"
)

// The fuzz targets feed raw packets to the relay handlers, the way
// handleConnection does with every datagram it reads. A panic there takes the
// whole relay down. The only backend is a loopback socket, and a logger records
// every packet that gets relayed. Everything the targets use is in this file,
// because the libFuzzer build (ClusterFuzzLite) compiles only the file that
// holds the target.

const fuzzBackendName = "fuzz-backend"

var (
	fuzzPeerV4 = &net.UDPAddr{IP: net.IPv4(192, 0, 2, 1), Port: dhcpv4.ClientPort}
	fuzzPeerV6 = &net.UDPAddr{IP: net.ParseIP("2001:db8::1"), Port: dhcpv6.DefaultClientPort}
)

// fuzzRelayLog records the packets relayed to the fuzz backend.
type fuzzRelayLog struct {
	relayed [][]byte
}

func (l *fuzzRelayLog) Log(msg LogMessage) error {
	if msg.Success && msg.Server == fuzzBackendName {
		l.relayed = append(l.relayed, msg.Packet)
	}
	return nil
}

type fuzzRelayFixture struct {
	server  *Server
	backend *net.UDPConn
	log     *fuzzRelayLog
}

var (
	fuzzRelaysMu sync.Mutex
	fuzzRelays   = map[int]*fuzzRelayFixture{}
)

// fuzzRelay returns the relay-mode Server for this DHCP version with an empty
// relay log, creating it on first use.
func fuzzRelay(t *testing.T, version int) *fuzzRelayFixture {
	fuzzRelaysMu.Lock()
	defer fuzzRelaysMu.Unlock()
	if fx, ok := fuzzRelays[version]; ok {
		fx.log.relayed = nil
		return fx
	}
	// The handlers log an error for every malformed packet; keep that off stderr.
	if err := flag.Set("stderrthreshold", "FATAL"); err != nil {
		t.Fatalf("raising the glog stderr threshold: %v", err)
	}
	backend, err := listenFuzzLoopback(nil)
	if err != nil {
		t.Fatalf("listening for the fuzz backend: %v", err)
	}
	backendAddr := backend.LocalAddr().(*net.UDPAddr)
	conn, err := listenFuzzLoopback(backendAddr.IP)
	if err != nil {
		t.Fatalf("listening for the relay: %v", err)
	}
	throttle, err := NewThrottle(1, 0, 0)
	if err != nil {
		t.Fatalf("creating the throttle: %v", err)
	}
	algorithm := new(modulo)
	if err := algorithm.UpdateStableServerList([]*DHCPServer{
		NewDHCPServer(fuzzBackendName, backendAddr.IP, backendAddr.Port),
	}); err != nil {
		t.Fatalf("setting the fuzz backend: %v", err)
	}
	log := &fuzzRelayLog{}
	fx := &fuzzRelayFixture{
		server: &Server{
			conn:     conn,
			logger:   &loggerHelper{version: version, personalizedLogger: log},
			config:   &Config{Version: version, Algorithm: algorithm, Overrides: map[string]Override{}},
			throttle: throttle,
		},
		backend: backend,
		log:     log,
	}
	fuzzRelays[version] = fx
	return fx
}

// listenFuzzLoopback binds a UDP socket on ip, or on IPv4 loopback, falling
// back to IPv6 loopback on IPv6-only hosts.
func listenFuzzLoopback(ip net.IP) (*net.UDPConn, error) {
	if ip != nil {
		return net.ListenUDP("udp", &net.UDPAddr{IP: ip})
	}
	conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		return net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv6loopback})
	}
	return conn, nil
}

// mustFuzzSeed returns a seed packet built with the dhcp library, which only
// fails on invalid arguments.
func mustFuzzSeed[P interface{ ToBytes() []byte }](packet P, err error) P {
	if err != nil {
		panic(err)
	}
	return packet
}

func FuzzHandleRawPacketV4(f *testing.F) {
	mac := net.HardwareAddr{0x02, 0x00, 0x00, 0x00, 0x00, 0x01}
	discover := mustFuzzSeed(dhcpv4.NewDiscovery(mac))
	relayedDiscover := mustFuzzSeed(dhcpv4.NewDiscovery(mac,
		dhcpv4.WithGatewayIP(net.IPv4(198, 51, 100, 1)),
		dhcpv4.WithOption(dhcpv4.OptClassIdentifier("Arista;DCS-7050S-64;01.23;JPE12221671")),
	))
	for _, seed := range [][]byte{{}, {0}, discover.ToBytes(), relayedDiscover.ToBytes()} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		fx := fuzzRelay(t, 4)
		fx.server.handleRawPacketV4(context.Background(), b, fuzzPeerV4)
		if len(fx.log.relayed) == 0 {
			return
		}
		if len(fx.log.relayed) != 1 {
			t.Fatalf("relayed %d packets, want 1", len(fx.log.relayed))
		}
		// The relay forwards the same transaction with one more hop.
		got := fx.log.relayed[0]
		if got[3] != b[3]+1 || !bytes.Equal(got[4:8], b[4:8]) {
			t.Fatalf("relayed hops %d xid %x, want hops %d xid %x", got[3], got[4:8], b[3]+1, b[4:8])
		}
	})
}

func FuzzHandleRawPacketV6(f *testing.F) {
	mac := net.HardwareAddr{0x02, 0x00, 0x00, 0x00, 0x00, 0x01}
	solicit := mustFuzzSeed(dhcpv6.NewSolicit(mac))
	vendorSolicit := mustFuzzSeed(dhcpv6.NewSolicit(mac, dhcpv6.WithOption(&dhcpv6.OptVendorClass{
		EnterpriseNumber: 30065,
		Data:             [][]byte{[]byte("Arista;DCS-7050S-64;01.23;JPE12221671")},
	})))
	forward := mustFuzzSeed(dhcpv6.EncapsulateRelay(solicit, dhcpv6.MessageTypeRelayForward,
		net.ParseIP("2001:db8:1::1"), net.ParseIP("fe80::1")))
	for _, seed := range [][]byte{{}, {0}, solicit.ToBytes(), vendorSolicit.ToBytes(), forward.ToBytes()} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		// The handler sends a Relay-Reply on to the peer address inside it, which
		// the fuzzer picks, so those stay out.
		if packet, err := dhcpv6.FromBytes(b); err == nil && packet.Type() == dhcpv6.MessageTypeRelayReply {
			return
		}
		fx := fuzzRelay(t, 6)
		fx.server.handleRawPacketV6(context.Background(), b, fuzzPeerV6)
		if len(fx.log.relayed) == 0 {
			return
		}
		if len(fx.log.relayed) != 1 {
			t.Fatalf("relayed %d packets, want 1", len(fx.log.relayed))
		}
		// The relay wraps what it got in a Relay-Forward with an unspecified
		// link-address and the sender as peer-address.
		got := fx.log.relayed[0]
		if len(got) < 34 || got[0] != byte(dhcpv6.MessageTypeRelayForward) ||
			!net.IP(got[2:18]).Equal(net.IPv6zero) || !net.IP(got[18:34]).Equal(fuzzPeerV6.IP) {
			t.Fatalf("relayed %x, want a Relay-Forward with peer-address %s", got, fuzzPeerV6.IP)
		}
	})
}
