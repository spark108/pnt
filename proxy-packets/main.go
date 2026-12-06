// The packet stream carries IP datagrams, with no access to an OS network adapter.
package main

import (
	"encoding/binary"
	"fmt"
	"io"
	"os"

	"github.com/xjasonlyu/tun2socks/v2/core"
	"github.com/xjasonlyu/tun2socks/v2/core/device/iobased"
	"github.com/xjasonlyu/tun2socks/v2/log"
	"github.com/xjasonlyu/tun2socks/v2/proxy"
	"github.com/xjasonlyu/tun2socks/v2/tunnel"
)

const mtu = 1280

type packetStream struct {
	done chan struct{}
}

func (stream packetStream) Read(packet []byte) (int, error) {
	var size [2]byte
	if _, err := io.ReadFull(os.Stdin, size[:]); err != nil {
		close(stream.done)
		return 0, err
	}
	length := int(binary.BigEndian.Uint16(size[:]))
	if length == 0 || length > len(packet) {
		close(stream.done)
		return 0, fmt.Errorf("invalid IP packet length: %d", length)
	}
	n, err := io.ReadFull(os.Stdin, packet[:length])
	if err != nil {
		close(stream.done)
	}
	return n, err
}

func (stream packetStream) Write(packet []byte) (int, error) {
	frame := make([]byte, 2+len(packet))
	binary.BigEndian.PutUint16(frame, uint16(len(packet)))
	copy(frame[2:], packet)
	n, err := os.Stdout.Write(frame)
	return max(0, n-2), err
}

func run() error {
	if len(os.Args) != 3 {
		return fmt.Errorf("expected the local SOCKS server address and password")
	}
	log.SetLogger(log.Must(log.NewLeveled(log.WarnLevel)))
	socks, err := proxy.NewSocks5(os.Args[1], "pnt", os.Args[2])
	if err != nil {
		return err
	}
	tunnel.T().SetDialer(socks)
	stream := packetStream{done: make(chan struct{})}
	endpoint, err := iobased.New(stream, mtu, 0)
	if err != nil {
		return err
	}
	stack, err := core.CreateStack(&core.Config{LinkEndpoint: endpoint, TransportHandler: tunnel.T()})
	if err != nil {
		return err
	}
	defer stack.Close()
	// A zero-length message confirms that the stack is ready to receive packets.
	if _, err := os.Stdout.Write([]byte{0, 0}); err != nil {
		return err
	}
	<-stream.done
	return nil
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
