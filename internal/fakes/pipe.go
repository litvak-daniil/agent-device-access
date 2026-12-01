package fakes

import (
	"io"
	"net"
	"sync"
)

// Pipe is a TCP proxy on the loopback in front of an address. Freeze makes every connection it holds go silent in
// both directions, closes included, as a route that died without a reset does (an uplink unplugged, a suspend);
// connections made after it pass again.
type Pipe struct {
	listener net.Listener
	target   string
	mu       sync.Mutex
	open     []*pipeConn
	closed   chan struct{}
}

type pipeConn struct {
	frozen chan struct{} // closed by Freeze
	once   sync.Once
}

func NewPipe(target string) *Pipe {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		panic(err)
	}
	p := &Pipe{listener: listener, target: target, closed: make(chan struct{})}
	go p.accept()
	return p
}

// Addr is host:port of the pipe's own end.
func (p *Pipe) Addr() string { return p.listener.Addr().String() }

// Freeze stops every byte on the connections open now; they stay open, the far side hears nothing.
func (p *Pipe) Freeze() {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, c := range p.open {
		c.once.Do(func() { close(c.frozen) })
	}
	p.open = nil
}

func (p *Pipe) Close() {
	close(p.closed)
	_ = p.listener.Close()
}

func (p *Pipe) accept() {
	for {
		client, err := p.listener.Accept()
		if err != nil {
			return
		}
		server, err := net.Dial("tcp", p.target)
		if err != nil {
			_ = client.Close()
			continue
		}
		c := &pipeConn{frozen: make(chan struct{})}
		p.mu.Lock()
		p.open = append(p.open, c)
		p.mu.Unlock()
		go p.copy(c, server, client)
		go p.copy(c, client, server)
	}
}

// copy moves bytes from src to dst until one side ends; once the connection is frozen, what it read is held, and an
// end is not passed on, until the pipe closes.
func (p *Pipe) copy(c *pipeConn, dst, src net.Conn) {
	buf := make([]byte, 32<<10)
	for {
		n, err := src.Read(buf)
		select {
		case <-c.frozen:
			<-p.closed
			_ = dst.Close()
			_ = src.Close()
			return
		default:
		}
		if n > 0 {
			if _, werr := dst.Write(buf[:n]); werr != nil {
				err = werr
			}
		}
		if err != nil {
			if err != io.EOF {
				_ = src.Close()
			}
			_ = dst.Close()
			return
		}
	}
}
