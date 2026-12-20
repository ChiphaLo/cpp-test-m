// HTTP/3 XHTTP test server for the xhttp HTTP/3 interop tests. mihomo's
// listeners serve XHTTP over h2 and HTTP/1.1 only, so this serves the
// handler of mihomo's transport/xhttp over quic-go's http3 server and
// forwards each tunnel to a plain mihomo VLESS listener (-forward).
// scripts/build_xhttph3server.sh builds it inside a mihomo checkout.
// It prints "LISTEN <port>" once it accepts connections.
package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"os"
	"time"

	"github.com/metacubex/mihomo/transport/xhttp"
	"github.com/metacubex/quic-go"
	"github.com/metacubex/quic-go/http3"
	"github.com/metacubex/quic-go/qlog"
	"github.com/metacubex/quic-go/qlogwriter"
	"github.com/metacubex/tls"
)

func selfSigned() tls.Certificate {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		log.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "example.com"},
		DNSNames:     []string{"example.com"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		log.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

// Report received QUIC PING frames from the server's normal protocol trace.
type pingTrace struct{}

func (pingTrace) SupportsSchemas(schema string) bool { return schema == qlog.EventSchema }
func (p pingTrace) AddProducer() qlogwriter.Recorder { return p }
func (pingTrace) Close() error                       { return nil }
func (pingTrace) RecordEvent(event qlogwriter.Event) {
	packet, ok := event.(qlog.PacketReceived)
	if !ok || packet.Header.PacketType != qlog.PacketType1RTT {
		return
	}
	for _, frame := range packet.Frames {
		if _, ok := frame.Frame.(*qlog.PingFrame); ok {
			log.Print("QUIC PING")
		}
	}
}

func main() {
	listen := flag.String("listen", "127.0.0.1:0", "UDP address to listen on")
	forward := flag.String("forward", "", "TCP address each tunnel is relayed to")
	config := flag.String("config", "{}", "xhttp.Config as JSON (Go field names)")
	tracePings := flag.Bool("trace-pings", false, "log QUIC PING frames received from the client")
	flag.Parse()
	log.SetOutput(os.Stderr)

	var cfg xhttp.Config
	if err := json.Unmarshal([]byte(*config), &cfg); err != nil {
		log.Fatal(err)
	}
	handler, err := xhttp.NewServerHandler(xhttp.ServerOption{
		Config: cfg,
		ConnHandler: func(c net.Conn) {
			defer c.Close()
			up, err := net.Dial("tcp", *forward)
			if err != nil {
				log.Printf("forward: %v", err)
				return
			}
			defer up.Close()
			done := make(chan struct{}, 2)
			go func() { io.Copy(up, c); up.(*net.TCPConn).CloseWrite(); done <- struct{}{} }()
			go func() { io.Copy(c, up); done <- struct{}{} }()
			<-done
			<-done
		},
	})
	if err != nil {
		log.Fatal(err)
	}
	tlsConf := http3.ConfigureTLSConfig(&tls.Config{Certificates: []tls.Certificate{selfSigned()}})
	qc := &quic.Config{MaxIdleTimeout: 30 * time.Second}
	if *tracePings {
		qc.Tracer = func(context.Context, bool, quic.ConnectionID) qlogwriter.Trace { return pingTrace{} }
	}
	ln, err := quic.ListenAddrEarly(*listen, tlsConf, qc)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("LISTEN %d\n", ln.Addr().(*net.UDPAddr).Port)
	os.Stdout.Sync()
	srv := &http3.Server{
		Handler:   handler,
		TLSConfig: tlsConf,
		ConnContext: func(ctx context.Context, c *quic.Conn) context.Context {
			peer := c.RemoteAddr().String()
			log.Printf("QUIC ACCEPT %s", peer)
			go func() {
				<-ctx.Done()
				log.Printf("QUIC CLOSE %s", peer)
			}()
			return ctx
		},
	}
	log.Fatal(srv.ServeListener(ln))
}
