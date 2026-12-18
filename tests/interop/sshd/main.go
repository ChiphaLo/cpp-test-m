// A small SSH server for the interop tests, built on golang.org/x/crypto/ssh
// (the library mihomo's SSH outbound is a fork of). It only serves
// direct-tcpip channels, which is all a proxy client uses.
//
//	sshd -serve [flags]        prints "LISTEN <port>" and one "HOSTKEY <line>" per host key
//	sshd -genkey <type> [-passphrase p]   prints an OpenSSH private key, then "PUB <line>"
package main

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"strings"
	"sync"

	"golang.org/x/crypto/ssh"
)

func genKey(kind string) (crypto.Signer, error) {
	switch kind {
	case "ed25519":
		_, k, err := ed25519.GenerateKey(rand.Reader)
		return k, err
	case "rsa":
		return rsa.GenerateKey(rand.Reader, 2048)
	case "ecdsa256":
		return ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	case "ecdsa384":
		return ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	case "ecdsa521":
		return ecdsa.GenerateKey(elliptic.P521(), rand.Reader)
	}
	return nil, fmt.Errorf("unknown key type %q", kind)
}

func split(s string) []string {
	if s == "" {
		return nil
	}
	return strings.Split(s, ",")
}

func main() {
	genkey := flag.String("genkey", "", "generate a client key of this type and exit")
	format := flag.String("format", "openssh", "openssh, pkcs1, pkcs8 or sec1 (with -genkey)")
	passphrase := flag.String("passphrase", "", "encrypt the generated key")
	hostKeys := flag.String("hostkeys", "ed25519", "comma separated host key types")
	user := flag.String("user", "tester", "accepted user")
	password := flag.String("password", "", "accepted password")
	authorized := flag.String("authorized", "", "file with accepted public keys (authorized_keys format)")
	kex := flag.String("kex", "", "key exchange algorithms (default: library)")
	ciphers := flag.String("ciphers", "", "ciphers (default: library)")
	macs := flag.String("macs", "", "MACs (default: library)")
	rekey := flag.Uint64("rekey", 0, "rekey after this many bytes (default: library)")
	flag.Parse()

	if *genkey != "" {
		k, err := genKey(*genkey)
		if err != nil {
			log.Fatal(err)
		}
		var block *pem.Block
		switch *format {
		case "openssh":
			if *passphrase != "" {
				block, err = ssh.MarshalPrivateKeyWithPassphrase(k, "", []byte(*passphrase))
			} else {
				block, err = ssh.MarshalPrivateKey(k, "")
			}
		case "pkcs8":
			var der []byte
			der, err = x509.MarshalPKCS8PrivateKey(k)
			block = &pem.Block{Type: "PRIVATE KEY", Bytes: der}
		case "pkcs1":
			block = &pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(k.(*rsa.PrivateKey))}
		case "sec1":
			var der []byte
			der, err = x509.MarshalECPrivateKey(k.(*ecdsa.PrivateKey))
			block = &pem.Block{Type: "EC PRIVATE KEY", Bytes: der}
		default:
			err = fmt.Errorf("unknown format %q", *format)
		}
		if err != nil {
			log.Fatal(err)
		}
		if *passphrase != "" && *format != "openssh" {
			//lint:ignore SA1019 legacy PEM encryption is what old keys use
			block, err = x509.EncryptPEMBlock(rand.Reader, block.Type, block.Bytes, []byte(*passphrase), x509.PEMCipherAES128) //nolint:staticcheck
			if err != nil {
				log.Fatal(err)
			}
		}
		pub, err := ssh.NewPublicKey(k.Public())
		if err != nil {
			log.Fatal(err)
		}
		os.Stdout.Write(pem.EncodeToMemory(block))
		fmt.Printf("PUB %s", ssh.MarshalAuthorizedKey(pub))
		return
	}

	var accepted [][]byte
	if *authorized != "" {
		data, err := os.ReadFile(*authorized)
		if err != nil {
			log.Fatal(err)
		}
		for len(strings.TrimSpace(string(data))) > 0 {
			pub, _, _, rest, err := ssh.ParseAuthorizedKey(data)
			if err != nil {
				log.Fatal(err)
			}
			accepted = append(accepted, pub.Marshal())
			data = rest
		}
	}

	cfg := &ssh.ServerConfig{
		Config: ssh.Config{KeyExchanges: split(*kex), Ciphers: split(*ciphers), MACs: split(*macs), RekeyThreshold: *rekey},
	}
	if *password != "" {
		cfg.PasswordCallback = func(c ssh.ConnMetadata, p []byte) (*ssh.Permissions, error) {
			if c.User() == *user && string(p) == *password {
				return nil, nil
			}
			return nil, fmt.Errorf("bad password")
		}
	}
	if len(accepted) > 0 {
		cfg.PublicKeyCallback = func(c ssh.ConnMetadata, k ssh.PublicKey) (*ssh.Permissions, error) {
			for _, a := range accepted {
				if c.User() == *user && string(a) == string(k.Marshal()) {
					return nil, nil
				}
			}
			return nil, fmt.Errorf("unknown key")
		}
	}
	for _, kind := range split(*hostKeys) {
		k, err := genKey(kind)
		if err != nil {
			log.Fatal(err)
		}
		s, err := ssh.NewSignerFromSigner(k)
		if err != nil {
			log.Fatal(err)
		}
		cfg.AddHostKey(s)
		fmt.Printf("HOSTKEY %s", ssh.MarshalAuthorizedKey(s.PublicKey()))
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("LISTEN %d\n", ln.Addr().(*net.TCPAddr).Port)
	os.Stdout.Sync()
	go func() { io.Copy(io.Discard, os.Stdin); os.Exit(0) }() // exit with the parent
	for {
		c, err := ln.Accept()
		if err != nil {
			log.Fatal(err)
		}
		go serve(c, cfg)
	}
}

func serve(c net.Conn, cfg *ssh.ServerConfig) {
	conn, chans, reqs, err := ssh.NewServerConn(c, cfg)
	if err != nil {
		fmt.Fprintf(os.Stderr, "handshake: %v\n", err)
		c.Close()
		return
	}
	defer conn.Close()
	go ssh.DiscardRequests(reqs)
	for nc := range chans {
		if nc.ChannelType() != "direct-tcpip" {
			nc.Reject(ssh.UnknownChannelType, "only direct-tcpip")
			continue
		}
		var req struct {
			Host     string
			Port     uint32
			OrigHost string
			OrigPort uint32
		}
		if err := ssh.Unmarshal(nc.ExtraData(), &req); err != nil {
			nc.Reject(ssh.ConnectionFailed, "bad request")
			continue
		}
		up, err := net.Dial("tcp", net.JoinHostPort(req.Host, fmt.Sprint(req.Port)))
		if err != nil {
			nc.Reject(ssh.ConnectionFailed, err.Error())
			continue
		}
		ch, creqs, err := nc.Accept()
		if err != nil {
			up.Close()
			continue
		}
		go ssh.DiscardRequests(creqs)
		go func() {
			var wg sync.WaitGroup
			wg.Add(2)
			go func() { io.Copy(up, ch); up.(*net.TCPConn).CloseWrite(); wg.Done() }()
			go func() { io.Copy(ch, up); ch.CloseWrite(); wg.Done() }()
			wg.Wait()
			ch.Close()
			up.Close()
		}()
	}
}
