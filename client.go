// Package hbclient provides a client for the sentinel heartbeat protocol.
// It allows hosts to register their presence with sentinel DNS servers
// using a challenge-response protocol over DNS.
package hbclient

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"fmt"
	"log"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/KarpelesLab/dns/dnsmsg"
)

// EDNS0 option codes for sentinel protocol
const (
	EDNSOptSentinelPubKey    = 65001 // Public key in CERT request
	EDNSOptSentinelChallenge = 65002 // Challenge in TSIG request
	EDNSOptSentinelSignature = 65003 // Signature in TSIG request
)

// Client represents a heartbeat client for a specific sentinel
type Client struct {
	SentinelFQDN string          // e.g., "test.g-dns.net"
	PrivateKey   crypto.Signer   // Ed25519 or ECDSA P-256 private key
	PublicKey    crypto.PublicKey // Corresponding public key
	PKIXData     []byte          // PKIX-encoded public key

	// Timeout for DNS operations
	Timeout time.Duration

	// resolved authoritative servers (ip:port)
	mu      sync.Mutex
	servers []string
	resolvedAt time.Time
}

const serverCacheTTL = 5 * time.Minute

// NewClient creates a new heartbeat client with the given private key
func NewClient(sentinelFQDN string, privateKey crypto.Signer) (*Client, error) {
	var publicKey crypto.PublicKey

	switch k := privateKey.(type) {
	case ed25519.PrivateKey:
		publicKey = k.Public()
	case *ecdsa.PrivateKey:
		publicKey = &k.PublicKey
	default:
		return nil, errors.New("unsupported key type (only Ed25519 and ECDSA P-256 supported)")
	}

	pkixData, err := x509.MarshalPKIXPublicKey(publicKey)
	if err != nil {
		return nil, fmt.Errorf("failed to marshal public key: %w", err)
	}

	c := &Client{
		SentinelFQDN: sentinelFQDN,
		PrivateKey:   privateKey,
		PublicKey:    publicKey,
		PKIXData:     pkixData,
		Timeout:      5 * time.Second,
	}

	return c, nil
}

// resolveServers finds the authoritative DNS servers for the sentinel FQDN
// by looking up NS records, walking up the domain hierarchy as needed.
func (c *Client) resolveServers() ([]string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	if len(c.servers) > 0 && time.Since(c.resolvedAt) < serverCacheTTL {
		return c.servers, nil
	}

	fqdn := strings.TrimSuffix(c.SentinelFQDN, ".")

	// Walk up the domain looking for NS records
	parts := strings.Split(fqdn, ".")
	for i := 1; i < len(parts); i++ {
		domain := strings.Join(parts[i:], ".")
		nss, err := net.LookupNS(domain)
		if err != nil || len(nss) == 0 {
			continue
		}

		var servers []string
		for _, ns := range nss {
			host := strings.TrimSuffix(ns.Host, ".")
			ips, err := net.LookupHost(host)
			if err != nil {
				continue
			}
			for _, ip := range ips {
				servers = append(servers, net.JoinHostPort(ip, "53"))
			}
		}

		if len(servers) > 0 {
			c.servers = servers
			c.resolvedAt = time.Now()
			log.Printf("[hbclient] resolved %d server(s) for %s via %s NS", len(servers), fqdn, domain)
			return servers, nil
		}
	}

	return nil, fmt.Errorf("no authoritative servers found for %s", fqdn)
}

// Heartbeat performs a full heartbeat cycle against all authoritative servers.
// Each server gets its own CERT→sign→TSIG cycle since challenges are server-specific.
func (c *Client) Heartbeat() error {
	servers, err := c.resolveServers()
	if err != nil {
		return err
	}

	var lastErr error
	success := 0
	for _, server := range servers {
		if err := c.heartbeatTo(server); err != nil {
			lastErr = err
			log.Printf("[hbclient] heartbeat to %s failed: %v", server, err)
		} else {
			success++
		}
	}

	if success == 0 {
		return fmt.Errorf("all servers failed, last error: %w", lastErr)
	}
	return nil
}

// heartbeatTo performs a single heartbeat cycle to a specific server.
func (c *Client) heartbeatTo(server string) error {
	// Step 1: Send CERT request to get challenge
	challenge, err := c.requestChallengeTo(server)
	if err != nil {
		return fmt.Errorf("CERT request failed: %w", err)
	}

	// Step 2: Sign the challenge
	signature, err := c.SignChallenge(challenge)
	if err != nil {
		return fmt.Errorf("failed to sign challenge: %w", err)
	}

	// Step 3: Send TSIG request with signed challenge
	err = c.sendSignedChallengeTo(server, challenge, signature)
	if err != nil {
		return fmt.Errorf("TSIG request failed: %w", err)
	}

	return nil
}

// requestChallengeTo sends a CERT request to a specific server and returns the challenge
func (c *Client) requestChallengeTo(server string) ([]byte, error) {
	// Build CERT query with public key in EDNS0
	query := &dnsmsg.Message{
		Question: []*dnsmsg.Question{{
			Name:  c.SentinelFQDN + ".",
			Type:  dnsmsg.CERT,
			Class: dnsmsg.HS,
		}},
	}
	query.Bits.SetRecDesired(true)
	query.ID = uint16(time.Now().UnixNano() & 0xFFFF)

	// Add OPT record with our custom options to Additional section
	query.Additional = append(query.Additional, c.makeOPTRecord(
		dnsmsg.DnsOpt{Code: EDNSOptSentinelPubKey, Data: c.PKIXData},
	))

	// Send query
	resp, err := c.sendQueryTo(server, query)
	if err != nil {
		return nil, err
	}

	// Check response code
	if rcode := resp.Bits.GetRCode(); rcode != dnsmsg.NoError {
		return nil, fmt.Errorf("server returned error: %s", rcode)
	}

	// Extract challenge from CERT record
	for _, ans := range resp.Answer {
		if ans.Type == dnsmsg.CERT {
			if cert, ok := ans.Data.(*dnsmsg.RDataCERT); ok {
				return cert.Certificate, nil
			}
		}
	}

	return nil, errors.New("no CERT record in response")
}

// SignChallenge signs the challenge using the private key
func (c *Client) SignChallenge(challenge []byte) ([]byte, error) {
	switch key := c.PrivateKey.(type) {
	case ed25519.PrivateKey:
		// Ed25519 signs the raw message
		return ed25519.Sign(key, challenge), nil
	case *ecdsa.PrivateKey:
		// ECDSA requires hashing first
		hash := sha256.Sum256(challenge)
		return ecdsa.SignASN1(rand.Reader, key, hash[:])
	default:
		return nil, errors.New("unsupported key type")
	}
}

// sendSignedChallengeTo sends a TSIG request with the signed challenge to a specific server
func (c *Client) sendSignedChallengeTo(server string, challenge, signature []byte) error {
	// Build TSIG query with challenge, signature, and public key in EDNS0
	query := &dnsmsg.Message{
		Question: []*dnsmsg.Question{{
			Name:  c.SentinelFQDN + ".",
			Type:  dnsmsg.TSIG,
			Class: dnsmsg.HS,
		}},
	}
	query.Bits.SetRecDesired(true)
	query.ID = uint16(time.Now().UnixNano() & 0xFFFF)

	// Add OPT record with our custom options to Additional section
	query.Additional = append(query.Additional, c.makeOPTRecord(
		dnsmsg.DnsOpt{Code: EDNSOptSentinelPubKey, Data: c.PKIXData},
		dnsmsg.DnsOpt{Code: EDNSOptSentinelChallenge, Data: challenge},
		dnsmsg.DnsOpt{Code: EDNSOptSentinelSignature, Data: signature},
	))

	// Send query
	resp, err := c.sendQueryTo(server, query)
	if err != nil {
		return err
	}

	// Check response code
	if rcode := resp.Bits.GetRCode(); rcode != dnsmsg.NoError {
		return fmt.Errorf("server returned error: %s", rcode)
	}

	return nil
}

// sendQueryTo sends a DNS query to a specific server and returns the response
func (c *Client) sendQueryTo(server string, query *dnsmsg.Message) (*dnsmsg.Message, error) {
	// Encode query
	data, err := query.MarshalBinary()
	if err != nil {
		return nil, fmt.Errorf("failed to pack query: %w", err)
	}

	// Connect to server
	conn, err := net.DialTimeout("udp", server, c.Timeout)
	if err != nil {
		return nil, fmt.Errorf("failed to connect: %w", err)
	}
	defer conn.Close()

	// Set deadline
	conn.SetDeadline(time.Now().Add(c.Timeout))

	// Send query
	_, err = conn.Write(data)
	if err != nil {
		return nil, fmt.Errorf("failed to send query: %w", err)
	}

	// Read response
	buf := make([]byte, 4096)
	n, err := conn.Read(buf)
	if err != nil {
		return nil, fmt.Errorf("failed to read response: %w", err)
	}

	// Parse response
	resp, err := dnsmsg.Parse(buf[:n])
	if err != nil {
		return nil, fmt.Errorf("failed to parse response: %w", err)
	}

	return resp, nil
}

// PublicKeyHash returns the SHA-256 hash of the PKIX-encoded public key (hex)
func (c *Client) PublicKeyHash() string {
	hash := sha256.Sum256(c.PKIXData)
	return fmt.Sprintf("%x", hash[:])
}

// makeOPTRecord creates an OPT pseudo-record for EDNS0 with the given options
// RFC 6891 defines the OPT record format for EDNS
func (c *Client) makeOPTRecord(opts ...dnsmsg.DnsOpt) *dnsmsg.Resource {
	return &dnsmsg.Resource{
		Name:  ".", // Root domain
		Type:  dnsmsg.OPT,
		Class: dnsmsg.Class(4096), // UDP payload size
		TTL:   0,                  // Extended RCODE and flags
		Data:  &dnsmsg.RDataOPT{Opts: opts},
	}
}
