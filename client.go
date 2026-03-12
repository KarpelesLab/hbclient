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
	"net"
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
	SentinelFQDN string           // e.g., "test.g-dns.net"
	PrivateKey   crypto.Signer    // Ed25519 or ECDSA P-256 private key
	PublicKey    crypto.PublicKey // Corresponding public key
	PKIXData     []byte           // PKIX-encoded public key

	// DNS server to use (defaults to 127.0.0.1:53)
	Server string
	// Timeout for DNS operations
	Timeout time.Duration
}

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

	return &Client{
		SentinelFQDN: sentinelFQDN,
		PrivateKey:   privateKey,
		PublicKey:    publicKey,
		PKIXData:     pkixData,
		Server:       "127.0.0.1:53",
		Timeout:      5 * time.Second,
	}, nil
}

// Heartbeat performs a full heartbeat cycle: CERT request followed by TSIG request
func (c *Client) Heartbeat() error {
	// Step 1: Send CERT request to get challenge
	challenge, err := c.RequestChallenge()
	if err != nil {
		return fmt.Errorf("CERT request failed: %w", err)
	}

	// Step 2: Sign the challenge
	signature, err := c.SignChallenge(challenge)
	if err != nil {
		return fmt.Errorf("failed to sign challenge: %w", err)
	}

	// Step 3: Send TSIG request with signed challenge
	err = c.SendSignedChallenge(challenge, signature)
	if err != nil {
		return fmt.Errorf("TSIG request failed: %w", err)
	}

	return nil
}

// RequestChallenge sends a CERT request and returns the challenge
func (c *Client) RequestChallenge() ([]byte, error) {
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
	resp, err := c.sendQuery(query)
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

// SendSignedChallenge sends a TSIG request with the signed challenge
func (c *Client) SendSignedChallenge(challenge, signature []byte) error {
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
	resp, err := c.sendQuery(query)
	if err != nil {
		return err
	}

	// Check response code
	if rcode := resp.Bits.GetRCode(); rcode != dnsmsg.NoError {
		return fmt.Errorf("server returned error: %s", rcode)
	}

	return nil
}

// sendQuery sends a DNS query and returns the response
func (c *Client) sendQuery(query *dnsmsg.Message) (*dnsmsg.Message, error) {
	// Encode query
	data, err := query.MarshalBinary()
	if err != nil {
		return nil, fmt.Errorf("failed to pack query: %w", err)
	}

	// Connect to server
	conn, err := net.DialTimeout("udp", c.Server, c.Timeout)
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
