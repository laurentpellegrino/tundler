package airvpn

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// The vendor's clients talk to its "bootstrap" servers with a protocol
// of their own, published with its open-source desktop client (file
// resources/providers/AirVPN.json and Lib.Core/Providers/Service.cs
// there): a form POST over plain HTTP to a fixed address, carrying
//
//	s = RSA(public key)[ "key" and "iv" of a one-time AES-256-CBC session ]
//	d = AES[ the request parameters ]
//
// each as base64; the answer is an XML document encrypted with the same
// AES session. Both maps are written as lines of
// base64(name):base64(value). TLS would add nothing a fixed address
// could verify; the RSA key below is what authenticates the server.
const (
	bootstrapModulus = "wuQXz7eZeEBwaaRsVK8iEHpueXoKyQzW8sr8qMUkZIcKtKv5iseXMrTbcGYGpRXdiqXp7FqrSjPS" +
		"MDuRGaHfjWgjbnW4PwecmgJSfhkWt4xY8OnIwKkuI2Eo0MAa9lduPOQRKSfa9I1PBogIyEUrf7kS" +
		"jcoJQgeY66D429m1BDWY3f65c+8HrCQ8qPg1GY+pSxuwp6+2dV7fd1tiKLQEoJg9NeWGW0he/DDk" +
		"NSe4c8gFfHj3ANYwDhTQijb+VaVZqPmxVJIzLoE1JOom0/P8fKsvpx3cFOtDS4apiI+N7MyVAMcx" +
		"5Jjk2AQ/tyDiybwwZ32fOqYJVGxs13guOlgI6h77QxqNIq2bGEjzSRZ4tem1uN7F8AoVKPls6yAU" +
		"QK1cWM5AVu4apoNIFG+svS/2kmn0Nx8DRVDvKD+nOByXgqg01Y6r0Se8Tz9EEBTiEopdlKjmO1wl" +
		"rmW3iWKeFIwZnHt2PMceJMqziV8rRGh9gUMLLJC9qdXCAS4vf5VVnZ+Pq3SK9pP87hOislIu4/Kc" +
		"n06cotQChpVnALA83hFW5LXJvc85iloWJkuLGAV3CcAwoSA5CG1Uo2S76MM+GLLkVIqUk1PiJMTT" +
		"lSw1SlMEflU4bZiZP8di5e2OJI6vOHjdM2oonpPi/Ul5KKmfp+jci+kGMs9+zOyjKFLVIKDE+Vc="
	bootstrapExponent = "AQAB"
	// What the request says about the client: the answers depend on the
	// version, so a known desktop release is named.
	clientSoftware = "EddieDesktop_2.24.6"
	clientVersion  = "295"
)

// bootstrapURLs are tried in order (a variable for the tests).
var bootstrapURLs = []string{
	"http://63.33.78.166",
	"http://54.93.175.114",
	"http://82.196.3.205",
	"http://63.33.116.50",
	"http://bootme.org",
}

// bootstrapKey is the public key of the bootstrap servers (a variable
// for the tests).
var bootstrapKey = mustKey(bootstrapModulus, bootstrapExponent)

func mustKey(modulus, exponent string) *rsa.PublicKey {
	n, err := base64.StdEncoding.DecodeString(modulus)
	if err != nil {
		panic(err)
	}
	e, err := base64.StdEncoding.DecodeString(exponent)
	if err != nil {
		panic(err)
	}
	return &rsa.PublicKey{N: new(big.Int).SetBytes(n), E: int(new(big.Int).SetBytes(e).Int64())}
}

type pair struct {
	name  string
	value []byte
}

// assoc writes pairs the way the vendor's servers read them.
func assoc(pairs []pair) []byte {
	var b bytes.Buffer
	for _, p := range pairs {
		b.WriteString(base64.StdEncoding.EncodeToString([]byte(p.name)))
		b.WriteByte(':')
		b.WriteString(base64.StdEncoding.EncodeToString(p.value))
		b.WriteByte('\n')
	}
	return b.Bytes()
}

func pad(b []byte) []byte {
	n := aes.BlockSize - len(b)%aes.BlockSize
	return append(b, bytes.Repeat([]byte{byte(n)}, n)...)
}

func unpad(b []byte) ([]byte, error) {
	if len(b) == 0 || len(b)%aes.BlockSize != 0 {
		return nil, errors.New("answer is not a whole number of AES blocks")
	}
	n := int(b[len(b)-1])
	if n == 0 || n > aes.BlockSize || n > len(b) {
		return nil, errors.New("answer has no valid padding")
	}
	return b[:len(b)-n], nil
}

// fetchFrom sends one request to one bootstrap server and returns the
// decrypted answer.
func fetchFrom(ctx context.Context, address string, key *rsa.PublicKey, params []pair) ([]byte, error) {
	sessionKey := make([]byte, 32)
	iv := make([]byte, aes.BlockSize)
	if _, err := rand.Read(sessionKey); err != nil {
		return nil, err
	}
	if _, err := rand.Read(iv); err != nil {
		return nil, err
	}
	s, err := rsa.EncryptPKCS1v15(rand.Reader, key, assoc([]pair{{"key", sessionKey}, {"iv", iv}}))
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(sessionKey)
	if err != nil {
		return nil, err
	}
	d := pad(assoc(params))
	cipher.NewCBCEncrypter(block, iv).CryptBlocks(d, d)

	form := url.Values{"s": {base64.StdEncoding.EncodeToString(s)}, "d": {base64.StdEncoding.EncodeToString(d)}}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, address, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	client := &http.Client{Timeout: 30 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return nil, err
	}
	if len(body) == 0 || len(body)%aes.BlockSize != 0 {
		return nil, errors.New("answer is not a whole number of AES blocks")
	}
	cipher.NewCBCDecrypter(block, iv).CryptBlocks(body, body)
	return unpad(body)
}

// fetch asks the bootstrap servers in turn for act ("user" or
// "manifest") on behalf of the account.
func fetch(ctx context.Context, act, login, password string) ([]byte, error) {
	params := []pair{
		{"login", []byte(login)},
		{"password", []byte(password)},
		{"software", []byte(clientSoftware)},
		{"arch", []byte("x64")},
		{"system", []byte("linux_x64")},
		{"version", []byte(clientVersion)},
		{"act", []byte(act)},
	}
	if act == "manifest" {
		params = append(params, pair{"ts", []byte("0")})
	}
	var last error
	for _, address := range bootstrapURLs {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		answer, err := fetchFrom(ctx, address, bootstrapKey, params)
		if err == nil {
			return answer, nil
		}
		// The address is public, the error carries no account data.
		last = fmt.Errorf("%s: %w", address, err)
	}
	return nil, fmt.Errorf("no bootstrap server answered: %w", last)
}

// userDoc is the answer to act=user: the account, the public key of the
// vendor's WireGuard servers and the account's device keys.
type userDoc struct {
	Message     string    `xml:"message,attr"`
	WGPublicKey string    `xml:"wg_public_key,attr"`
	Keys        []userKey `xml:"keys>key"`
}

type userKey struct {
	Name       string `xml:"name,attr"`
	PrivateKey string `xml:"wg_private_key,attr"`
	Preshared  string `xml:"wg_preshared,attr"`
	IPv4       string `xml:"wg_ipv4,attr"`
}

// manifestDoc is the answer to act=manifest: the connection modes and
// the servers.
type manifestDoc struct {
	Modes []struct {
		Type       string `xml:"type,attr"`
		Port       string `xml:"port,attr"`
		EntryIndex int    `xml:"entry_index,attr"`
	} `xml:"modes>mode"`
	Servers []struct {
		Name     string `xml:"name,attr"`
		Country  string `xml:"country_code,attr"`
		Location string `xml:"location,attr"`
		Entry    string `xml:"ips_entry,attr"`
	} `xml:"servers>server"`
}

func parseUser(answer []byte) (userDoc, error) {
	var u userDoc
	if err := xml.Unmarshal(answer, &u); err != nil {
		return u, fmt.Errorf("unreadable user answer: %w", err)
	}
	return u, nil
}

// parseManifest returns the servers that can be reached over WireGuard
// and the port to use: each server lists several entry addresses, and
// the manifest says which of them (by position among the IPv4 ones)
// speaks WireGuard.
func parseManifest(answer []byte) ([]server, string, error) {
	var m manifestDoc
	if err := xml.Unmarshal(answer, &m); err != nil {
		return nil, "", fmt.Errorf("unreadable manifest: %w", err)
	}
	port, index := "", -1
	for _, mode := range m.Modes {
		if mode.Type == "wireguard" {
			port, index = mode.Port, mode.EntryIndex
			break
		}
	}
	if index < 0 || port == "" {
		return nil, "", errors.New("the manifest lists no WireGuard mode")
	}
	var servers []server
	for _, s := range m.Servers {
		var v4 []string
		for _, ip := range strings.Split(s.Entry, ",") {
			if ip = strings.TrimSpace(ip); ip != "" && !strings.Contains(ip, ":") {
				v4 = append(v4, ip)
			}
		}
		if s.Name == "" || len(s.Country) != 2 || index >= len(v4) {
			continue
		}
		servers = append(servers, server{
			Name:     s.Name,
			Country:  strings.ToLower(s.Country),
			City:     s.Location,
			Endpoint: v4[index],
		})
	}
	if len(servers) == 0 {
		return nil, "", errors.New("the manifest lists no WireGuard server")
	}
	return servers, port, nil
}
