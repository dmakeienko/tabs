// Package activedirectory reads DNS records that Active Directory keeps in LDAP.
package activedirectory

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strings"
	"time"

	"github.com/go-ldap/ldap/v3"

	"github.com/dmakeienko/tabs/internal/config"
	"github.com/dmakeienko/tabs/internal/discovery"
)

const (
	typeA     = 1
	typeCNAME = 5
	typeAAAA  = 28

	headerSize = 24
	pageSize   = 1000
)

type directory struct {
	config   config.Provider
	password string
}

func New(p config.Provider, password string) discovery.Provider {
	return &directory{config: p, password: password}
}

func (d *directory) Records(ctx context.Context) ([]discovery.Record, error) {
	// An empty password would be an anonymous bind.
	if d.password == "" {
		return nil, errors.New("no password is set")
	}
	conn, err := d.dial()
	if err != nil {
		return nil, err
	}
	defer func() { _ = conn.Close() }()
	defer context.AfterFunc(ctx, func() { _ = conn.Close() })()

	if err := conn.Bind(d.config.BindDN, d.password); err != nil {
		return nil, fmt.Errorf("bind: %w", err)
	}
	root, err := conn.Search(ldap.NewSearchRequest("", ldap.ScopeBaseObject, ldap.NeverDerefAliases, 0, 0, false,
		"(objectClass=*)", []string{"defaultNamingContext", "rootDomainNamingContext"}, nil))
	if err != nil || len(root.Entries) != 1 {
		return nil, fmt.Errorf("read root DSE: %w", err)
	}
	domain := root.Entries[0].GetAttributeValue("defaultNamingContext")
	forest := root.Entries[0].GetAttributeValue("rootDomainNamingContext")
	partitions := []string{
		"CN=MicrosoftDNS,DC=DomainDnsZones," + domain,
		"CN=MicrosoftDNS,DC=ForestDnsZones," + forest,
		"CN=MicrosoftDNS,CN=System," + domain,
	}

	var records []discovery.Record
	for _, zone := range d.config.Zones {
		found := false
		for _, partition := range partitions {
			res, err := conn.SearchWithPaging(ldap.NewSearchRequest(
				"DC="+ldap.EscapeDN(zone)+","+partition, ldap.ScopeSingleLevel, ldap.NeverDerefAliases, 0, 0, false,
				"(objectClass=dnsNode)", []string{"name", "dnsRecord", "dNSTombstoned"}, nil), pageSize)
			if ldap.IsErrorWithCode(err, ldap.LDAPResultNoSuchObject) {
				continue
			}
			if err != nil {
				return nil, fmt.Errorf("search zone %s: %w", zone, err)
			}
			found = true
			for _, e := range res.Entries {
				if strings.EqualFold(e.GetAttributeValue("dNSTombstoned"), "TRUE") {
					continue
				}
				if name, ok := hostname(e.GetAttributeValue("name"), zone, e.GetRawAttributeValues("dnsRecord")); ok {
					records = append(records, discovery.Record{Name: name})
				}
			}
		}
		if !found {
			return nil, fmt.Errorf("zone %s not found", zone)
		}
	}
	return records, nil
}

func (d *directory) dial() (*ldap.Conn, error) {
	u, err := url.Parse(d.config.Address)
	if err != nil || u.Scheme != "ldaps" {
		return nil, errors.New("only ldaps:// is supported")
	}
	tlsConfig := &tls.Config{ServerName: u.Hostname(), MinVersion: tls.VersionTLS12}
	if d.config.CACert != "" {
		tlsConfig.RootCAs = x509.NewCertPool()
		tlsConfig.RootCAs.AppendCertsFromPEM([]byte(d.config.CACert))
	}
	conn, err := ldap.DialURL(d.config.Address,
		ldap.DialWithTLSConfig(tlsConfig), ldap.DialWithDialer(&net.Dialer{Timeout: 10 * time.Second}))
	if err != nil {
		return nil, err
	}
	conn.SetTimeout(30 * time.Second)
	return conn, nil
}

// hostname returns the name of a DNS node that has an address or alias record.
func hostname(node, zone string, records [][]byte) (string, bool) {
	if node == "" || node == "*" || strings.HasPrefix(node, "*.") {
		return "", false
	}
	for _, r := range records {
		switch recordType(r) {
		case typeA, typeAAAA, typeCNAME:
			if node == "@" {
				return zone, true
			}
			return node + "." + zone, true
		}
	}
	return "", false
}

// recordType reads a dnsRecord value ([MS-DNSP] 2.3.2.2). It returns 0, the
// type of a tombstone, for a malformed one.
func recordType(b []byte) uint16 {
	if len(b) < headerSize || int(binary.LittleEndian.Uint16(b)) != len(b)-headerSize {
		return 0
	}
	return binary.LittleEndian.Uint16(b[2:])
}
