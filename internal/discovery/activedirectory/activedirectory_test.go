package activedirectory

import (
	"encoding/hex"
	"testing"
)

// dnsRecord values as Active Directory stores them: data length, type, the rest
// of the 24-byte header, then the data.
const (
	rest = "05f00000" + "b6000000" + "00000e10" + "00000000" + "00000000"

	aRecord     = "0400" + "0100" + rest + "0a000005"
	cnameRecord = "1300" + "0500" + rest + "110303776562076578616d706c6503636f6d00"
	aaaaRecord  = "1000" + "1c00" + rest + "20010db8000000000000000000000001"
	nsRecord    = "1300" + "0200" + rest + "110303646331076578616d706c6503636f6d00"
	tombstone   = "0800" + "0000" + rest + "0000000000000000"
)

func decode(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestRecordType(t *testing.T) {
	for in, want := range map[string]uint16{
		aRecord: typeA, cnameRecord: typeCNAME, aaaaRecord: typeAAAA, nsRecord: 2, tombstone: 0,
		"": 0, "04000100": 0, aRecord[:len(aRecord)-2]: 0,
	} {
		if got := recordType(decode(t, in)); got != want {
			t.Errorf("recordType(%s) = %d, want %d", in, got, want)
		}
	}
}

func TestHostname(t *testing.T) {
	a := decode(t, aRecord)
	tests := []struct {
		node, record, want string
	}{
		{"web", aRecord, "web.example.com"},
		{"a.b", cnameRecord, "a.b.example.com"},
		{"@", aaaaRecord, "example.com"},
		{"*", aRecord, ""},
		{"*.apps", aRecord, ""},
		{"ns", nsRecord, ""},
		{"old", tombstone, ""},
	}
	for _, tt := range tests {
		got, ok := hostname(tt.node, "example.com", [][]byte{decode(t, tt.record)})
		if got != tt.want || ok != (tt.want != "") {
			t.Errorf("hostname(%q) = %q, %v", tt.node, got, ok)
		}
	}
	if _, ok := hostname("mixed", "z", [][]byte{decode(t, nsRecord), a}); !ok {
		t.Error("node with several records skipped")
	}
}
