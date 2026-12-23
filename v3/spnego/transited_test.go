package spnego

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func collectTransited(client, server, encoded string) (realms []string, err error) {
	for realm, err := range transitedRealms(client, server, encoded) {
		if err != nil {
			return nil, err
		}
		realms = append(realms, realm)
	}
	return realms, nil
}

// The examples of RFC 4120 section 3.3.3.2.
func TestDecodesTheTransitedField(t *testing.T) {
	for encoded, realms := range map[string][]string{
		"EDU,MIT.,ATHENA.,WASHINGTON.EDU,CS.": {"EDU", "MIT.EDU", "ATHENA.MIT.EDU", "WASHINGTON.EDU", "CS.WASHINGTON.EDU"},
		"EDU,MIT.,WASHINGTON.EDU":             {"EDU", "MIT.EDU", "WASHINGTON.EDU"},
		"/COM,/HP,/APOLLO, /COM/DEC":          {"/COM", "/COM/HP", "/COM/HP/APOLLO", "/COM/DEC"},
		"/COM,/HP":                            {"/COM", "/COM/HP"},
		// Quoted: a comma, a backslash, a trailing dot and a leading space.
		`A\,B,C\\D,E\.,\ F`: {"A,B", `C\D`, "E.", " F"},
		"":                  nil,
		"EDU\x00":           {"EDU"}, // MIT has sent C strings
	} {
		decoded, err := collectTransited("CLIENT.TEST", "SERVER.TEST", encoded)
		require.NoError(t, err, encoded)
		require.Equal(t, realms, decoded, encoded)
	}
}

// "A null subfield preceding or following a ',' indicates that all realms
// between the previous realm and the next realm have been traversed."
func TestExpandsNullSubfields(t *testing.T) {
	for _, tc := range []struct{ client, server, encoded, realms string }{
		{"A.B.TEST", "C.TEST", ",", "B.TEST TEST"},
		{"A.B.TEST", "C.D.TEST", ",TEST,", "B.TEST TEST D.TEST"},
		{"ATHENA.MIT.EDU", "TEST", ",EDU,TEST", "MIT.EDU EDU TEST"},
		{"A.TEST", "B.TEST", ",", "TEST"},
		{"SUB.TEST", "TEST", ",", ""},
		// Nothing shared, so each hierarchy is climbed to its top.
		{"A.ONE", "B.TWO", ",", "ONE TWO"},
	} {
		decoded, err := collectTransited(tc.client, tc.server, tc.encoded)
		require.NoError(t, err)
		require.ElementsMatch(t, strings.Fields(tc.realms), decoded, "%+v", tc)
	}
}

func TestRefusesAMalformedTransitedField(t *testing.T) {
	for _, encoded := range []string{`A\`, "A.,B"} {
		_, err := collectTransited("CLIENT.TEST", "SERVER.TEST", encoded)
		require.Error(t, err, "%q", encoded)
	}
}

func TestVetsTransitedRealms(t *testing.T) {
	for _, tc := range []struct {
		name, client, server, encoded string
		extra                         []string
		refused                       string
	}{
		{name: "parent of both", client: "A.CORP.TEST", server: "B.CORP.TEST", encoded: "CORP.TEST"},
		{name: "above the shared parent", client: "A.CORP.TEST", server: "B.CORP.TEST", encoded: "TEST", refused: "TEST"},
		{name: "above the server", client: "SALES.CORP.TEST", server: "CORP.TEST", encoded: "TEST", refused: "TEST"},
		{name: "above the client", client: "CORP.TEST", server: "SALES.CORP.TEST", encoded: "TEST", refused: "TEST"},
		{name: "a sibling", client: "A.CORP.TEST", server: "B.CORP.TEST", encoded: "C.CORP.TEST", refused: "C.CORP.TEST"},
		{name: "a name that only ends alike", client: "A.CORP.TEST", server: "B.CORP.TEST", encoded: "EVILCORP.TEST", refused: "EVILCORP.TEST"},
		{name: "realm names are case sensitive", client: "A.CORP.TEST", server: "B.CORP.TEST", encoded: "corp.test", refused: "corp.test"},
		{name: "one bad among good", client: "A.CORP.TEST", server: "B.CORP.TEST", encoded: "CORP.TEST,ROGUE.TEST", refused: "ROGUE.TEST"},
		{name: "one bad in a gap", client: "A.CORP.TEST", server: "B.CORP.TEST", encoded: "ROOT.ORG,,CORP.TEST", extra: []string{"ROOT.ORG"}, refused: "ORG"},
		{name: "a gap on the path", client: "A.X.CORP.TEST", server: "B.CORP.TEST", encoded: ","},
		{name: "a forest root beside both trees", client: "CONTOSO.TEST", server: "FABRIKAM.EXAMPLE", encoded: "ROOT.CORP", refused: "ROOT.CORP"},
		{name: "the same, listed", client: "CONTOSO.TEST", server: "FABRIKAM.EXAMPLE", encoded: "ROOT.CORP", extra: []string{"ROOT.CORP"}},
		{name: "X.500 names are never on a domain path", client: "A.TEST", server: "TEST", encoded: "/COM/HP", refused: "/COM/HP"},
	} {
		realm, err := vetTransited(tc.client, tc.server, tc.encoded, tc.extra)
		require.NoError(t, err, tc.name)
		require.Equal(t, tc.refused, realm, tc.name)
	}
}

func TestReportsATransitedFieldItCannotRead(t *testing.T) {
	_, err := vetTransited("A.TEST", "TEST", `A\`, nil)
	require.ErrorIs(t, err, errTransitedEncoding)
}
