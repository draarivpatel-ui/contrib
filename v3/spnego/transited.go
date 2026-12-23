package spnego

import (
	"errors"
	"iter"
	"slices"
	"strings"
)

// transitedDomainX500 is DOMAIN-X500-COMPRESS, the only encoding registered.
const transitedDomainX500 = 1

var errTransitedEncoding = errors.New("the transited field does not decode")

// vetTransited names the first realm in a ticket's transited field that had no
// business there, or "" when each lies between the client's realm and this one
// in the domain hierarchy or is among extra. RFC 4120 section 2.7 leaves this
// to the service when the KDC does not say it has done so.
func vetTransited(client, server, encoded string, extra []string) (string, error) {
	expected := hierarchy(client, server)
	for realm, err := range transitedRealms(client, server, encoded) {
		if err != nil {
			return "", err
		}
		if !slices.Contains(expected, realm) && !slices.Contains(extra, realm) {
			return realm, nil
		}
	}
	return "", nil
}

// transitedRealms decodes the transited field, RFC 4120 section 3.3.3.2. An
// empty name stands for every realm between its neighbours, where the client's
// realm comes before the first name and the server's after the last.
//
// One at a time, because names abbreviate each other: the field can spell out
// to the square of its length, and the first bad realm ends the matter.
func transitedRealms(client, server, encoded string) iter.Seq2[string, error] {
	return func(yield func(string, error) bool) {
		encoded := strings.TrimSuffix(encoded, "\x00") // MIT has sent C strings
		neighbour, previous, gap := client, "", false
		fill := func(next string) bool {
			if !gap {
				return true
			}
			for _, realm := range between(neighbour, next) {
				if !yield(realm, nil) {
					return false
				}
			}
			return true
		}
		for more := encoded != ""; more; {
			var name string
			var err error
			if name, encoded, more, err = nextTransited(encoded, previous); err != nil {
				yield("", err)
				return
			}
			if name == "" {
				gap = true
				continue
			}
			if !fill(name) || !yield(name, nil) {
				return
			}
			neighbour, previous, gap = name, name, false
		}
		fill(server)
	}
}

// nextTransited reads one name and spells it out: a name ending in "." goes in
// front of the previous one and a name beginning with "/" behind it, unless the
// character is quoted by a "\" or, for the "/", set apart by a space.
func nextTransited(encoded, previous string) (name, rest string, more bool, err error) {
	unspaced := strings.TrimPrefix(encoded, " ")
	behind := strings.HasPrefix(encoded, "/")
	inFront := false
	var b strings.Builder
	i := 0
	for ; i < len(unspaced) && unspaced[i] != ','; i++ {
		inFront = unspaced[i] == '.'
		if unspaced[i] == '\\' {
			if i++; i == len(unspaced) {
				return "", "", false, errTransitedEncoding
			}
		}
		b.WriteByte(unspaced[i])
	}
	name = b.String()
	switch {
	case inFront && previous == "":
		return "", "", false, errTransitedEncoding
	case inFront:
		name += previous
	case behind:
		name = previous + name
	}
	if i == len(unspaced) {
		return name, "", false, nil
	}
	return name, unspaced[i+1:], true, nil
}

// hierarchy lists the realms from one to another, both included: up the domain
// tree to the nearest shared parent, or to the top without one, and down again.
func hierarchy(from, to string) []string {
	up, down := withParents(from), withParents(to)
	for i, realm := range up {
		if j := slices.Index(down, realm); j >= 0 {
			return append(up[:i+1], down[:j]...)
		}
	}
	return append(up, down...)
}

// between is hierarchy without its ends.
func between(from, to string) []string {
	return slices.DeleteFunc(hierarchy(from, to), func(realm string) bool { return realm == from || realm == to })
}

// withParents lists a realm and every domain above it, nearest first.
func withParents(realm string) []string {
	realms := []string{realm}
	for {
		_, parent, found := strings.Cut(realm, ".")
		if !found {
			return realms
		}
		realms = append(realms, parent)
		realm = parent
	}
}
