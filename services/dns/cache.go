package dns

import (
	"bytes"
	"crypto/md5"
	"encoding/binary"
	"strconv"
	"strings"
	"sync"
	"time"

	mdns "github.com/miekg/dns"
	"goproxy/utils"
)

// Larger datagrams are forwarded normally. Together with the LRU capacity
// this limits retained packet data to 16 MiB per service.
const (
	maxCachedPacket = 4096
	maxCacheEntries = 4096
)

type queryKey struct {
	digest   [md5.Size]byte
	question mdns.Question
}

type cachedReply struct {
	packet   []byte
	renewFor time.Duration
	mu       sync.Mutex
	expires  time.Time
	saved    time.Time // expiration last checkpointed by this process
}

func dnsQueryKey(req *mdns.Msg, size int) (queryKey, bool) {
	if size > maxCachedPacket || req.Response || req.Truncated || req.Opcode != mdns.OpcodeQuery || len(req.Question) != 1 ||
		len(req.Answer) != 0 || len(req.Ns) != 0 || len(req.Extra) > 1 {
		return queryKey{}, false
	}
	switch req.Question[0].Qtype {
	case mdns.TypeAXFR, mdns.TypeIXFR, mdns.TypeTKEY, mdns.TypeTSIG:
		return queryKey{}, false
	}
	// The v15.2 cache.dat index uses the rendered request with ID zero.
	// Include the actual question in every lookup, including disk imports.
	header := req.MsgHdr
	header.Id = 0
	question := req.Question[0]
	qtext := question.String()
	// miekg/dns v1.1.4 rendered these later mnemonics as numeric types.
	switch question.Qtype {
	case mdns.TypeAMTRELAY, mdns.TypeAPL, mdns.TypeHTTPS, mdns.TypeIPSECKEY,
		mdns.TypeNXNAME, mdns.TypeRESINFO, mdns.TypeSVCB, mdns.TypeZONEMD:
		qtext = strings.TrimSuffix(qtext, mdns.Type(question.Qtype).String()) + "TYPE" + strconv.Itoa(int(question.Qtype))
	}
	text := header.String() + " QUERY: 1, ANSWER: 0, AUTHORITY: 0, ADDITIONAL: " +
		strconv.Itoa(len(req.Extra)) + "\n\n;; QUESTION SECTION:\n" + qtext + "\n"
	if len(req.Extra) == 1 {
		opt, ok := req.Extra[0].(*mdns.OPT)
		if !ok || opt.Hdr.Name != "." || opt.Hdr.Ttl&^0x8000 != 0 || len(opt.Option) != 0 {
			return queryKey{}, false
		}
		flags := ""
		if opt.Do() {
			flags = "do"
		}
		text += "\n;; ADDITIONAL SECTION:\n\n;; OPT PSEUDOSECTION:\n; EDNS: version 0; flags: " +
			flags + "; udp: " + strconv.Itoa(int(opt.UDPSize())) + "\n"
	}
	question.Name = strings.ToLower(question.Name)
	return queryKey{md5.Sum([]byte(text)), question}, true
}

func cacheableResponse(packet []byte) (*mdns.Msg, bool) {
	msg := new(mdns.Msg)
	if len(packet) > maxCachedPacket || utils.UnpackDNSMessage(packet, msg) != nil || !msg.Response || msg.Truncated ||
		msg.Opcode != mdns.OpcodeQuery || len(msg.Question) != 1 || (msg.Rcode != mdns.RcodeSuccess && msg.Rcode != mdns.RcodeNameError) {
		return nil, false
	}
	for _, rr := range msg.Extra {
		switch r := rr.(type) {
		case *mdns.OPT:
			if r.Version() != 0 || len(r.Option) != 0 {
				return nil, false
			}
		case *mdns.TSIG, *mdns.SIG, *mdns.TKEY:
			return nil, false
		}
	}
	return msg, true
}

func newCachedReply(msg *mdns.Msg, packet []byte, ttl time.Duration) *cachedReply {
	// v15.2 uses the configured lifetime for positive answers. With zero
	// configured it uses the first RR's TTL, falling back to 300 seconds.
	// The lifetime of the local entry does not rewrite the RR on the wire.
	if len(msg.Answer) == 0 {
		ttl = 5 * time.Minute
	} else if ttl == 0 {
		ttl = time.Duration(msg.Answer[0].Header().Ttl) * time.Second
		if ttl == 0 {
			ttl = 5 * time.Minute
		}
	}
	wire := bytes.Clone(packet)
	binary.BigEndian.PutUint16(wire, 0)
	entry := &cachedReply{packet: wire, expires: time.Now().Add(ttl)}
	if msg.Rcode != mdns.RcodeSuccess || len(msg.Answer) == 0 || msg.AuthenticatedData {
		return entry
	}
	// A local cache hit does not revalidate a DNSSEC signature.
	for _, section := range [...][]mdns.RR{msg.Answer, msg.Ns, msg.Extra} {
		for _, rr := range section {
			if typ := rr.Header().Rrtype; typ == mdns.TypeRRSIG || typ == mdns.TypeSIG {
				return entry
			}
		}
	}
	entry.renewFor = ttl
	return entry
}

func (r *cachedReply) forID(id uint16) []byte {
	r.mu.Lock()
	now := time.Now()
	if !now.Before(r.expires) {
		r.mu.Unlock()
		return nil
	}
	if r.renewFor > 0 {
		r.expires = now.Add(r.renewFor)
	}
	r.mu.Unlock()
	packet := bytes.Clone(r.packet)
	binary.BigEndian.PutUint16(packet, id)
	return packet
}
