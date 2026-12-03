package tunnel

import (
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"

	"goproxy/utils"
)

const (
	serverRole    byte = 4
	clientRole    byte = 5
	maxFieldBytes      = 8192
)

// smux also returns its underlying read error from a stream. Preserve the
// distinction between a registration ending and the peer finishing one header.
type registrationConn struct{ net.Conn }

func (c registrationConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if err == io.EOF {
		err = fmt.Errorf("bridge registration ended: %w", err)
	}
	return n, err
}

func newTunnelID() (string, error) {
	var data [20]byte
	if _, err := rand.Read(data[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(data[:]), nil
}

func writeFields(writer io.Writer, prefix []byte, fields ...string) error {
	packet := prefix
	for _, field := range fields {
		if len(field) == 0 || len(field) > maxFieldBytes {
			return fmt.Errorf("invalid tunnel field length %d", len(field))
		}
		packet = binary.LittleEndian.AppendUint64(packet, uint64(len(field)))
		packet = append(packet, field...)
	}
	return utils.WriteFull(writer, packet)
}

func readField(reader io.Reader) (string, error) {
	var header [8]byte
	if _, err := io.ReadFull(reader, header[:]); err != nil {
		return "", err
	}
	length := binary.LittleEndian.Uint64(header[:])
	if length == 0 || length > maxFieldBytes {
		return "", fmt.Errorf("invalid tunnel field length %d", length)
	}
	value := make([]byte, int(length))
	_, err := io.ReadFull(reader, value)
	return string(value), err
}

type registration struct {
	role     byte
	key      string
	worker   int
	serverID string
}

func readRegistration(reader io.Reader) (registration, error) {
	var role [1]byte
	if _, err := io.ReadFull(reader, role[:]); err != nil {
		return registration{}, err
	}
	if role[0] != serverRole && role[0] != clientRole {
		return registration{}, fmt.Errorf("unknown tunnel role %d", role[0])
	}
	key, err := readField(reader)
	if err != nil {
		return registration{}, err
	}
	value := registration{role: role[0], key: key}
	if value.role == serverRole {
		value.serverID, err = readField(reader)
		return value, err
	}
	sep := strings.LastIndexByte(key, '-')
	if sep <= 0 {
		return registration{}, fmt.Errorf("missing tunnel worker suffix")
	}
	worker, err := strconv.Atoi(key[sep+1:])
	if err != nil || worker < 1 || strconv.Itoa(worker) != key[sep+1:] {
		return registration{}, fmt.Errorf("invalid tunnel worker suffix")
	}
	value.key, value.worker = key[:sep], worker
	return value, nil
}

func writeStreamHeader(writer io.Writer, protocol, target, serverID string) error {
	id, err := newTunnelID()
	if err != nil {
		return err
	}
	return writeFields(writer, nil, id, protocol+":"+target, serverID)
}

type streamHeader struct {
	id, protocol, target, serverID string
}

func readStreamHeader(reader io.Reader) (streamHeader, error) {
	id, err := readField(reader)
	if err != nil {
		return streamHeader{}, err
	}
	destination, err := readField(reader)
	if err != nil {
		return streamHeader{}, err
	}
	protocol, target, _ := strings.Cut(destination, ":")
	h := streamHeader{id: id, protocol: protocol, target: target}
	serverID, err := readField(reader)
	if err != nil {
		return h, err
	}
	h.serverID = serverID
	switch protocol {
	case "tcp", "udp", "p2t", "p2u":
	default:
		return h, fmt.Errorf("invalid tunnel destination protocol %q", protocol)
	}
	h.target = utils.TunnelBridgeAddress(target)
	host, port, err := net.SplitHostPort(h.target)
	if err != nil || host == "" || port == "" {
		return h, fmt.Errorf("invalid tunnel destination address")
	}
	return h, nil
}

func writeDatagram(writer io.Writer, source string, payload []byte) error {
	return utils.WriteAddressedUDPFrame(writer, source, payload, maxFieldBytes)
}

func readDatagram(reader io.Reader) (string, []byte, error) {
	return utils.ReadAddressedUDPFrame(reader, maxFieldBytes)
}
