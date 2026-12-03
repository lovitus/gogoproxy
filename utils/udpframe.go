package utils

import (
	"encoding/binary"
	"fmt"
	"io"
)

func WriteUDPFrame(w io.Writer, payload []byte) error {
	if len(payload) > 65535 {
		return fmt.Errorf("UDP payload too large: %d", len(payload))
	}
	var header [2]byte
	binary.BigEndian.PutUint16(header[:], uint16(len(payload)))
	if err := WriteFull(w, header[:]); err != nil {
		return err
	}
	return WriteFull(w, payload)
}

func ReadUDPFrame(r io.Reader) ([]byte, error) {
	var header [2]byte
	if _, err := io.ReadFull(r, header[:]); err != nil {
		return nil, err
	}
	n := int(binary.BigEndian.Uint16(header[:]))
	payload := make([]byte, n)
	if err := readUDPFrameField(r, payload); err != nil {
		return nil, err
	}
	return payload, nil
}

// WriteAddressedUDPFrame writes the source endpoint and one datagram in the
// little-endian format used by the v15.2 TCP and UDP forwarding commands.
func WriteAddressedUDPFrame(w io.Writer, source string, body []byte, sourceLimit int) error {
	if len(source) == 0 || len(source) > min(sourceLimit, 65535) || len(body) > 65535 {
		return fmt.Errorf("invalid UDP frame lengths: source %d, payload %d", len(source), len(body))
	}
	frame := make([]byte, 0, 4+len(source)+len(body))
	frame = binary.LittleEndian.AppendUint16(frame, uint16(len(source)))
	frame = append(frame, source...)
	frame = binary.LittleEndian.AppendUint16(frame, uint16(len(body)))
	return WriteFull(w, append(frame, body...))
}

func ReadAddressedUDPFrame(r io.Reader, sourceLimit int) (string, []byte, error) {
	var header [2]byte
	if _, err := io.ReadFull(r, header[:]); err != nil {
		return "", nil, err
	}
	n := int(binary.LittleEndian.Uint16(header[:]))
	if n == 0 || n > sourceLimit {
		return "", nil, fmt.Errorf("invalid UDP source length %d", n)
	}
	source := make([]byte, n)
	if err := readUDPFrameField(r, source); err != nil {
		return "", nil, err
	}
	if err := readUDPFrameField(r, header[:]); err != nil {
		return "", nil, err
	}
	payload := make([]byte, int(binary.LittleEndian.Uint16(header[:])))
	if err := readUDPFrameField(r, payload); err != nil {
		return "", nil, err
	}
	return string(source), payload, nil
}

// After the first length field, EOF always means an incomplete frame.
func readUDPFrameField(r io.Reader, b []byte) error {
	_, err := io.ReadFull(r, b)
	if err == io.EOF {
		return io.ErrUnexpectedEOF
	}
	return err
}
