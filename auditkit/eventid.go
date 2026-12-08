package auditkit

import (
	"crypto/rand"
	"crypto/sha1" //nolint:gosec // UUIDv5 is defined over SHA-1; it names events, it does not protect them.
	"encoding/binary"
	"encoding/hex"
	"time"
)

var eventIDNamespace = [16]byte{0x8b, 0x2f, 0x9a, 0x14, 0x3c, 0x7d, 0x4e, 0x6b, 0x9a, 0x1f, 0x2d, 0x3c, 0x4e, 0x5f, 0x6a, 0x7b}

// NewEventID returns a UUIDv7 string, as schema.new_event_id does.
func NewEventID() string {
	var u, ms [16]byte
	_, _ = rand.Read(u[6:])
	binary.BigEndian.PutUint64(ms[:8], uint64(time.Now().UnixMilli())) //nolint:gosec // a real clock is after 1970.
	copy(u[:6], ms[2:8])
	u[6] = 0x70 | u[6]&0x0f
	u[8] = 0x80 | u[8]&0x3f
	return formatUUID(u)
}

// DeriveEventID returns the UUIDv5 of key in the kit's namespace, as
// schema.derive_event_id does, so a retried emit of the same fact keeps its ID.
func DeriveEventID(key string) string {
	h := sha1.New() //nolint:gosec // see the import.
	h.Write(eventIDNamespace[:])
	h.Write([]byte(key))
	var u [16]byte
	copy(u[:], h.Sum(nil))
	u[6] = 0x50 | u[6]&0x0f
	u[8] = 0x80 | u[8]&0x3f
	return formatUUID(u)
}

func formatUUID(u [16]byte) string {
	var buf [36]byte
	hex.Encode(buf[0:8], u[0:4])
	buf[8] = '-'
	hex.Encode(buf[9:13], u[4:6])
	buf[13] = '-'
	hex.Encode(buf[14:18], u[6:8])
	buf[18] = '-'
	hex.Encode(buf[19:23], u[8:10])
	buf[23] = '-'
	hex.Encode(buf[24:], u[10:])
	return string(buf[:])
}
