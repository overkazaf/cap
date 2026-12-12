package repro

import (
	"bytes"
	"encoding/binary"
	"encoding/xml"
	"errors"
	"fmt"
	"math"
	"strings"
	"time"
	"unicode/utf16"
)

const (
	bplistHeaderLen       = 8
	bplistTrailerLen      = 32
	maxBplistObjects      = 1_000_000
	maxBplistDecodedNodes = 200_000
)

// appleEpoch is Apple CoreFoundation reference date: 2001-01-01T00:00:00Z.
var appleEpoch = time.Date(2001, 1, 1, 0, 0, 0, 0, time.UTC)

type bplistParser struct {
	data              []byte
	offsetIntSize     uint64
	objectRefSize     uint64
	numObjects        uint64
	topObject         uint64
	offsetTableOffset uint64
	visiting          map[uint64]bool
	decodedNodes      int
}

// ParseBinaryPlist parses an Apple binary property list (`bplist00`) whose root
// object is a dictionary (`map[string]any`), with strict bounds, cycle, depth,
// and expansion-bomb checks.
func ParseBinaryPlist(data []byte) (map[string]any, error) {
	val, err := ParseBinaryPlistValue(data)
	if err != nil {
		return nil, err
	}
	root, ok := val.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("bplist: root object is %T, expected dict", val)
	}
	return root, nil
}

// ParseBinaryPlistValue parses any Apple binary property list (`bplist00`)
// root value (dict, array, string, int, real, date, data, bool, null).
func ParseBinaryPlistValue(data []byte) (any, error) {
	if len(data) < bplistHeaderLen+bplistTrailerLen {
		return nil, fmt.Errorf("bplist: input too short (%d bytes)", len(data))
	}
	if !bytes.HasPrefix(data, []byte("bplist0")) {
		return nil, errors.New("bplist: missing bplist00 magic header")
	}

	trailer := data[len(data)-bplistTrailerLen:]
	offsetIntSize := uint64(trailer[6])
	objectRefSize := uint64(trailer[7])
	numObjects := binary.BigEndian.Uint64(trailer[8:16])
	topObject := binary.BigEndian.Uint64(trailer[16:24])
	offsetTableOffset := binary.BigEndian.Uint64(trailer[24:32])

	if !isValidBplistIntSize(offsetIntSize) {
		return nil, fmt.Errorf("bplist: invalid offsetIntSize %d", offsetIntSize)
	}
	if !isValidBplistIntSize(objectRefSize) {
		return nil, fmt.Errorf("bplist: invalid objectRefSize %d", objectRefSize)
	}
	if numObjects == 0 || numObjects > maxBplistObjects {
		return nil, fmt.Errorf("bplist: numObjects %d out of range [1, %d]", numObjects, maxBplistObjects)
	}
	if topObject >= numObjects {
		return nil, fmt.Errorf("bplist: topObject %d >= numObjects %d", topObject, numObjects)
	}

	trailerStart := uint64(len(data) - bplistTrailerLen)
	if offsetTableOffset < bplistHeaderLen || offsetTableOffset >= trailerStart {
		return nil, fmt.Errorf("bplist: offsetTableOffset %d out of bounds [%d, %d)", offsetTableOffset, bplistHeaderLen, trailerStart)
	}
	availTable := trailerStart - offsetTableOffset
	if numObjects > availTable/offsetIntSize {
		return nil, fmt.Errorf("bplist: offset table (%d * %d bytes) overflows available %d bytes", numObjects, offsetIntSize, availTable)
	}

	p := &bplistParser{
		data:              data,
		offsetIntSize:     offsetIntSize,
		objectRefSize:     objectRefSize,
		numObjects:        numObjects,
		topObject:         topObject,
		offsetTableOffset: offsetTableOffset,
		visiting:          make(map[uint64]bool),
	}
	return p.decodeObjectRef(topObject, 0)
}

func isValidBplistIntSize(n uint64) bool {
	return n == 1 || n == 2 || n == 4 || n == 8
}

func readBEUint(buf []byte) uint64 {
	var v uint64
	for _, b := range buf {
		v = (v << 8) | uint64(b)
	}
	return v
}

func (p *bplistParser) objectOffset(ref uint64) (uint64, error) {
	if ref >= p.numObjects {
		return 0, fmt.Errorf("bplist: object ref %d out of range (numObjects=%d)", ref, p.numObjects)
	}
	pos := p.offsetTableOffset + ref*p.offsetIntSize
	end := pos + p.offsetIntSize
	if end > uint64(len(p.data)-bplistTrailerLen) {
		return 0, fmt.Errorf("bplist: offset table entry %d out of bounds", ref)
	}
	off := readBEUint(p.data[pos:end])
	if off < bplistHeaderLen || off >= p.offsetTableOffset {
		return 0, fmt.Errorf("bplist: object %d offset %d out of object region [%d, %d)", ref, off, bplistHeaderLen, p.offsetTableOffset)
	}
	return off, nil
}

func (p *bplistParser) readLength(objInfo byte, pos uint64) (uint64, uint64, error) {
	if objInfo != 0x0f {
		return uint64(objInfo), pos, nil
	}
	if pos >= p.offsetTableOffset {
		return 0, pos, errors.New("bplist: truncated extended length marker")
	}
	marker := p.data[pos]
	if (marker >> 4) != 0x1 {
		return 0, pos, fmt.Errorf("bplist: expected integer marker 0x1? for extended length, got 0x%02x", marker)
	}
	pow := marker & 0x0f
	if pow > 3 {
		return 0, pos, fmt.Errorf("bplist: extended length int byte width 2^%d unsupported", pow)
	}
	byteLen := uint64(1) << pow
	pos++
	if byteLen > p.offsetTableOffset-pos {
		return 0, pos, errors.New("bplist: truncated extended length integer")
	}
	val := readBEUint(p.data[pos : pos+byteLen])
	return val, pos + byteLen, nil
}

func (p *bplistParser) decodeObjectRef(ref uint64, depth int) (any, error) {
	if depth > maxPlistDepth {
		return nil, fmt.Errorf("bplist: nesting depth exceeds %d", maxPlistDepth)
	}
	if p.visiting[ref] {
		return nil, fmt.Errorf("bplist: cycle detected at object ref %d", ref)
	}
	p.decodedNodes++
	if p.decodedNodes > maxBplistDecodedNodes {
		return nil, fmt.Errorf("bplist: decoded node count exceeds safety cap %d", maxBplistDecodedNodes)
	}

	off, err := p.objectOffset(ref)
	if err != nil {
		return nil, err
	}

	p.visiting[ref] = true
	defer delete(p.visiting, ref)

	marker := p.data[off]
	objType := marker >> 4
	objInfo := marker & 0x0f
	pos := off + 1

	switch objType {
	case 0x0: // singleton: null, false, true, fill
		switch objInfo {
		case 0x00, 0x0f:
			return nil, nil
		case 0x08:
			return false, nil
		case 0x09:
			return true, nil
		default:
			return nil, fmt.Errorf("bplist: unsupported singleton marker 0x%02x", marker)
		}

	case 0x1: // integer (1, 2, 4, 8, or 16 bytes BE)
		if objInfo > 4 {
			return nil, fmt.Errorf("bplist: integer width 2^%d unsupported", objInfo)
		}
		byteLen := uint64(1) << objInfo
		if byteLen > p.offsetTableOffset-pos {
			return nil, errors.New("bplist: truncated integer")
		}
		if byteLen == 16 {
			// 128-bit signed integer; return lower 64 bits (standard int64 representation).
			return int64(binary.BigEndian.Uint64(p.data[pos+8 : pos+16])), nil
		}
		raw := readBEUint(p.data[pos : pos+byteLen])
		if byteLen == 8 {
			return int64(raw), nil
		}
		return int64(raw), nil

	case 0x2: // real (4-byte float32 or 8-byte float64 BE)
		switch objInfo {
		case 2:
			if 4 > p.offsetTableOffset-pos {
				return nil, errors.New("bplist: truncated float32")
			}
			return float64(math.Float32frombits(binary.BigEndian.Uint32(p.data[pos : pos+4]))), nil
		case 3:
			if 8 > p.offsetTableOffset-pos {
				return nil, errors.New("bplist: truncated float64")
			}
			return math.Float64frombits(binary.BigEndian.Uint64(p.data[pos : pos+8])), nil
		default:
			return nil, fmt.Errorf("bplist: unsupported real width 2^%d", objInfo)
		}

	case 0x3: // date (8-byte float64 BE seconds since 2001-01-01T00:00:00Z)
		if objInfo != 3 || 8 > p.offsetTableOffset-pos {
			return nil, errors.New("bplist: invalid or truncated date object")
		}
		sec := math.Float64frombits(binary.BigEndian.Uint64(p.data[pos : pos+8]))
		if math.IsNaN(sec) || math.IsInf(sec, 0) {
			return appleEpoch, nil
		}
		whole, frac := math.Modf(sec)
		return appleEpoch.Add(time.Duration(whole)*time.Second + time.Duration(frac*1e9)*time.Nanosecond).UTC(), nil

	case 0x4: // raw data ([]byte)
		length, nextPos, err := p.readLength(objInfo, pos)
		if err != nil {
			return nil, err
		}
		if length > p.offsetTableOffset-nextPos {
			return nil, fmt.Errorf("bplist: data length %d overflows object region", length)
		}
		out := make([]byte, length)
		copy(out, p.data[nextPos:nextPos+length])
		return out, nil

	case 0x5: // ASCII string
		length, nextPos, err := p.readLength(objInfo, pos)
		if err != nil {
			return nil, err
		}
		if length > p.offsetTableOffset-nextPos {
			return nil, fmt.Errorf("bplist: ASCII string length %d overflows object region", length)
		}
		return string(p.data[nextPos : nextPos+length]), nil

	case 0x6: // UTF-16BE string (length is in UTF-16 code units)
		charCount, nextPos, err := p.readLength(objInfo, pos)
		if err != nil {
			return nil, err
		}
		if charCount > (p.offsetTableOffset-nextPos)/2 {
			return nil, fmt.Errorf("bplist: UTF-16 string length %d overflows object region", charCount)
		}
		units := make([]uint16, charCount)
		for i := uint64(0); i < charCount; i++ {
			units[i] = binary.BigEndian.Uint16(p.data[nextPos+i*2 : nextPos+i*2+2])
		}
		return string(utf16.Decode(units)), nil

	case 0x8: // UID (objInfo+1 bytes BE)
		byteLen := uint64(objInfo) + 1
		if byteLen > 8 || byteLen > p.offsetTableOffset-pos {
			return nil, errors.New("bplist: invalid or truncated UID")
		}
		return readBEUint(p.data[pos : pos+byteLen]), nil

	case 0xA, 0xC: // array or set
		count, nextPos, err := p.readLength(objInfo, pos)
		if err != nil {
			return nil, err
		}
		if count > (p.offsetTableOffset-nextPos)/p.objectRefSize {
			return nil, fmt.Errorf("bplist: array count %d overflows object region", count)
		}
		arr := make([]any, 0, count)
		for i := uint64(0); i < count; i++ {
			refOff := nextPos + i*p.objectRefSize
			elemRef := readBEUint(p.data[refOff : refOff+p.objectRefSize])
			val, err := p.decodeObjectRef(elemRef, depth+1)
			if err != nil {
				return nil, err
			}
			arr = append(arr, val)
		}
		return arr, nil

	case 0xD: // dict
		count, nextPos, err := p.readLength(objInfo, pos)
		if err != nil {
			return nil, err
		}
		if count > (p.offsetTableOffset-nextPos)/(2*p.objectRefSize) {
			return nil, fmt.Errorf("bplist: dict count %d overflows object region", count)
		}
		dict := make(map[string]any, count)
		valsStart := nextPos + count*p.objectRefSize
		for i := uint64(0); i < count; i++ {
			keyOff := nextPos + i*p.objectRefSize
			valOff := valsStart + i*p.objectRefSize
			keyRef := readBEUint(p.data[keyOff : keyOff+p.objectRefSize])
			valRef := readBEUint(p.data[valOff : valOff+p.objectRefSize])

			kVal, err := p.decodeObjectRef(keyRef, depth+1)
			if err != nil {
				return nil, err
			}
			vVal, err := p.decodeObjectRef(valRef, depth+1)
			if err != nil {
				return nil, err
			}
			keyStr, ok := kVal.(string)
			if !ok {
				keyStr = fmt.Sprint(kVal)
			}
			dict[keyStr] = vVal
		}
		return dict, nil

	default:
		return nil, fmt.Errorf("bplist: unsupported object marker 0x%02x at offset %d", marker, off)
	}
}

// ParseMobileProvision extracts the XML plist embedded inside an Apple
// `embedded.mobileprovision` CMS/PKCS#7 blob (between `<plist` and `</plist>`)
// and surfaces structured Entitlements and provisioning profile metadata.
func ParseMobileProvision(data []byte) (*IOSEntitlements, error) {
	startIdx := bytes.Index(data, []byte("<plist"))
	if startIdx < 0 {
		return nil, errors.New("mobileprovision: embedded <plist> not found")
	}
	endTag := []byte("</plist>")
	relEnd := bytes.Index(data[startIdx:], endTag)
	if relEnd < 0 {
		return nil, errors.New("mobileprovision: closing </plist> tag not found")
	}
	xmlSlice := data[startIdx : startIdx+relEnd+len(endTag)]

	dec := xml.NewDecoder(bytes.NewReader(xmlSlice))
	rootDict, err := parseXMLPlistRoot(dec)
	if err != nil {
		return nil, fmt.Errorf("mobileprovision: parse XML plist: %w", err)
	}

	ent := &IOSEntitlements{
		AppIDName:       plistString(rootDict["AppIDName"]),
		TeamName:        plistString(rootDict["TeamName"]),
		ProfileName:     plistString(rootDict["Name"]),
		TeamIdentifiers: plistStringSlice(rootDict["TeamIdentifier"]),
	}

	if entDict, ok := rootDict["Entitlements"].(map[string]any); ok {
		ent.Raw = entDict
		ent.ApplicationID = plistString(entDict["application-identifier"])
		if ent.ApplicationID == "" {
			ent.ApplicationID = plistString(entDict["com.apple.application-identifier"])
		}
		if allow, ok := entDict["get-task-allow"].(bool); ok {
			ent.GetTaskAllow = allow
		}
		ent.APSEnvironment = plistString(entDict["aps-environment"])
		ent.KeychainAccessGroups = plistStringSlice(entDict["keychain-access-groups"])
		ent.AppGroups = plistStringSlice(entDict["com.apple.security.application-groups"])
		ent.AssociatedDomains = plistStringSlice(entDict["com.apple.developer.associated-domains"])
	}

	return ent, nil
}

func plistStringSlice(v any) []string {
	arr, ok := v.([]any)
	if !ok || len(arr) == 0 {
		return nil
	}
	set := make(map[string]bool, len(arr))
	for _, item := range arr {
		if s := strings.TrimSpace(plistString(item)); s != "" {
			set[s] = true
		}
	}
	if len(set) == 0 {
		return nil
	}
	return sortedKeys(set)
}
