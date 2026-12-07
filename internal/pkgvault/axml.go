package pkgvault

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/binary"
	"encoding/xml"
	"io"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf16"
)

const (
	maxManifestReadBytes  = 4 << 20 // 4 MiB bound for AndroidManifest.xml
	maxAXMLStringBytes    = 64 << 10
	axmlResXMLType        = 0x0003
	axmlResStringPoolType = 0x0001
	axmlResXMLResourceMap = 0x0180
	axmlResXMLStartElem   = 0x0102
	axmlStringPoolUTF8    = 1 << 8

	axmlTypeReference = 0x01
	axmlTypeString    = 0x03
	axmlTypeIntDec    = 0x10
	axmlTypeIntHex    = 0x11

	// Standard Android framework attribute resource IDs.
	androidAttrLabel            uint32 = 0x01010001
	androidAttrMinSDKVersion    uint32 = 0x0101020c
	androidAttrVersionCode      uint32 = 0x0101021b
	androidAttrVersionName      uint32 = 0x0101021c
	androidAttrTargetSDKVersion uint32 = 0x01010270
	androidAttrVersionCodeMajor uint32 = 0x01010576

	aapt2LabelTimeout = 3 * time.Second
)

var (
	aapt2LabelRe = regexp.MustCompile(`application-label(?:-zh-CN|-en)?:'([^']+)'`)
)

// androidManifestMeta holds key fields parsed from AndroidManifest.xml.
type androidManifestMeta struct {
	PackageName string
	AppLabel    string
	VersionName string
	VersionCode string
	MinSDK      string
	TargetSDK   string
}

func parseAndroidManifestZipFile(f *zip.File) androidManifestMeta {
	if f == nil {
		return androidManifestMeta{}
	}
	rc, err := f.Open()
	if err != nil {
		return androidManifestMeta{}
	}
	defer rc.Close()

	data, err := io.ReadAll(io.LimitReader(rc, maxManifestReadBytes))
	if err != nil || len(data) == 0 {
		return androidManifestMeta{}
	}
	return parseAndroidManifestBytes(data)
}

func parseAndroidManifestBytes(data []byte) androidManifestMeta {
	if len(data) < 8 {
		return androidManifestMeta{}
	}
	if binary.LittleEndian.Uint16(data[0:2]) == axmlResXMLType {
		return parseAXMLManifest(data)
	}
	// Plain-text XML fallback (useful for synthetic fixtures or decoded manifests).
	prefix := data
	if len(prefix) > 128 {
		prefix = prefix[:128]
	}
	if bytes.Contains(prefix, []byte("<")) {
		return parsePlainXMLManifest(data)
	}
	return androidManifestMeta{}
}

type axmlStringPool struct {
	chunk        []byte
	headerSize   int
	stringCount  int
	stringsStart int
	isUTF8       bool
}

func (p *axmlStringPool) get(idx int) string {
	if p == nil || idx < 0 || idx >= p.stringCount {
		return ""
	}
	offPos := p.headerSize + idx*4
	if offPos < p.headerSize || offPos+4 > len(p.chunk) {
		return ""
	}
	relOff := uint64(binary.LittleEndian.Uint32(p.chunk[offPos : offPos+4]))
	if relOff > uint64(len(p.chunk)-p.stringsStart) {
		return ""
	}
	pos := p.stringsStart + int(relOff)
	if pos < p.stringsStart || pos >= len(p.chunk) {
		return ""
	}
	if p.isUTF8 {
		return readAXMLUTF8String(p.chunk, pos)
	}
	return readAXMLUTF16String(p.chunk, pos)
}

func parseAXMLManifest(data []byte) androidManifestMeta {
	var meta androidManifestMeta
	if len(data) < 8 {
		return meta
	}
	chunkType := binary.LittleEndian.Uint16(data[0:2])
	headerSize := int(binary.LittleEndian.Uint16(data[2:4]))
	if chunkType != axmlResXMLType || headerSize < 8 || headerSize > len(data) {
		return meta
	}

	var pool *axmlStringPool
	var resMap []uint32

	offset := headerSize
	for offset+8 <= len(data) {
		cType := binary.LittleEndian.Uint16(data[offset : offset+2])
		cHdrSize := int(binary.LittleEndian.Uint16(data[offset+2 : offset+4]))
		cSizeU32 := binary.LittleEndian.Uint32(data[offset+4 : offset+8])
		if cSizeU32 < 8 || uint64(cSizeU32) > uint64(len(data)-offset) {
			break
		}
		cSize := int(cSizeU32)
		chunk := data[offset : offset+cSize]

		switch cType {
		case axmlResStringPoolType:
			pool = parseAXMLStringPool(chunk)
		case axmlResXMLResourceMap:
			if cHdrSize >= 8 && cHdrSize <= len(chunk) {
				count := (len(chunk) - cHdrSize) / 4
				resMap = make([]uint32, count)
				for i := 0; i < count; i++ {
					p := cHdrSize + i*4
					resMap[i] = binary.LittleEndian.Uint32(chunk[p : p+4])
				}
			}
		case axmlResXMLStartElem:
			if pool == nil || cHdrSize < 16 || cHdrSize > len(chunk) || len(chunk)-cHdrSize < 20 {
				break
			}
			body := chunk[cHdrSize:]
			nameIdx := int(int32(binary.LittleEndian.Uint32(body[4:8])))
			attrStart := int(binary.LittleEndian.Uint16(body[8:10]))
			attrSize := int(binary.LittleEndian.Uint16(body[10:12]))
			attrCount := int(binary.LittleEndian.Uint16(body[12:14]))
			elemName := pool.get(nameIdx)

			if attrSize < 20 || attrStart > len(body) {
				break
			}
			maxAttrs := (len(body) - attrStart) / attrSize
			if attrCount > maxAttrs {
				attrCount = maxAttrs
			}

			switch elemName {
			case "manifest":
				var versionCodeLow uint32
				var versionCodeMajor uint32
				hasVersionCode := false
				for i := 0; i < attrCount; i++ {
					pos := attrStart + i*attrSize
					if pos < 0 || len(body)-pos < 20 {
						break
					}
					attr := body[pos : pos+20]
					attrNameIdx := int(int32(binary.LittleEndian.Uint32(attr[4:8])))
					rawValIdx := int(int32(binary.LittleEndian.Uint32(attr[8:12])))
					dataType := attr[15]
					dataU32 := binary.LittleEndian.Uint32(attr[16:20])
					attrName := pool.get(attrNameIdx)
					var resID uint32
					if attrNameIdx >= 0 && attrNameIdx < len(resMap) {
						resID = resMap[attrNameIdx]
					}

					switch {
					case attrName == "package":
						if v := decodeAXMLStringAttr(pool, rawValIdx, dataType, dataU32); v != "" {
							meta.PackageName = v
						}
					case attrName == "versionName" || resID == androidAttrVersionName:
						if v := decodeAXMLStringOrIntAttr(pool, rawValIdx, dataType, dataU32); v != "" {
							meta.VersionName = v
						}
					case attrName == "versionCode" || resID == androidAttrVersionCode:
						if dataType == axmlTypeIntDec || dataType == axmlTypeIntHex {
							versionCodeLow = dataU32
							hasVersionCode = true
						} else if v := decodeAXMLStringAttr(pool, rawValIdx, dataType, dataU32); v != "" && !hasVersionCode {
							meta.VersionCode = v
						}
					case attrName == "versionCodeMajor" || resID == androidAttrVersionCodeMajor:
						if dataType == axmlTypeIntDec || dataType == axmlTypeIntHex {
							versionCodeMajor = dataU32
						}
					}
				}
				if hasVersionCode {
					if versionCodeMajor != 0 {
						combined := (uint64(versionCodeMajor) << 32) | uint64(versionCodeLow)
						meta.VersionCode = strconv.FormatUint(combined, 10)
					} else {
						meta.VersionCode = strconv.FormatInt(int64(int32(versionCodeLow)), 10)
					}
				}

			case "uses-sdk":
				for i := 0; i < attrCount; i++ {
					pos := attrStart + i*attrSize
					if pos < 0 || len(body)-pos < 20 {
						break
					}
					attr := body[pos : pos+20]
					attrNameIdx := int(int32(binary.LittleEndian.Uint32(attr[4:8])))
					rawValIdx := int(int32(binary.LittleEndian.Uint32(attr[8:12])))
					dataType := attr[15]
					dataU32 := binary.LittleEndian.Uint32(attr[16:20])
					attrName := pool.get(attrNameIdx)
					var resID uint32
					if attrNameIdx >= 0 && attrNameIdx < len(resMap) {
						resID = resMap[attrNameIdx]
					}
					switch {
					case attrName == "minSdkVersion" || resID == androidAttrMinSDKVersion:
						if v := decodeAXMLStringOrIntAttr(pool, rawValIdx, dataType, dataU32); v != "" {
							meta.MinSDK = v
						}
					case attrName == "targetSdkVersion" || resID == androidAttrTargetSDKVersion:
						if v := decodeAXMLStringOrIntAttr(pool, rawValIdx, dataType, dataU32); v != "" {
							meta.TargetSDK = v
						}
					}
				}

			case "application":
				if meta.AppLabel != "" {
					break
				}
				for i := 0; i < attrCount; i++ {
					pos := attrStart + i*attrSize
					if pos < 0 || len(body)-pos < 20 {
						break
					}
					attr := body[pos : pos+20]
					attrNameIdx := int(int32(binary.LittleEndian.Uint32(attr[4:8])))
					rawValIdx := int(int32(binary.LittleEndian.Uint32(attr[8:12])))
					dataType := attr[15]
					dataU32 := binary.LittleEndian.Uint32(attr[16:20])
					attrName := pool.get(attrNameIdx)
					var resID uint32
					if attrNameIdx >= 0 && attrNameIdx < len(resMap) {
						resID = resMap[attrNameIdx]
					}
					if attrName == "label" || resID == androidAttrLabel {
						// Only take literal string labels; ignore resource IDs (@0x7f...).
						if dataType != axmlTypeReference {
							if v := decodeAXMLStringAttr(pool, rawValIdx, dataType, dataU32); v != "" && !strings.HasPrefix(v, "@") {
								meta.AppLabel = v
							}
						}
					}
				}
			}
		}
		offset += cSize
	}

	return meta
}

func decodeAXMLStringAttr(pool *axmlStringPool, rawValIdx int, dataType byte, dataU32 uint32) string {
	if s := strings.TrimSpace(pool.get(rawValIdx)); s != "" {
		return s
	}
	if dataType == axmlTypeString {
		return strings.TrimSpace(pool.get(int(int32(dataU32))))
	}
	return ""
}

func decodeAXMLStringOrIntAttr(pool *axmlStringPool, rawValIdx int, dataType byte, dataU32 uint32) string {
	if dataType == axmlTypeIntDec || dataType == axmlTypeIntHex {
		return strconv.FormatInt(int64(int32(dataU32)), 10)
	}
	if dataType == axmlTypeReference {
		return ""
	}
	return decodeAXMLStringAttr(pool, rawValIdx, dataType, dataU32)
}

func parseAXMLStringPool(chunk []byte) *axmlStringPool {
	if len(chunk) < 28 {
		return nil
	}
	headerSize := int(binary.LittleEndian.Uint16(chunk[2:4]))
	stringCountU32 := binary.LittleEndian.Uint32(chunk[8:12])
	flags := binary.LittleEndian.Uint32(chunk[16:20])
	stringsStartU32 := binary.LittleEndian.Uint32(chunk[20:24])

	if headerSize < 28 || headerSize > len(chunk) {
		return nil
	}
	if stringCountU32 == 0 || uint64(stringsStartU32) < 28 || uint64(stringsStartU32) > uint64(len(chunk)) {
		return nil
	}
	if uint64(headerSize)+uint64(stringCountU32)*4 > uint64(len(chunk)) {
		return nil
	}
	return &axmlStringPool{
		chunk:        chunk,
		headerSize:   headerSize,
		stringCount:  int(stringCountU32),
		stringsStart: int(stringsStartU32),
		isUTF8:       (flags & axmlStringPoolUTF8) != 0,
	}
}

func readAXMLUTF8String(buf []byte, pos int) string {
	_, n := readAXMLLen8(buf, pos)
	if n == 0 {
		return ""
	}
	pos += n
	byteLen, n := readAXMLLen8(buf, pos)
	if n == 0 {
		return ""
	}
	pos += n
	if byteLen < 0 || byteLen > maxAXMLStringBytes || byteLen > len(buf)-pos {
		return ""
	}
	return string(buf[pos : pos+byteLen])
}

func readAXMLLen8(buf []byte, pos int) (int, int) {
	if pos >= len(buf) {
		return 0, 0
	}
	first := int(buf[pos])
	if (first & 0x80) == 0 {
		return first, 1
	}
	if pos+1 >= len(buf) {
		return 0, 0
	}
	return ((first & 0x7f) << 8) | int(buf[pos+1]), 2
}

func readAXMLUTF16String(buf []byte, pos int) string {
	if pos < 0 || len(buf)-pos < 2 {
		return ""
	}
	charLen := int(binary.LittleEndian.Uint16(buf[pos : pos+2]))
	pos += 2
	if (charLen & 0x8000) != 0 {
		if len(buf)-pos < 2 {
			return ""
		}
		charLen = ((charLen & 0x7fff) << 16) | int(binary.LittleEndian.Uint16(buf[pos:pos+2]))
		pos += 2
	}
	if charLen < 0 || charLen > maxAXMLStringBytes/2 || charLen > (len(buf)-pos)/2 {
		return ""
	}
	u16 := make([]uint16, charLen)
	for i := 0; i < charLen; i++ {
		u16[i] = binary.LittleEndian.Uint16(buf[pos+i*2 : pos+i*2+2])
	}
	return string(utf16.Decode(u16))
}

func parsePlainXMLManifest(data []byte) androidManifestMeta {
	var meta androidManifestMeta
	dec := xml.NewDecoder(bytes.NewReader(data))
	for {
		tok, err := dec.Token()
		if err != nil {
			break
		}
		se, ok := tok.(xml.StartElement)
		if !ok {
			continue
		}
		switch se.Name.Local {
		case "manifest":
			for _, attr := range se.Attr {
				switch attr.Name.Local {
				case "package":
					if v := strings.TrimSpace(attr.Value); v != "" {
						meta.PackageName = v
					}
				case "versionName":
					if v := strings.TrimSpace(attr.Value); v != "" {
						meta.VersionName = v
					}
				case "versionCode":
					if v := strings.TrimSpace(attr.Value); v != "" {
						meta.VersionCode = v
					}
				}
			}
		case "uses-sdk":
			for _, attr := range se.Attr {
				switch attr.Name.Local {
				case "minSdkVersion":
					if v := strings.TrimSpace(attr.Value); v != "" {
						meta.MinSDK = v
					}
				case "targetSdkVersion":
					if v := strings.TrimSpace(attr.Value); v != "" {
						meta.TargetSDK = v
					}
				}
			}
		case "application":
			for _, attr := range se.Attr {
				if attr.Name.Local == "label" {
					v := strings.TrimSpace(attr.Value)
					if v != "" && !strings.HasPrefix(v, "@") {
						meta.AppLabel = v
					}
				}
			}
		}
	}
	return meta
}

// resolveAppLabelViaAAPT2 optionally enriches app_label when AndroidManifest.xml
// stores android:label as a resources.arsc reference (@string/...). Pure-Go AXML
// remains primary; this is strictly a best-effort optional enrichment.
func resolveAppLabelViaAAPT2(apkPath string) string {
	bin, err := exec.LookPath("aapt2")
	if err != nil || bin == "" {
		return ""
	}
	ctx, cancel := context.WithTimeout(context.Background(), aapt2LabelTimeout)
	defer cancel()
	out, err := exec.CommandContext(ctx, bin, "dump", "badging", apkPath).Output()
	if err != nil || len(out) == 0 {
		return ""
	}
	if m := aapt2LabelRe.FindSubmatch(out); len(m) == 2 {
		return strings.TrimSpace(string(m[1]))
	}
	return ""
}
