//go:build cgo

package devicefp

/*
#cgo CFLAGS: -std=c99 -Wall -Wextra -Werror
#cgo darwin LDFLAGS: -framework IOKit -framework CoreFoundation
#cgo windows LDFLAGS: -ladvapi32
#include <stdlib.h>
#include "devicefp.h"
*/
import "C"

import (
	"fmt"
	"unsafe"
)

// EngineName returns the identifier of the active native C engine ("c-native-v1").
func EngineName() string {
	return C.GoString(C.cap_devicefp_engine())
}

// DefaultClientKeyFromEngine returns the compile-time default relay client key
// embedded in the C native engine.
func DefaultClientKeyFromEngine() string {
	return C.GoString(C.cap_default_relay_client_key())
}

func computeDeviceFingerprint() (string, error) {
	var out [C.CAP_DEVICEFP_BUF_LEN]C.char
	rc := C.cap_device_fingerprint(&out[0])
	if rc != 0 {
		return "", fmt.Errorf("native device fingerprint failed (rc=%d)", int(rc))
	}
	fp := C.GoString(&out[0])
	if len(fp) != C.CAP_DEVICEFP_HEX_LEN {
		return "", fmt.Errorf("native device fingerprint returned unexpected length %d", len(fp))
	}
	return fp, nil
}

func signRelayRequestImpl(
	clientKey, deviceFP, timestamp, nonce, method, path, model, bodySHA256 string,
) (string, error) {
	cKey := C.CString(clientKey)
	defer C.free(unsafe.Pointer(cKey))

	cFP := C.CString(deviceFP)
	defer C.free(unsafe.Pointer(cFP))

	cTS := C.CString(timestamp)
	defer C.free(unsafe.Pointer(cTS))

	cNonce := C.CString(nonce)
	defer C.free(unsafe.Pointer(cNonce))

	cMethod := C.CString(method)
	defer C.free(unsafe.Pointer(cMethod))

	cPath := C.CString(path)
	defer C.free(unsafe.Pointer(cPath))

	cModel := C.CString(model)
	defer C.free(unsafe.Pointer(cModel))

	cBodyHash := C.CString(bodySHA256)
	defer C.free(unsafe.Pointer(cBodyHash))

	var outSig [C.CAP_DEVICEFP_BUF_LEN]C.char
	rc := C.cap_sign_relay_request(
		cKey,
		cFP,
		cTS,
		cNonce,
		cMethod,
		cPath,
		cModel,
		cBodyHash,
		&outSig[0],
	)
	if rc != 0 {
		return "", fmt.Errorf("native relay request signing failed (rc=%d)", int(rc))
	}
	sig := C.GoString(&outSig[0])
	if len(sig) != C.CAP_DEVICEFP_HEX_LEN {
		return "", fmt.Errorf("native relay signature returned unexpected length %d", len(sig))
	}
	return sig, nil
}
