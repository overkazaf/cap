package unpin

import (
	"fmt"
	"strings"

	"github.com/overkazaf/cap/internal/android"
)

// MagiskOptions configures the Magisk unpinning module deployment.
type MagiskOptions struct {
	Serial string // ADB device serial (empty = auto)
}

// MagiskUnpin deploys a Magisk module that disables SSL pinning
// system-wide by installing a custom TrustManager via an init script.
//
// The module works by modifying the global network security configuration
// to trust user-installed CA certificates — the same effect as adding
// <certificates src="user" /> to every app's network_security_config.xml,
// but without needing to patch each APK individually.
//
// Requires: root + Magisk on the target device.
func MagiskUnpin(opts MagiskOptions) (*Result, error) {
	serial := opts.Serial
	if serial == "" {
		resolved, err := android.GetDeviceSerial("")
		if err != nil {
			return nil, err
		}
		serial = resolved
	}

	// Check root + Magisk
	out, err := android.SuShell(serial, "ls /data/adb/magisk 2>/dev/null && echo MAGISK_OK")
	if err != nil || !strings.Contains(out, "MAGISK_OK") {
		return &Result{
			Method:  MethodMagisk,
			Success: false,
			Message: "Device is not rooted with Magisk — try `cap unpin frida` or `cap unpin patch` instead",
		}, nil
	}

	fmt.Println("[cap unpin] Deploying Magisk unpinning module...")

	script := BuildMagiskUnpinScript()

	out, err = android.SuShell(serial, script)
	if err != nil || !strings.Contains(out, "OK") {
		return &Result{
			Method:  MethodMagisk,
			Success: false,
			Message: fmt.Sprintf("Magisk module deployment failed: %s %v", out, err),
		}, nil
	}

	return &Result{
		Method:  MethodMagisk,
		Success: true,
		Message: "Magisk unpinning module installed\n" +
			"  - User CA certs will be promoted to system/APEX trust store on boot via service.sh\n" +
			"  - Reboot the device to activate: adb reboot",
	}, nil
}

// BuildMagiskUnpinScript generates the root shell script that installs the
// cap-unpin Magisk module with a $MODDIR/service.sh boot injector supporting
// both legacy /system/etc/security/cacerts (Android 7-13) and Android 14+
// Conscrypt APEX (/apex/com.android.conscrypt/cacerts) mount-namespace
// propagation via tmpfs + nsenter.
func BuildMagiskUnpinScript() string {
	return `
set -e
MODDIR=/data/adb/modules/cap-unpin

# Clean previous install
rm -rf "$MODDIR"
mkdir -p "$MODDIR/system/etc/security"

# Module metadata
cat > "$MODDIR/module.prop" << 'PROP'
id=cap-unpin
name=Cap SSL Unpinning
version=2.0
versionCode=2
author=cap
description=System-wide SSL certificate pinning bypass - promotes user CA certs to system and Android 14+ Conscrypt APEX trust store
PROP

# Reference network security config allowing both system and user trust anchors
cat > "$MODDIR/system/etc/security/network_security_config_cap.xml" << 'XML'
<?xml version="1.0" encoding="utf-8"?>
<network-security-config>
    <base-config cleartextTrafficPermitted="true">
        <trust-anchors>
            <certificates src="system" />
            <certificates src="user" />
        </trust-anchors>
    </base-config>
</network-security-config>
XML
chmod 644 "$MODDIR/system/etc/security/network_security_config_cap.xml"

# Magisk executes $MODDIR/service.sh in late_start service mode on every boot.
cat > "$MODDIR/service.sh" << 'SCRIPT'
#!/system/bin/sh
# Wait for boot completion
until [ "$(getprop sys.boot_completed)" = "1" ]; do sleep 1; done

# Mark module active
setprop persist.cap.unpin.active 1

USERCERTS=/data/misc/user/0/cacerts-added
SYSCERTS=/system/etc/security/cacerts
APEX_CERTS=/apex/com.android.conscrypt/cacerts

if [ ! -d "$USERCERTS" ] || [ "$(ls -1 "$USERCERTS" 2>/dev/null | wc -l)" -eq 0 ]; then
    exit 0
fi

# Wait briefly for Conscrypt APEX certs if running Android 14+
if [ -d "$APEX_CERTS" ]; then
    for i in 1 2 3 4 5 6 7 8 9 10; do
        [ "$(ls "$APEX_CERTS" 2>/dev/null | wc -l)" -gt 0 ] && break
        sleep 1
    done
fi

STAGE=/data/local/tmp/cap-unpin-stage
rm -rf "$STAGE"
mkdir -p "$STAGE"

# Stage all original system/APEX certificates first
VERSIONED=$(ls -d /apex/com.android.conscrypt@*/cacerts 2>/dev/null | head -n 1 || true)
if [ -d "$APEX_CERTS" ] && [ "$(ls "$APEX_CERTS" 2>/dev/null | wc -l)" -gt 0 ]; then
    cp "$APEX_CERTS"/* "$STAGE/" 2>/dev/null || true
elif [ -n "$VERSIONED" ] && [ "$(ls "$VERSIONED" 2>/dev/null | wc -l)" -gt 0 ]; then
    cp "$VERSIONED"/* "$STAGE/" 2>/dev/null || true
elif [ -d "$SYSCERTS" ] && [ "$(ls "$SYSCERTS" 2>/dev/null | wc -l)" -gt 0 ]; then
    cp "$SYSCERTS"/* "$STAGE/" 2>/dev/null || true
fi

# Merge user-installed CA certificates into staged store
cp "$USERCERTS"/* "$STAGE/" 2>/dev/null || true

# Mount real in-memory tmpfs over /system/etc/security/cacerts
# (never bind-mount /data/local/tmp onto /system under SELinux Enforcing)
if grep -q " $SYSCERTS tmpfs " /proc/mounts 2>/dev/null; then
    umount "$SYSCERTS" 2>/dev/null || true
fi
mount -t tmpfs tmpfs "$SYSCERTS"
cp "$STAGE"/* "$SYSCERTS/" 2>/dev/null || true
chown root:root "$SYSCERTS" 2>/dev/null || true
chown root:root "$SYSCERTS"/* 2>/dev/null || true
chmod 755 "$SYSCERTS"
chmod 644 "$SYSCERTS"/* 2>/dev/null || true
chcon u:object_r:system_security_cacerts_file:s0 "$SYSCERTS" "$SYSCERTS"/* 2>/dev/null || \
    chcon u:object_r:system_file:s0 "$SYSCERTS" "$SYSCERTS"/* 2>/dev/null || true

# Android 14+ Conscrypt APEX namespace bind-mount propagation
if [ -d "$APEX_CERTS" ]; then
    chown root:shell "$SYSCERTS" 2>/dev/null || true
    chown system:system "$SYSCERTS"/* 2>/dev/null || true
    chcon u:object_r:system_security_cacerts_file:s0 "$SYSCERTS" "$SYSCERTS"/* 2>/dev/null || \
        chcon u:object_r:system_file:s0 "$SYSCERTS" "$SYSCERTS"/* 2>/dev/null || true

    # Fast path if APEX cacerts is already a writable tmpfs overlay
    for ADIR in "$APEX_CERTS" /apex/com.android.conscrypt@*/cacerts; do
        [ ! -d "$ADIR" ] && continue
        if cp "$USERCERTS"/* "$ADIR/" 2>/dev/null; then
            chown system:system "$ADIR"/* 2>/dev/null || chown root:root "$ADIR"/* 2>/dev/null || true
            chmod 644 "$ADIR"/* 2>/dev/null || true
            chcon u:object_r:system_security_cacerts_file:s0 "$ADIR"/* 2>/dev/null || \
                chcon u:object_r:system_file:s0 "$ADIR"/* 2>/dev/null || true
        fi
    done

    # Collect init, zygotes, system_server, and all child app PIDs spawned by zygote
    ZYGOTE_PIDS=""
    for ZNAME in zygote zygote64 webview_zygote; do
        ZP=$(pidof "$ZNAME" 2>/dev/null || true)
        [ -n "$ZP" ] && ZYGOTE_PIDS="$ZYGOTE_PIDS $ZP"
    done

    TARGET_PIDS="1 $ZYGOTE_PIDS $(pidof system_server 2>/dev/null || true)"

    if [ -n "$ZYGOTE_PIDS" ]; then
        for PROC in /proc/[0-9]*; do
            PID=${PROC##*/}
            [ ! -r "$PROC/stat" ] && continue
            STAT=$(cat "$PROC/stat" 2>/dev/null || true)
            [ -z "$STAT" ] && continue
            REST=${STAT##*\) }
            set -- $REST
            PPID_VAL=$2
            case " $ZYGOTE_PIDS " in
                *" $PPID_VAL "*) TARGET_PIDS="$TARGET_PIDS $PID" ;;
            esac
        done
    fi

    # Deduplicate by mount namespace inode so each namespace is bind-mounted once
    SEEN_NS=" "
    for PID in $TARGET_PIDS; do
        [ ! -e "/proc/$PID/ns/mnt" ] && continue
        NS=$(readlink "/proc/$PID/ns/mnt" 2>/dev/null || true)
        [ -z "$NS" ] && continue
        case "$SEEN_NS" in
            *" $NS "*) continue ;;
        esac
        SEEN_NS="$SEEN_NS$NS "

        nsenter --mount="/proc/$PID/ns/mnt" -- mount --bind "$SYSCERTS" "$APEX_CERTS" 2>/dev/null || true
        for VDIR in /apex/com.android.conscrypt@*/cacerts; do
            [ -d "$VDIR" ] && nsenter --mount="/proc/$PID/ns/mnt" -- mount --bind "$SYSCERTS" "$VDIR" 2>/dev/null || true
        done
    done
fi

rm -rf "$STAGE"
am broadcast -a android.security.action.TRUST_STORE_CHANGED >/dev/null 2>&1 || true
SCRIPT
chmod 755 "$MODDIR/service.sh"

echo "OK"
`
}

// MagiskUnpinRemove removes the cap-unpin Magisk module from the device.
func MagiskUnpinRemove(serial string) (*Result, error) {
	out, err := android.SuShell(serial, "rm -rf /data/adb/modules/cap-unpin && echo OK")
	if err != nil || !strings.Contains(out, "OK") {
		return &Result{
			Method:  MethodMagisk,
			Success: false,
			Message: fmt.Sprintf("removal failed: %s %v", out, err),
		}, nil
	}
	return &Result{
		Method:  MethodMagisk,
		Success: true,
		Message: "Magisk unpinning module removed — reboot to take effect",
	}, nil
}
