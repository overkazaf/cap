package unpin

import (
	"os/exec"
	"strings"
	"testing"
)

func TestBuildMagiskUnpinScriptServiceShAndApexConscrypt(t *testing.T) {
	script := BuildMagiskUnpinScript()

	// Must install to $MODDIR/service.sh (NOT $MODDIR/service.d/ which Magisk ignores).
	if strings.Contains(script, "service.d/") {
		t.Fatalf("Magisk script must not write to $MODDIR/service.d/ (ignored by Magisk)")
	}
	for _, want := range []string{
		`cat > "$MODDIR/service.sh"`,
		`chmod 755 "$MODDIR/service.sh"`,
		`mount -t tmpfs tmpfs "$SYSCERTS"`,
		`APEX_CERTS=/apex/com.android.conscrypt/cacerts`,
		`/apex/com.android.conscrypt@*/cacerts`,
		`u:object_r:system_security_cacerts_file:s0`,
		`nsenter --mount="/proc/$PID/ns/mnt" -- mount --bind "$SYSCERTS" "$APEX_CERTS"`,
		`zygote64`,
		`webview_zygote`,
		`system_server`,
		`readlink "/proc/$PID/ns/mnt"`,
		`android.security.action.TRUST_STORE_CHANGED`,
	} {
		if !strings.Contains(script, want) {
			t.Errorf("expected BuildMagiskUnpinScript() to contain %q", want)
		}
	}

	// Must never bind-mount /data/local/tmp directly onto /system (blocked by SELinux Enforcing).
	if strings.Contains(script, `mount --bind "$TMPDIR" "$SYSCERTS"`) {
		t.Fatalf("Magisk script must not bind-mount /data/local/tmp onto $SYSCERTS")
	}

	// Validate POSIX shell syntax of both the outer installer script and embedded service.sh.
	if shPath, err := exec.LookPath("sh"); err == nil {
		cmd := exec.Command(shPath, "-n")
		cmd.Stdin = strings.NewReader(script)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("sh -n failed on outer Magisk install script: %v\n%s", err, string(out))
		}

		const startMarker = "cat > \"$MODDIR/service.sh\" << 'SCRIPT'\n"
		const endMarker = "\nSCRIPT\n"
		startIdx := strings.Index(script, startMarker)
		if startIdx < 0 {
			t.Fatalf("service.sh heredoc start marker not found")
		}
		rest := script[startIdx+len(startMarker):]
		endIdx := strings.Index(rest, endMarker)
		if endIdx < 0 {
			t.Fatalf("service.sh heredoc end marker not found")
		}
		svcScript := rest[:endIdx]

		cmdSvc := exec.Command(shPath, "-n")
		cmdSvc.Stdin = strings.NewReader(svcScript)
		if out, err := cmdSvc.CombinedOutput(); err != nil {
			t.Fatalf("sh -n failed on embedded service.sh: %v\n%s", err, string(out))
		}
	}
}
