package retools

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestUnidbgVaListAndSignerInputJSON(t *testing.T) {
	builtins := BuiltinUnidbgProjects()
	if len(builtins) < 2 {
		t.Fatalf("expected >= 2 builtin unidbg projects, got %d", len(builtins))
	}
	for _, p := range builtins {
		if strings.Contains(p.Code, "VarArg") {
			t.Errorf("project %q still references broken VarArg instead of VaList", p.ID)
		}
		if !strings.Contains(p.Code, "import com.github.unidbg.linux.android.dvm.VaList;") {
			t.Errorf("project %q missing VaList import", p.ID)
		}
		if !strings.Contains(p.Code, "callObjectMethodV(BaseVM vm, DvmObject<?> dvmObject, String signature, VaList vaList)") {
			t.Errorf("project %q missing VaList callObjectMethodV signature", p.ID)
		}
	}

	httpHarness := GenerateUnidbgHarness(GenerateOptions{
		PackageName:    "com.acme.shop",
		TargetClass:    "com/acme/shop/Signer",
		TargetMethod:   "sign",
		HTTPServerMode: true,
		HTTPPort:       9191,
	})
	for _, needle := range []string{
		"VaList vaList",
		"extractSignerInputPayload",
		"MiniJsonParser",
		`obj.containsKey("params")`,
		`obj.containsKey("body")`,
		`obj.containsKey("headers")`,
		`obj.containsKey("url")`,
		`obj.containsKey("method")`,
	} {
		if !strings.Contains(httpHarness.Code, needle) {
			t.Errorf("HTTP Unidbg harness missing %q", needle)
		}
	}
}

func TestDetectToolchainSequentialJavaHomeForMvnAndM2ReadyWithoutMvn(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell stub scripts required")
	}

	dir := t.TempDir()
	jdkHome := filepath.Join(dir, "fake-jdk-17")
	jdkBin := filepath.Join(jdkHome, "bin")
	if err := os.MkdirAll(jdkBin, 0755); err != nil {
		t.Fatal(err)
	}

	fakeJava := writeFakeExec(t, jdkBin, "java", `
if [ "$1" = "-version" ]; then
  echo 'openjdk version "17.0.10" 2024-01-16' >&2
  exit 0
fi
exit 0
`)
	_ = writeFakeExec(t, jdkBin, "javac", `
if [ "$1" = "-version" ]; then
  echo 'javac 17.0.10' >&2
  exit 0
fi
exit 0
`)

	// Fake mvn ONLY succeeds if JAVA_HOME was discovered first and passed in cmd.Env.
	fakeMvn := writeFakeExec(t, dir, "mvn", `
if [ "$JAVA_HOME" != "`+jdkHome+`" ]; then
  echo "ERROR: JAVA_HOME missing or wrong ($JAVA_HOME)" >&2
  exit 1
fi
echo "Apache Maven 3.9.6"
`)

	fakeR2 := writeFakeExec(t, dir, "r2", `echo "radare2 5.9.0"`)
	fakePy := writeFakeExec(t, dir, "python3", `
if [ "$1" = "-c" ]; then
  echo "PY=3.11.8"
  echo "QILING="
  echo "ANGR="
  exit 0
fi
`)

	fakeM2 := filepath.Join(dir, "m2repo")
	vDir := filepath.Join(fakeM2, "com", "github", "zhkl0228", "unidbg-android", "0.9.8")
	if err := os.MkdirAll(vDir, 0755); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(vDir, "unidbg-android-0.9.8.jar"), []byte("jar"), 0644)
	_ = os.WriteFile(filepath.Join(vDir, "unidbg-android-0.9.8.pom"), []byte("<project/>"), 0644)

	origM2 := m2RepoOverride
	m2RepoOverride = fakeM2
	defer func() { m2RepoOverride = origM2 }()
	t.Setenv("JAVA_HOME", "")
	t.Setenv("UNIDBG_DIR", "")
	t.Setenv("UNIDBG_HOME", "")
	t.Setenv("HOME", dir)

	// 1. Verify mvn probe receives JAVA_HOME from probeJavaToolchain.
	tcWithMvn := DetectToolchain(ToolchainConfig{
		R2Path:     fakeR2,
		JavaPath:   fakeJava,
		MvnPath:    fakeMvn,
		PythonPath: fakePy,
	})
	if !tcWithMvn.Mvn.Ready || tcWithMvn.JavaHome != jdkHome {
		t.Fatalf("expected mvn ready with JavaHome=%q, got mvn=%+v javaHome=%q", jdkHome, tcWithMvn.Mvn, tcWithMvn.JavaHome)
	}

	// 2. Verify UnidbgModeM2Cache sets UnidbgReady=true even when mvn is absent!
	tcNoMvn := DetectToolchain(ToolchainConfig{
		R2Path:     fakeR2,
		JavaPath:   fakeJava,
		MvnPath:    filepath.Join(dir, "missing-mvn"),
		PythonPath: fakePy,
	})
	if tcNoMvn.Mvn.Ready {
		t.Fatalf("expected Mvn.Ready=false for missing mvn")
	}
	if tcNoMvn.UnidbgMode != UnidbgModeM2Cache || !tcNoMvn.UnidbgReady {
		t.Fatalf("expected UnidbgReady=true in m2-cache mode without mvn, got mode=%q ready=%v issues=%v",
			tcNoMvn.UnidbgMode, tcNoMvn.UnidbgReady, tcNoMvn.Issues)
	}
}

func TestResolveM2ClasspathOfflineAndExecuteWithoutMvn(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell stub scripts required")
	}

	dir := t.TempDir()
	m2 := filepath.Join(dir, "m2repo")

	writeArtifact := func(group, artifact, ver, pom string, createJar bool) string {
		parts := append([]string{m2}, strings.Split(group, ".")...)
		parts = append(parts, artifact, ver)
		aDir := filepath.Join(parts...)
		if err := os.MkdirAll(aDir, 0755); err != nil {
			t.Fatal(err)
		}
		if pom != "" {
			if err := os.WriteFile(filepath.Join(aDir, artifact+"-"+ver+".pom"), []byte(pom), 0644); err != nil {
				t.Fatal(err)
			}
		}
		if createJar {
			jp := filepath.Join(aDir, artifact+"-"+ver+".jar")
			if err := os.WriteFile(jp, []byte("jar"), 0644); err != nil {
				t.Fatal(err)
			}
			return jp
		}
		return ""
	}

	// Parent POM defines properties and dependencyManagement.
	writeArtifact("com.github.zhkl0228", "unidbg-parent", "0.9.8", `
<project>
  <groupId>com.github.zhkl0228</groupId>
  <artifactId>unidbg-parent</artifactId>
  <version>0.9.8</version>
  <packaging>pom</packaging>
  <properties>
    <commons.io.version>2.11.0</commons.io.version>
    <slf4j.version>1.7.36</slf4j.version>
  </properties>
  <dependencyManagement>
    <dependencies>
      <dependency>
        <groupId>commons-io</groupId>
        <artifactId>commons-io</artifactId>
        <version>${commons.io.version}</version>
      </dependency>
      <dependency>
        <groupId>org.slf4j</groupId>
        <artifactId>slf4j-api</artifactId>
        <version>${slf4j.version}</version>
      </dependency>
    </dependencies>
  </dependencyManagement>
</project>`, false)

	// Root artifact: unidbg-android -> unidbg-api (compile), commons-io (managed version), junit (test -> skipped!), optional dep (skipped!)
	androidJar := writeArtifact("com.github.zhkl0228", "unidbg-android", "0.9.8", `
<project>
  <parent>
    <groupId>com.github.zhkl0228</groupId>
    <artifactId>unidbg-parent</artifactId>
    <version>0.9.8</version>
  </parent>
  <artifactId>unidbg-android</artifactId>
  <dependencies>
    <dependency>
      <groupId>com.github.zhkl0228</groupId>
      <artifactId>unidbg-api</artifactId>
      <version>${project.version}</version>
    </dependency>
    <dependency>
      <groupId>commons-io</groupId>
      <artifactId>commons-io</artifactId>
    </dependency>
    <dependency>
      <groupId>junit</groupId>
      <artifactId>junit</artifactId>
      <version>4.13.2</version>
      <scope>test</scope>
    </dependency>
    <dependency>
      <groupId>com.example</groupId>
      <artifactId>optional-lib</artifactId>
      <version>1.0</version>
      <optional>true</optional>
    </dependency>
  </dependencies>
</project>`, true)

	// Transitive dep unidbg-api -> slf4j-api (runtime) + cycle back to unidbg-android!
	apiJar := writeArtifact("com.github.zhkl0228", "unidbg-api", "0.9.8", `
<project>
  <parent>
    <groupId>com.github.zhkl0228</groupId>
    <artifactId>unidbg-parent</artifactId>
    <version>0.9.8</version>
  </parent>
  <artifactId>unidbg-api</artifactId>
  <dependencies>
    <dependency>
      <groupId>org.slf4j</groupId>
      <artifactId>slf4j-api</artifactId>
      <scope>runtime</scope>
    </dependency>
    <dependency>
      <groupId>com.github.zhkl0228</groupId>
      <artifactId>unidbg-android</artifactId>
      <version>0.9.8</version>
    </dependency>
  </dependencies>
</project>`, true)

	commonsJar := writeArtifact("commons-io", "commons-io", "2.11.0", `<project><groupId>commons-io</groupId><artifactId>commons-io</artifactId><version>2.11.0</version></project>`, true)
	slf4jJar := writeArtifact("org.slf4j", "slf4j-api", "1.7.36", `<project><groupId>org.slf4j</groupId><artifactId>slf4j-api</artifactId><version>1.7.36</version></project>`, true)
	junitJar := writeArtifact("junit", "junit", "4.13.2", `<project/>`, true)
	optJar := writeArtifact("com.example", "optional-lib", "1.0", `<project/>`, true)

	androidDir := filepath.Dir(androidJar)
	resolved, err := ResolveM2ClasspathOffline(m2, androidDir, "0.9.8")
	if err != nil {
		t.Fatalf("ResolveM2ClasspathOffline: %v", err)
	}
	gotSet := make(map[string]bool, len(resolved))
	for _, j := range resolved {
		gotSet[j] = true
	}
	for _, want := range []string{androidJar, apiJar, commonsJar, slf4jJar} {
		if !gotSet[want] {
			t.Errorf("expected jar %s in resolved classpath, got %v", want, resolved)
		}
	}
	if gotSet[junitJar] {
		t.Errorf("test-scoped junit jar should not be included")
	}
	if gotSet[optJar] {
		t.Errorf("optional jar should not be included")
	}

	// End-to-end Manager execution in UnidbgModeM2Cache WITHOUT mvn + [CAP_TRACE] buffering!
	jdkBin := filepath.Join(dir, "jdk", "bin")
	if err := os.MkdirAll(jdkBin, 0755); err != nil {
		t.Fatal(err)
	}
	cpCaptureFile := filepath.Join(dir, "captured-cp.txt")
	fakeJavac := writeFakeExec(t, jdkBin, "javac", `
if [ "$1" = "-version" ]; then echo "javac 17.0.10" >&2; exit 0; fi
while [ $# -gt 0 ]; do
  if [ "$1" = "-cp" ]; then printf '%s' "$2" > "`+cpCaptureFile+`"; fi
  shift
done
exit 0
`)
	_ = fakeJavac
	fakeJava := writeFakeExec(t, jdkBin, "java", `
if [ "$1" = "-version" ]; then echo 'openjdk version "17.0.10"' >&2; exit 0; fi
echo '[CAP_RE] {"kind":"signature","sign":"offline-ok"}'
i=1
while [ "$i" -le 1100 ]; do
  echo "[CAP_TRACE] {\"seq\":$i,\"kind\":\"insn\"}"
  i=$((i + 1))
done
exit 0
`)
	fakeR2 := writeFakeExec(t, dir, "r2", `echo "radare2 5.9.0"`)
	fakePy := writeFakeExec(t, dir, "python3", `if [ "$1" = "-c" ]; then echo "PY=3.11.8"; echo "QILING="; echo "ANGR="; fi`)

	origM2 := m2RepoOverride
	m2RepoOverride = m2
	defer func() { m2RepoOverride = origM2 }()
	t.Setenv("UNIDBG_DIR", "")
	t.Setenv("UNIDBG_HOME", "")
	t.Setenv("HOME", dir)

	mgr, err := NewManager(filepath.Join(dir, "cap-home"))
	if err != nil {
		t.Fatal(err)
	}
	mgr.SetToolchainConfig(ToolchainConfig{
		R2Path:     fakeR2,
		JavaPath:   fakeJava,
		MvnPath:    filepath.Join(dir, "no-mvn"),
		PythonPath: fakePy,
	})

	st, err := mgr.StartJob(RunJobRequest{
		Engine: EngineUnidbg,
		Code:   "public class OfflineM2Test { public static void main(String[] a) {} }",
	})
	if err != nil {
		t.Fatalf("StartJob without mvn failed: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	done, err := mgr.WaitJob(ctx)
	if err != nil || done.Status != StatusDone {
		t.Fatalf("WaitJob failed: err=%v status=%q jobErr=%q", err, done.Status, done.Error)
	}

	capturedCPBytes, err := os.ReadFile(cpCaptureFile)
	if err != nil {
		t.Fatalf("read captured cp: %v", err)
	}
	capturedCP := string(capturedCPBytes)
	for _, want := range []string{"unidbg-android-0.9.8.jar", "unidbg-api-0.9.8.jar", "commons-io-2.11.0.jar", "slf4j-api-1.7.36.jar"} {
		if !strings.Contains(capturedCP, want) {
			t.Errorf("javac classpath missing %s: %s", want, capturedCP)
		}
	}

	// Verify lossless [CAP_TRACE] buffering beyond MaxJobEvents (1000).
	traces := mgr.GetJobTraceLines(st.ID)
	if len(traces) != 1100 {
		t.Fatalf("GetJobTraceLines len = %d, want 1100", len(traces))
	}
	if len(done.Events) > MaxJobEvents {
		t.Errorf("Events len = %d, exceeds MaxJobEvents", len(done.Events))
	}
}
