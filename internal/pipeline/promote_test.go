package pipeline

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/overkazaf/cap/internal/gateway"
)

func TestPromoteUnidbgProvisionsManagedWorkerPool(t *testing.T) {
	mgr, _, gwMgr := newTestPipelineManager(t, nil)

	javaHarness := `
public class CustomSignHarness {
    public static void main(String[] args) throws Exception {
        System.out.println("ready");
    }
}
`
	res, err := mgr.PromoteToSigner(context.Background(), PromoteSignerRequest{
		SignerName:   "Demo Unidbg Signer",
		Engine:       EngineUnidbg,
		ScriptCode:   javaHarness,
		PoolSize:     3,
		TargetHeader: "X-Unidbg-Sign",
	})
	if err != nil {
		t.Fatalf("PromoteToSigner(unidbg) failed: %v", err)
	}
	if filepath.Base(res.ScriptPath) != "CustomSignHarness.java" {
		t.Fatalf("expected Java file named CustomSignHarness.java, got %q", res.ScriptPath)
	}

	signer, ok := gwMgr.GetSigner(res.SignerID)
	if !ok {
		t.Fatalf("saved signer %q not found", res.SignerID)
	}
	if signer.Kind != gateway.SignerKindUnidbgHTTP {
		t.Fatalf("signer.Kind = %q, want %q", signer.Kind, gateway.SignerKindUnidbgHTTP)
	}
	if signer.WorkerPoolID == "" {
		t.Fatalf("expected signer.WorkerPoolID to be populated, got empty")
	}
	if strings.Contains(signer.ScriptCode, `printf '{"sign":""}`) {
		t.Fatalf("found legacy dummy stub in signer.ScriptCode: %q", signer.ScriptCode)
	}
	if signer.InjectTarget != gateway.InjectTargetHeader || signer.InjectField != "X-Unidbg-Sign" {
		t.Fatalf("unexpected injection target: %s / %s", signer.InjectTarget, signer.InjectField)
	}

	worker, ok := gwMgr.GetWorker(signer.WorkerPoolID)
	if !ok {
		t.Fatalf("managed worker %q not found", signer.WorkerPoolID)
	}
	if worker.Kind != gateway.WorkerKindUnidbgHTTP {
		t.Fatalf("worker.Kind = %q, want %q", worker.Kind, gateway.WorkerKindUnidbgHTTP)
	}
	if worker.Instances != 3 {
		t.Fatalf("worker.Instances = %d, want 3", worker.Instances)
	}
	if worker.BasePort != 18899 {
		t.Fatalf("worker.BasePort = %d, want 18899", worker.BasePort)
	}
	if worker.HealthPath != "/health" || worker.SignPath != "/sign" || !worker.AutoRestart || !worker.Enabled {
		t.Fatalf("unexpected managed worker config: %+v", worker)
	}

	fi, err := os.Stat(worker.Command)
	if err != nil {
		t.Fatalf("stat worker launcher %q: %v", worker.Command, err)
	}
	if fi.Mode().Perm()&0o100 == 0 {
		t.Fatalf("worker launcher %q is not executable: mode=%o", worker.Command, fi.Mode().Perm())
	}
	launcherBytes, err := os.ReadFile(worker.Command)
	if err != nil {
		t.Fatalf("read worker launcher: %v", err)
	}
	if !strings.Contains(string(launcherBytes), "CustomSignHarness") {
		t.Fatalf("expected worker launcher to reference CustomSignHarness:\n%s", string(launcherBytes))
	}

	// Second Unidbg signer must allocate a non-overlapping port range.
	res2, err := mgr.PromoteToSigner(context.Background(), PromoteSignerRequest{
		SignerName: "Second Unidbg Signer",
		Engine:     EngineUnidbg,
		ScriptCode: "public class SecondHarness {}",
		PoolSize:   2,
	})
	if err != nil {
		t.Fatalf("PromoteToSigner(unidbg 2) failed: %v", err)
	}
	signer2, _ := gwMgr.GetSigner(res2.SignerID)
	worker2, ok := gwMgr.GetWorker(signer2.WorkerPoolID)
	if !ok {
		t.Fatalf("second worker %q not found", signer2.WorkerPoolID)
	}
	if worker2.BasePort < 18899+3 {
		t.Fatalf("expected non-overlapping BasePort >= 18902, got %d", worker2.BasePort)
	}

	// Re-promoting first signer with PoolSize=0 reuses worker ID and clamps Instances to 1.
	resRe, err := mgr.PromoteToSigner(context.Background(), PromoteSignerRequest{
		SignerName: "Demo Unidbg Signer",
		Engine:     EngineUnidbg,
		ScriptCode: javaHarness,
		PoolSize:   0,
	})
	if err != nil {
		t.Fatalf("re-promote failed: %v", err)
	}
	signerRe, _ := gwMgr.GetSigner(resRe.SignerID)
	if signerRe.WorkerPoolID != worker.ID {
		t.Fatalf("expected re-promotion to reuse worker ID %q, got %q", worker.ID, signerRe.WorkerPoolID)
	}
	workerRe, _ := gwMgr.GetWorker(worker.ID)
	if workerRe.Instances != 1 {
		t.Fatalf("expected Instances=1 when PoolSize=0, got %d", workerRe.Instances)
	}
}
