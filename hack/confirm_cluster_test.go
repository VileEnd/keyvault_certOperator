// Package hack_test covers the repository's shell scripts with ordinary Go tests,
// so they run with everything else and need no tool of their own.
package hack_test

import (
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// kubectlStub answers from files. A missing file makes the call fail, like an
// API server that cannot be reached.
const kubectlStub = `#!/bin/sh
case "$*" in
  "config current-context") cat "$ANSWERS/context" ;;
  "config view "*) cat "$ANSWERS/server" ;;
  "get nodes "*) cat "$ANSWERS/nodes" ;;
  "get crd "*) cat "$ANSWERS/crds" ;;
  "get wildcardcertificatepolicies.certsync.vileend.io "*) cat "$ANSWERS/objects" ;;
  *) echo "unexpected call: $*" >&2; exit 1 ;;
esac 2>/dev/null
`

// The guard stands between "make undeploy" and a live cluster. Every case that
// is not clearly a cluster on this machine has to stop.
func TestConfirmCluster(t *testing.T) {
	kubectl := filepath.Join(stubs(t, map[string]string{"kubectl": kubectlStub}), "kubectl")
	t.Parallel()

	const (
		local    = "https://127.0.0.1:6443"
		aks      = "https://aks-dns-1234.hcp.westeurope.azmk8s.io:443"
		k3sNode  = "k3s://laptop\n"
		aksNode  = "azure:///subscriptions/s/resourceGroups/g/providers/Microsoft.Compute/virtualMachineScaleSets/v/virtualMachines/0\n"
		ourCRD   = "customresourcedefinition.apiextensions.k8s.io/wildcardcertificatepolicies.certsync.vileend.io\n"
		otherCRD = "customresourcedefinition.apiextensions.k8s.io/certificates.cert-manager.io\n"
	)

	tests := []struct {
		name    string
		answers map[string]string
		cluster string
		unused  bool
		refused string // part of the reason; empty means the command may run
	}{
		{name: "k3s", answers: map[string]string{"server": local, "nodes": k3sNode}},
		{name: "kind", answers: map[string]string{"server": "https://localhost:41231", "nodes": "kind://docker/kind/kind-control-plane\n"}},
		{name: "minikube", answers: map[string]string{"server": "https://127.0.0.1:32769", "nodes": "minikube://docker/docker/minikube/minikube\n"}},
		{name: "nodes without a provider", answers: map[string]string{"server": "https://[::1]:6443", "nodes": "\n\n"}},
		{name: "no nodes", answers: map[string]string{"server": local, "nodes": ""}},

		{name: "aks", answers: map[string]string{"server": aks, "nodes": aksNode}, refused: "not on this machine"},
		{name: "aks through a tunnel", answers: map[string]string{"server": local, "nodes": aksNode}, refused: "cloud provider"},
		{name: "one cloud node among others", answers: map[string]string{"server": local, "nodes": k3sNode + aksNode}, refused: "cloud provider"},
		{name: "a name that starts like loopback", answers: map[string]string{"server": "https://127.0.0.1.example.com:443", "nodes": ""}, refused: "not on this machine"},
		{name: "a name that starts like localhost", answers: map[string]string{"server": "https://localhost.example.com", "nodes": ""}, refused: "not on this machine"},
		{name: "unreachable", answers: map[string]string{"server": local}, refused: "nodes cannot be listed"},
		{name: "no server", answers: map[string]string{}, refused: "API server is unknown"},

		{name: "aks, named", answers: map[string]string{"server": aks}, cluster: "current"},
		{name: "local, but another one named", answers: map[string]string{"server": local, "nodes": k3sNode}, cluster: "other", refused: "not the current context"},

		{name: "unused, no CRDs", answers: map[string]string{"server": local, "nodes": "", "crds": otherCRD}, unused: true},
		{name: "unused, CRDs only", answers: map[string]string{"server": local, "nodes": "", "crds": otherCRD + ourCRD, "objects": ""}, unused: true},
		{name: "unused, the suite's leftovers", answers: map[string]string{
			"server": local, "nodes": "", "crds": ourCRD,
			"objects": "<none>      e2e-discovery\ne2e-certs   wildcard-discover-com\n",
		}, unused: true},
		{name: "unused, somebody's policy", answers: map[string]string{
			"server": local, "nodes": "", "crds": ourCRD,
			"objects": "<none>      e2e-discovery\n<none>      production\n",
		}, unused: true, refused: "1 certsync resource(s) of its own"},
		{name: "unused, somebody's sync", answers: map[string]string{
			"server": local, "nodes": "", "crds": ourCRD, "objects": "shop   e2e-lookalike\n",
		}, unused: true, refused: "1 certsync resource(s) of its own"},
		{name: "unused, resources unreadable", answers: map[string]string{"server": local, "nodes": "", "crds": ourCRD}, unused: true, refused: "cannot be listed"},
		{name: "unused, CRDs unreadable", answers: map[string]string{"server": local, "nodes": ""}, unused: true, refused: "cannot be listed"},
		{name: "resources do not matter unless asked", answers: map[string]string{
			"server": local, "nodes": "", "crds": ourCRD, "objects": "<none>   production\n",
		}},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			answers := map[string]string{"context": "current\n"}
			maps.Copy(answers, tc.answers)
			for name, content := range answers {
				if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
					t.Fatal(err)
				}
			}

			args := []string{"make undeploy"}
			if tc.unused {
				args = append(args, "--unused")
			}
			cmd := exec.Command("./confirm-cluster.sh", args...)
			cmd.Env = append(os.Environ(),
				"KUBECTL="+kubectl, "ANSWERS="+dir, "CLUSTER="+tc.cluster)
			out, err := cmd.CombinedOutput()

			if tc.refused == "" {
				if err != nil {
					t.Fatalf("stopped, want it to run: %v\n%s", err, out)
				}
				return
			}
			if err == nil {
				t.Fatal("ran, want it stopped")
			}
			if !strings.Contains(string(out), tc.refused) {
				t.Errorf("reason = %q, want it to contain %q", out, tc.refused)
			}
		})
	}
}

// On a live cluster, "make deploy" replaces the operator, its roles and its settings.
func TestATargetConfirmsTheClusterBeforeItChangesOne(t *testing.T) {
	t.Parallel()
	makefile, err := os.ReadFile("../Makefile")
	if err != nil {
		t.Fatal(err)
	}
	target, confirmed, changes := "", false, 0
	for line := range strings.Lines(string(makefile)) {
		switch {
		case !strings.HasPrefix(line, "\t"):
			target, confirmed = strings.TrimSpace(line), false
		case strings.Contains(line, "$(CONFIRM_CLUSTER)"):
			confirmed = true
		case strings.Contains(line, "| kubectl "):
			changes++
			if !confirmed {
				t.Errorf("nothing stops %q on a live cluster", target)
			}
		}
	}
	if changes == 0 {
		t.Error("no target changes a cluster, so this test looks for the wrong thing")
	}
}

// The guard asks kubectl, and the manager reads a kubeconfig itself. Unless both
// are told the same file, the guard looks at the local k3s while the manager
// starts against AKS.
func TestMakeRunChecksTheClusterItUses(t *testing.T) {
	t.Parallel()
	// Looked at here, so that Go does not reuse a result from before a change.
	if _, err := os.Stat("../Makefile"); err != nil {
		t.Fatal(err)
	}
	out, err := exec.Command("make", "-n", "-C", "..", "run").Output()
	if err != nil {
		t.Fatalf("make -n run: %v", err)
	}

	const sameFile = `KUBECONFIG="${KUBECONFIG:-$HOME/.kube/config}" `
	for _, command := range []string{"hack/confirm-cluster.sh", "bin/manager --azure-credential"} {
		calls := 0
		for line := range strings.Lines(string(out)) {
			if !strings.Contains(line, command) {
				continue
			}
			calls++
			if !strings.HasPrefix(line, sameFile) {
				t.Errorf("line = %q, want it to begin with %q", line, sameFile)
			}
		}
		if calls != 1 {
			t.Errorf("%q is called %d times, want once:\n%s", command, calls, out)
		}
	}
}
