CHART := charts/keyvault-certoperator
# The version the chart declares. "make set-version" changes it everywhere.
VERSION := $(shell hack/version.sh print)
IMAGE := ghcr.io/vileend/keyvault-certoperator
CHARTS := oci://ghcr.io/vileend/charts
REPOSITORY := VileEnd/keyvault_certOperator
# What docker-build, deploy and build-installer use. Set it to an image of yours
# to try a change on a cluster.
IMG ?= $(IMAGE):v$(VERSION)

# Every version is pinned, so CI and a developer machine agree. These follow
# go.mod: the tests have to use what the operator is built with.
module-version = $(shell go list -m -f '{{.Version}}' $(1))
ENVTEST_VERSION ?= $(call module-version,sigs.k8s.io/controller-runtime)
GATEWAY_API_VERSION ?= $(call module-version,sigs.k8s.io/gateway-api)
CERT_MANAGER_VERSION ?= $(call module-version,github.com/cert-manager/cert-manager)

# These follow tools/go.mod, where Dependabot raises them.
tool-version = $(shell go -C tools list -m -f '{{.Version}}' $(1))
CONTROLLER_TOOLS_VERSION ?= $(call tool-version,sigs.k8s.io/controller-tools)
GOLANGCI_LINT_VERSION ?= $(call tool-version,github.com/golangci/golangci-lint/v2)
GOVULNCHECK_VERSION ?= $(call tool-version,golang.org/x/vuln)
KUSTOMIZE_VERSION ?= $(call tool-version,sigs.k8s.io/kustomize/kustomize/v5)
HELM_VERSION ?= $(call tool-version,helm.sh/helm/v4)
# Helm 3 gets its last fixes on 2027-02-10. Until then the chart has to render
# with it, and the upgrade test installs the previous release with it.
HELM3_VERSION ?= $(call tool-version,helm.sh/helm/v3)

# These four are raised by hand: Kubernetes here, Terraform, k3s and Prometheus below.
ENVTEST_K8S_VERSION ?= 1.36
# This one stays, because CONTRIBUTING.md promises it.
OLDEST_K8S_VERSION ?= 1.26

# A placeholder client ID, so linting does not need a real Azure identity.
CHART_LINT_FLAGS := --set azure.clientId=00000000-0000-0000-0000-000000000000
# Everything the chart renders only on request.
CHART_LINT_ALL := --set metrics.enabled=true --set metrics.service.create=true \
	--set metrics.serviceMonitor.enabled=true --set metrics.prometheusRule.enabled=true \
	--set metrics.readerRole.create=true \
	--set leaderElection.enabled=true --set 'watchNamespaces={cert-system}' \
	--set 'secretNamespaces={cert-system}' --set logging.level=debug
# Terraform is no longer present on the GitHub runner image, so CI installs it
# the same way a developer machine does.
TERRAFORM_VERSION ?= 1.14.3
# Pinned so CI and a developer machine run the same Kubernetes, and so the
# download is reproducible rather than whatever get.k3s.io serves today.
K3S_VERSION ?= v1.36.3+k3s1
# For promtool, which tests the alert rules. It is not in tools/go.mod, because
# building it takes minutes and gigabytes of cache. The release has it ready to run.
PROMETHEUS_VERSION ?= 3.17.0

LOCALBIN ?= $(shell pwd)/bin
CONTROLLER_GEN ?= $(LOCALBIN)/controller-gen
ENVTEST ?= $(LOCALBIN)/setup-envtest
GOLANGCI_LINT ?= $(LOCALBIN)/golangci-lint
HELM ?= $(LOCALBIN)/helm
HELM3 ?= $(LOCALBIN)/helm3
TERRAFORM ?= $(LOCALBIN)/terraform
PROMTOOL ?= $(LOCALBIN)/promtool
GOVULNCHECK ?= $(LOCALBIN)/govulncheck

SHELL = /usr/bin/env bash -o pipefail
.SHELLFLAGS = -ec

# Stops a target unless kubectl points at a cluster on this machine, or CLUSTER
# names the current context. KUBECTL is set because these targets call kubectl.
CONFIRM_CLUSTER = KUBECTL=kubectl hack/confirm-cluster.sh

# The manager reads this file. kubectl may have another default, as the one from
# k3s does, so both are told: otherwise the check approves one cluster and the
# manager works on another.
MANAGER_KUBECONFIG = KUBECONFIG="$${KUBECONFIG:-$$HOME/.kube/config}"

.PHONY: all
all: build

##@ General

.PHONY: help
help: ## Display this help.
	@awk 'BEGIN {FS = ":.*##"; printf "\nUsage:\n  make \033[36m<target>\033[0m\n"} \
	/^[a-zA-Z_0-9-]+:.*?##/ { printf "  \033[36m%-22s\033[0m %s\n", $$1, $$2 } \
	/^##@/ { printf "\n\033[1m%s\033[0m\n", substr($$0, 5) }' $(MAKEFILE_LIST)

##@ Development

.PHONY: manifests
manifests: controller-gen ## Generate CRDs and RBAC from code markers.
	$(CONTROLLER_GEN) crd paths=./api/... output:crd:artifacts:config=config/crd/bases
	$(CONTROLLER_GEN) rbac:roleName=manager-role paths=./internal/controller/... output:rbac:artifacts:config=config/rbac

.PHONY: generate
generate: controller-gen ## Generate DeepCopy implementations.
	$(CONTROLLER_GEN) object:headerFile=hack/boilerplate.go.txt paths=./api/...

.PHONY: fmt
fmt: ## Run go fmt.
	go fmt ./...

.PHONY: vet
vet: ## Run go vet.
	go vet ./...

.PHONY: lint
lint: golangci-lint ## Run golangci-lint.
	$(GOLANGCI_LINT) run

.PHONY: lint-fix
lint-fix: golangci-lint ## Run golangci-lint with --fix.
	$(GOLANGCI_LINT) run --fix

.PHONY: test
test: manifests generate fmt vet ## Run all tests, including envtest.
	@$(MAKE) --no-print-directory test-race

# What CI calls. Its other jobs already vet the code and compare the generated
# files, and a second "go vet" took a third of the time of the slowest job.
.PHONY: test-race
test-race: setup-envtest ## Run all tests, without generating or vetting anything first.
	KUBEBUILDER_ASSETS="$(shell $(ENVTEST) use $(ENVTEST_K8S_VERSION) --bin-dir $(LOCALBIN) -p path)" \
		go test -race $$(go list ./... | grep -v /test/e2e) -coverprofile cover.out

# Newer versions do not check again what did not change in a resource. So only an old one
# shows that a new rule in a CRD breaks the resources that exist.
.PHONY: test-oldest
test-oldest: setup-envtest ## Run the controller tests on the oldest Kubernetes that the CRDs support.
	KUBEBUILDER_ASSETS="$(shell $(ENVTEST) use $(OLDEST_K8S_VERSION) --bin-dir $(LOCALBIN) -p path)" \
		go test -race ./internal/controller

.PHONY: test-unit
test-unit: ## Run only the tests that need neither a cluster nor Azure.
	go test ./cmd/... ./internal/domain/... ./internal/app/... ./internal/infra/...

.PHONY: check-manifests
check-manifests: manifests generate ## Fail if generated files are out of date.
	@if [ -n "$$(git status --porcelain config/ api/)" ]; then \
		echo "generated files are out of date; run 'make manifests generate' and commit the result"; \
		git --no-pager diff -- config/ api/; \
		exit 1; \
	fi

##@ Build

.PHONY: build
build: manifests generate fmt vet ## Build the manager binary.
	go build -o bin/manager ./cmd/manager

.PHONY: run
run: build ## Run the manager against a local cluster, or the one CLUSTER names.
	$(MANAGER_KUBECONFIG) $(CONFIRM_CLUSTER) "make run"
	$(MANAGER_KUBECONFIG) bin/manager --azure-credential=default

.PHONY: docker-build
docker-build: ## Build the container image.
	docker build -t $(IMG) .

.PHONY: build-installer
build-installer: manifests generate kustomize ## Render a single-file install manifest.
	mkdir -p dist
	cd config/manager && $(LOCALBIN)/kustomize edit set image controller=$(IMG)
	$(LOCALBIN)/kustomize build config/default > dist/install.yaml

##@ Deployment

.PHONY: install
install: manifests kustomize ## Install the CRDs.
	$(CONFIRM_CLUSTER) "make install"
	$(LOCALBIN)/kustomize build config/crd | kubectl apply -f -

.PHONY: uninstall
uninstall: manifests kustomize ## Uninstall the CRDs, and with them every resource of ours.
	$(CONFIRM_CLUSTER) "make uninstall" --unused
	$(LOCALBIN)/kustomize build config/crd | kubectl delete --ignore-not-found -f -

.PHONY: deploy
deploy: manifests kustomize ## Deploy the operator.
	$(CONFIRM_CLUSTER) "make deploy"
	cd config/manager && $(LOCALBIN)/kustomize edit set image controller=$(IMG)
	$(LOCALBIN)/kustomize build config/default | kubectl apply -f -

.PHONY: undeploy
undeploy: kustomize ## Remove the operator and the CRDs, and with them every resource of ours.
	$(CONFIRM_CLUSTER) "make undeploy" --unused
	$(LOCALBIN)/kustomize build config/default | kubectl delete --ignore-not-found -f -

##@ Tooling

# Installs a Go tool as bin/<name>-<version> and links bin/<name> to it. With the
# version in the file name, a cached bin/ cannot bring the old binary back after
# a bump. $(1) name, $(2) package, $(3) version.
define go-install-tool
@test -x $(LOCALBIN)/$(1)-$(3) || { \
	mkdir -p $(LOCALBIN)/.$(1) && \
	GOBIN=$(LOCALBIN)/.$(1) go install $(2)@$(3) && \
	rm -f $(LOCALBIN)/$(1)-* && \
	mv $(LOCALBIN)/.$(1)/* $(LOCALBIN)/$(1)-$(3) && \
	rmdir $(LOCALBIN)/.$(1); \
}
@ln -sf $(1)-$(3) $(LOCALBIN)/$(1)
endef

# Does the same with a program out of a release archive, which has to match its
# published checksum. $(1) name, $(2) version, $(3) URL of the archive, $(4) URL of
# the checksums, $(5) command that prints a file of an archive, $(6) that file.
define download-tool
@test -x $(LOCALBIN)/$(1)-$(2) || { \
	mkdir -p $(LOCALBIN) && \
	tmp=$$(mktemp -d) && \
	archive="$$tmp/$(notdir $(3))" && \
	curl -sSLf -o "$$archive" "$(3)" && \
	curl -sSLf -o "$$tmp/sums" "$(4)" && \
	(cd "$$tmp" && grep ' $(notdir $(3))$$' sums | sha256sum -c -) && \
	$(5) "$$archive" $(6) > "$$tmp/$(1)" && \
	chmod +x "$$tmp/$(1)" && \
	rm -f $(LOCALBIN)/$(1)-* && \
	mv "$$tmp/$(1)" $(LOCALBIN)/$(1)-$(2) && \
	rm "$$archive" "$$tmp/sums" && \
	rmdir "$$tmp"; \
}
@ln -sf $(1)-$(2) $(LOCALBIN)/$(1)
endef

.PHONY: controller-gen
controller-gen:
	$(call go-install-tool,controller-gen,sigs.k8s.io/controller-tools/cmd/controller-gen,$(CONTROLLER_TOOLS_VERSION))

.PHONY: setup-envtest
setup-envtest:
	$(call go-install-tool,setup-envtest,sigs.k8s.io/controller-runtime/tools/setup-envtest,$(ENVTEST_VERSION))
	@$(ENVTEST) use $(ENVTEST_K8S_VERSION) --bin-dir $(LOCALBIN) -p path >/dev/null

.PHONY: golangci-lint
golangci-lint:
	$(call go-install-tool,golangci-lint,github.com/golangci/golangci-lint/v2/cmd/golangci-lint,$(GOLANGCI_LINT_VERSION))

.PHONY: kustomize
kustomize:
	$(call go-install-tool,kustomize,sigs.k8s.io/kustomize/kustomize/v5,$(KUSTOMIZE_VERSION))

.PHONY: helm
helm:
	$(call go-install-tool,helm,helm.sh/helm/v4/cmd/helm,$(HELM_VERSION))

.PHONY: helm3
helm3:
	$(call go-install-tool,helm3,helm.sh/helm/v3/cmd/helm,$(HELM3_VERSION))

.PHONY: govulncheck
govulncheck:
	$(call go-install-tool,govulncheck,golang.org/x/vuln/cmd/govulncheck,$(GOVULNCHECK_VERSION))

.PHONY: vulncheck
vulncheck: govulncheck ## Report known vulnerabilities reachable from this code.
	$(GOVULNCHECK) ./...

.PHONY: terraform
terraform: release = https://releases.hashicorp.com/terraform/$(TERRAFORM_VERSION)/terraform_$(TERRAFORM_VERSION)
terraform:
	$(call download-tool,terraform,$(TERRAFORM_VERSION),$(release)_linux_amd64.zip,$(release)_SHA256SUMS,unzip -p,terraform)

.PHONY: promtool
promtool: release = https://github.com/prometheus/prometheus/releases/download/v$(PROMETHEUS_VERSION)
promtool: archive = prometheus-$(PROMETHEUS_VERSION).linux-amd64
promtool:
	$(call download-tool,promtool,$(PROMETHEUS_VERSION),$(release)/$(archive).tar.gz,$(release)/sha256sums.txt,tar -xzOf,$(archive)/promtool)

.PHONY: tf-fmt
tf-fmt: terraform ## Fail if the Terraform sources are not formatted.
	$(TERRAFORM) fmt -check -recursive terraform/

.PHONY: tf-validate
tf-validate: terraform ## Test the Terraform module, its example and the guides with the oldest and the newest providers.
	TERRAFORM=$(TERRAFORM) terraform/tests/run.sh

# Prints one of the settings above, so scripts and CI use what this file says:
# make -s print-K3S_VERSION
print-%:
	@echo $($*)

##@ Helm

.PHONY: helm-manifests
helm-manifests: helm-crds helm-rbac ## Sync everything generated into the chart.

.PHONY: helm-crds
helm-crds: manifests ## Sync the generated CRDs into the chart.
	go run ./hack/helmgen -crds -o $(CHART)/templates/crds.yaml

.PHONY: helm-rbac
helm-rbac: manifests ## Sync the generated RBAC rules into the chart.
	go run ./hack/helmgen -o $(CHART)/templates/_rbac-rules.tpl

.PHONY: check-helm-manifests
check-helm-manifests: helm-manifests ## Fail if anything generated in the chart is stale.
	@if [ -n "$$(git status --porcelain charts/)" ]; then \
		echo "the chart is out of date; run 'make helm-manifests' and commit the result"; \
		git --no-pager diff -- charts/; \
		exit 1; \
	fi

# The tests run with -count=1, because Go answers from its cache when only the chart
# has changed.
.PHONY: helm-lint
helm-lint: helm helm3 setup-envtest ## Lint and test the chart with and without its options, with Helm 4 and Helm 3.
	$(HELM) lint $(CHART) $(CHART_LINT_FLAGS)
	$(HELM) lint $(CHART) $(CHART_LINT_FLAGS) $(CHART_LINT_ALL)
	# In a pipe, because bash ignores the exit code of a command in <( ).
	$(HELM) template ci $(CHART) $(CHART_LINT_FLAGS) $(CHART_LINT_ALL) | \
		diff -B - <($(HELM3) template ci $(CHART) $(CHART_LINT_FLAGS) $(CHART_LINT_ALL))
	@if $(HELM) template ci $(CHART) >/dev/null 2>&1; then \
		echo "the chart rendered without azure.clientId; the guard is broken"; \
		exit 1; \
	fi
	KUBEBUILDER_ASSETS="$(shell $(ENVTEST) use $(ENVTEST_K8S_VERSION) --bin-dir $(LOCALBIN) -p path)" \
		HELM=$(HELM) HELM3=$(HELM3) go test -count=1 -run '^TestChart' ./hack

# "spec" is the last part of a PrometheusRule, and all that Prometheus gets to read.
.PHONY: check-alerts
check-alerts: helm promtool ## Check that each alert of the chart fires when it should, and only then.
	mkdir -p dist
	$(HELM) template ci $(CHART) $(CHART_LINT_FLAGS) $(CHART_LINT_ALL) \
		--show-only templates/prometheusrule.yaml | sed '1,/^spec:$$/d; s/^  //' > dist/alerts.yaml
	$(PROMTOOL) check rules dist/alerts.yaml
	$(PROMTOOL) test rules test/alerts/alerts_test.yaml

##@ Release

.PHONY: set-version
set-version: ## Write a version everywhere: make set-version VERSION=x.y.z
	hack/version.sh set "$(VERSION)"

.PHONY: check-version
check-version: ## Fail if a file names another version than the chart.
	hack/version.sh check

.PHONY: package
package: helm build-installer ## Build the chart and the installer into dist/ and check both.
	$(HELM) package $(CHART) --destination dist
	$(HELM) template ci dist/keyvault-certoperator-$(VERSION).tgz $(CHART_LINT_FLAGS) \
		> dist/chart-rendered.yaml
	# The finished files are checked, not their sources: a template can lose an
	# include, and a wrong image name only shows up when somebody installs it.
	go run ./hack/helmgen -verify dist/chart-rendered.yaml -image $(IMAGE):$(VERSION)
	go run ./hack/helmgen -verify dist/install.yaml -image $(IMAGE):v$(VERSION)

##@ End-to-end

.PHONY: e2e
e2e: manifests generate ## Run the end-to-end suite against a local cluster.
	test/e2e/run.sh

.PHONY: e2e-cleanup
e2e-cleanup: ## Remove what the end-to-end suite created.
	test/e2e/run.sh cleanup

.PHONY: e2e-fullstack
e2e-fullstack: manifests generate ## Run the end-to-end suite with cert-manager actually issuing certificates.
	E2E_CERT_MANAGER=1 test/e2e/run.sh

.PHONY: test-install
test-install: package docker-build helm3 ## Install the chart and upgrade released versions, each in a cluster of its own in Docker.
	releases="$$(hack/version.sh upgrade-from)"; \
	$(MAKE) --jobs $(if $(filter output-sync,$(.FEATURES)),--output-sync=target) --no-print-directory test-install/new \
		$$(sed -E 's|.*|test-install/chart/& test-install/installer/&|' <<<"$$releases")

test-install/%:
	test/e2e/install.sh $(subst /, ,$*)
