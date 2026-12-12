package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The bundled UI proxies (nginx) sit in front of the API gateway. nginx
// defaults client_max_body_size to 1m, while the gateway accepts
// MAX_UPLOAD_SIZE_MB (50 by default), so an upload the gateway would take can
// be rejected with HTTP 413 by the proxy before it ever arrives (#803).
//
// Both shipped proxy templates must therefore carry a body limit that is
// aligned with the gateway's upload limit: the Docker image through a
// BOMHORT_MAX_BODY_SIZE environment value, the Helm chart through
// apiGateway.maxUploadSizeMB.

func repoRoot(t *testing.T) string {
	t.Helper()
	// backend/internal/config -> repository root
	root, err := filepath.Abs("../../..")
	if err != nil {
		t.Fatalf("failed to resolve repo root: %v", err)
	}
	return root
}

func readRepoFile(t *testing.T, rel string) string {
	t.Helper()
	path := filepath.Join(repoRoot(t), rel)
	body, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("failed to read %s: %v", rel, err)
	}
	return string(body)
}

func TestDockerUINginxTemplateAllowsTheGatewayUploadLimit(t *testing.T) {
	template := readRepoFile(t, "ui/nginx.conf.template")

	if !strings.Contains(template, "client_max_body_size ${BOMHORT_MAX_BODY_SIZE};") {
		t.Errorf("ui/nginx.conf.template does not set client_max_body_size from ${BOMHORT_MAX_BODY_SIZE}; " +
			"nginx then falls back to 1m and rejects uploads the gateway accepts (#803)")
	}

	// envsubst only renders placeholders for variables that are defined, so the
	// image has to carry a default or the directive renders empty and nginx
	// refuses to start.
	dockerfile := readRepoFile(t, "ui/Dockerfile")
	if !strings.Contains(dockerfile, "ENV BOMHORT_MAX_BODY_SIZE=") {
		t.Errorf("ui/Dockerfile does not define a default BOMHORT_MAX_BODY_SIZE, " +
			"so ${BOMHORT_MAX_BODY_SIZE} would render empty and nginx would fail to start")
	}
}

func TestHelmUINginxConfigmapAllowsTheGatewayUploadLimit(t *testing.T) {
	configmap := readRepoFile(t, "deploy/helm/bomhort/templates/configmap-nginx.yaml")

	if !strings.Contains(configmap, "client_max_body_size {{ .Values.apiGateway.maxUploadSizeMB | default 50 }}m;") {
		t.Errorf("deploy/helm/bomhort/templates/configmap-nginx.yaml does not set client_max_body_size " +
			"from apiGateway.maxUploadSizeMB; the UI proxy then keeps nginx's 1m default while the " +
			"gateway accepts more (#803)")
	}

	values := readRepoFile(t, "deploy/helm/bomhort/values.yaml")
	if !strings.Contains(values, "maxUploadSizeMB:") {
		t.Errorf("deploy/helm/bomhort/values.yaml no longer exposes apiGateway.maxUploadSizeMB, " +
			"so the UI proxy limit cannot follow the gateway limit")
	}
}

func TestComposeUIPassesTheGatewayUploadLimitToTheProxy(t *testing.T) {
	compose := readRepoFile(t, "docker-compose.yml")

	if !strings.Contains(compose, "BOMHORT_MAX_BODY_SIZE: ${MAX_UPLOAD_SIZE_MB:-50}m") {
		t.Errorf("docker-compose.yml does not pass the gateway's MAX_UPLOAD_SIZE_MB to the UI container " +
			"as BOMHORT_MAX_BODY_SIZE, so the two limits can drift apart (#803)")
	}
}
