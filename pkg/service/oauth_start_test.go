package service_test

import (
	"context"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/h2non/gock"

	"github.com/free5gc/bsf/pkg/factory"
	"github.com/free5gc/bsf/pkg/service"
	"github.com/free5gc/openapi"
)

func TestStartRejectsMissingNRFCertificate(t *testing.T) {
	cfg := &factory.Config{
		Info: &factory.Info{Version: factory.BsfExpectedConfigVersion},
		Configuration: &factory.Configuration{
			NrfUri: "http://127.0.0.10:8000", NrfCertPem: filepath.Join(t.TempDir(), "missing.pem"),
			Sbi: &factory.Sbi{Scheme: "http", BindingIPv4: "127.0.0.1", RegisterIPv4: "127.0.0.1"},
		},
		Logger: &factory.Logger{Level: "info"},
	}
	previous := factory.BsfConfig
	factory.BsfConfig = cfg
	t.Cleanup(func() { factory.BsfConfig = previous })
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	app, err := service.NewApp(ctx, cfg, "")
	if err != nil {
		t.Fatal(err)
	}
	openapi.InterceptInnerHttp2Client(t, false)
	t.Cleanup(gock.OffAll)
	gock.New(cfg.Configuration.NrfUri).
		Put("/nnrf-nfm/v1/nf-instances/" + app.Context().NfId).
		Reply(http.StatusCreated).
		JSON(map[string]any{
			"nfInstanceId": app.Context().NfId,
			"nfType":       "BSF",
			"nfStatus":     "REGISTERED",
			"customInfo":   map[string]bool{"oauth2": true},
		})
	if err = app.Start(); err == nil || !strings.Contains(err.Error(), "missing.pem") || !gock.IsDone() {
		t.Fatalf("startup error = %v, registration handled = %v", err, gock.IsDone())
	}
}
