package sbi

import (
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"

	bsfContext "github.com/free5gc/bsf/internal/context"
	"github.com/free5gc/openapi/models"
	"github.com/free5gc/openapi/oauth"
)

func TestManagementRouteOAuth(t *testing.T) {
	const realm = `Bearer realm="https://bsf.example:443/nbsf-management/v1"`
	issuer := uuid.NewString()
	cert := filepath.Join(t.TempDir(), "nrf.pem")
	key, err := oauth.GenerateRSAKeyPair("", "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = oauth.GenerateCertificate("nrf", issuer, cert, &key.PublicKey, nil, key); err != nil {
		t.Fatal(err)
	}
	bsf := &bsfContext.BSFContext{
		NfId: uuid.NewString(), RegisterIPv4: "bsf.example", UriScheme: "https", SBIPort: 443, NrfCertPem: cert,
	}
	router := gin.New()
	addManagementService(router, bsf)
	request := func(status int, challenge string, headers ...string) {
		t.Helper()
		req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/nbsf-management/v1/", nil)
		for _, h := range headers {
			req.Header.Add("Authorization", h)
		}
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)
		if rec.Code != status || rec.Header().Get("WWW-Authenticate") != challenge {
			t.Fatalf("got %d %q, want %d %q", rec.Code, rec.Header().Get("WWW-Authenticate"), status, challenge)
		}
	}
	request(401, realm)
	profile := &models.Nrf_NFMgmt_NFProfile{CustomInfo: map[string]interface{}{"oauth2": true}}
	if err = bsf.ApplyNRFPolicy(profile); err != nil {
		t.Fatal(err)
	}
	request(401, realm)
	request(401, realm, "Basic credentials")
	request(401, realm+`, error="invalid_token"`, "Bearer invalid")
	signed := func(iss, aud, scope string, expiration bool) string {
		t.Helper()
		claims := jwt.MapClaims{"iss": iss, "aud": aud, "scope": scope}
		if expiration {
			claims["exp"] = time.Now().Add(time.Minute).Unix()
		}
		token, signErr := jwt.NewWithClaims(jwt.SigningMethodRS512, claims).SignedString(key)
		if signErr != nil {
			t.Fatal(signErr)
		}
		return "Bearer " + token
	}
	const scope = "nbsf-management"
	valid := signed(issuer, bsf.NfId, scope, true)
	request(200, "", valid)
	request(400, realm+`, error="invalid_request"`, valid, valid)
	request(403, realm+`, error="insufficient_scope", scope="nbsf-management"`, signed(issuer, "BSF", "nnrf-nfm", true))
	request(401, realm+`, error="invalid_token"`, signed(uuid.NewString(), bsf.NfId, scope, true))
	request(401, realm+`, error="invalid_token"`, signed(issuer, "NRF", scope, true))
	request(401, realm+`, error="invalid_token"`, signed(issuer, bsf.NfId, scope, false))
	if bsf.ApplyNRFPolicy(&models.Nrf_NFMgmt_NFProfile{}) == nil {
		t.Fatal("accepted a missing OAuth policy after OAuth was enabled")
	}
	request(401, realm)
	profile.CustomInfo = map[string]interface{}{"oauth2": false}
	if err = bsf.ApplyNRFPolicy(profile); err != nil {
		t.Fatal(err)
	}
	request(200, "")
}
