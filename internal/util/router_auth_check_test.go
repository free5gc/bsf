package util_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	bsf_context "github.com/free5gc/bsf/internal/context"
	"github.com/free5gc/bsf/internal/util"
	"github.com/free5gc/openapi/models"
)

func saveOAuthState(t *testing.T) {
	t.Helper()
	self := bsf_context.BsfSelf
	required, certPem, nrfID, nrfURI := self.OAuth2Required, self.NrfCertPem, self.NrfNfInstanceID, self.NrfUri
	t.Cleanup(func() {
		self.OAuth2Required, self.NrfCertPem, self.NrfNfInstanceID, self.NrfUri = required, certPem, nrfID, nrfURI
	})
}

func newAuthRouter() *gin.Engine {
	gin.SetMode(gin.TestMode)
	router := gin.New()
	authCheck := util.NewRouterAuthorizationCheck(models.Nrf_NFMgmt_ServiceName_NBSF_MANAGEMENT)
	group := router.Group("/nbsf-management/v1")
	group.Use(func(c *gin.Context) {
		authCheck.Check(c, bsf_context.BsfSelf)
	})
	group.GET("/pcfBindings", func(c *gin.Context) {
		c.Status(http.StatusNoContent)
	})
	return router
}

func doRequest(t *testing.T, router *gin.Engine, authorization string) int {
	t.Helper()
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet,
		"/nbsf-management/v1/pcfBindings", nil)
	require.NoError(t, err)
	if authorization != "" {
		req.Header.Set("Authorization", authorization)
	}
	rr := httptest.NewRecorder()
	router.ServeHTTP(rr, req)
	return rr.Code
}

func TestRouterAuthorizationCheck(t *testing.T) {
	saveOAuthState(t)
	self := bsf_context.BsfSelf
	router := newAuthRouter()

	t.Run("oauth2 not required: request without token passes", func(t *testing.T) {
		self.OAuth2Required = false
		assert.Equal(t, http.StatusNoContent, doRequest(t, router, ""))
	})

	t.Run("oauth2 required: request without token is rejected", func(t *testing.T) {
		self.OAuth2Required = true
		assert.Equal(t, http.StatusUnauthorized, doRequest(t, router, ""))
	})

	t.Run("oauth2 required: request with invalid token is rejected", func(t *testing.T) {
		self.OAuth2Required = true
		assert.Equal(t, http.StatusUnauthorized, doRequest(t, router, "Bearer invalid.token.value"))
	})
}

func TestSetOAuth2Required(t *testing.T) {
	saveOAuthState(t)
	self := bsf_context.BsfSelf

	t.Run("disabling clears the OAuth2 state", func(t *testing.T) {
		self.OAuth2Required = true
		self.NrfNfInstanceID = "some-nrf-id"
		require.NoError(t, self.SetOAuth2Required(false))
		assert.False(t, self.OAuth2Required)
		assert.Empty(t, self.NrfNfInstanceID)
	})

	t.Run("enabling without NRF certificate fails", func(t *testing.T) {
		self.OAuth2Required = false
		self.NrfCertPem = ""
		self.NrfUri = "http://127.0.0.10:8000"
		assert.Error(t, self.SetOAuth2Required(true))
		assert.False(t, self.OAuth2Required)
	})
}
