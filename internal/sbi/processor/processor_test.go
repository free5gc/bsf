/*
 * BSF Unit Tests
 */

package processor_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	bsfContext "github.com/free5gc/bsf/internal/context"
	"github.com/free5gc/bsf/internal/sbi/processor"
	"github.com/free5gc/openapi/models"
)

func TestCreatePCFBinding(t *testing.T) {
	// Initialize BSF context
	bsfContext.InitBsfContext()

	// Set up Gin router
	gin.SetMode(gin.TestMode)
	router := gin.Default()
	router.POST("/pcfBindings", processor.CreatePCFBinding)

	// Create test request
	pcfBinding := models.Bsf_Mgmt_PcfBinding{
		Dnn:     "internet",
		Snssai:  &models.Snssai{Sst: 1, Sd: "010203"},
		Supi:    "imsi-208930000000001",
		PcfFqdn: "pcf.free5gc.org",
		PcfIpEndPoints: []models.Nrf_NFMgmt_IpEndPoint{
			{
				Ipv4Address: "127.0.0.1",
				Port:        8000,
			},
		},
	}

	jsonData, err := json.Marshal(pcfBinding)
	assert.NoError(t, err)

	// Create HTTP request
	req, err := http.NewRequestWithContext(context.Background(), "POST", "/pcfBindings", bytes.NewBuffer(jsonData))
	assert.NoError(t, err)
	req.Header.Set("Content-Type", "application/json")

	// Create response recorder
	rr := httptest.NewRecorder()

	// Execute request
	router.ServeHTTP(rr, req)

	// Assert response
	assert.Equal(t, http.StatusCreated, rr.Code)

	var response models.Bsf_Mgmt_PcfBinding
	err = json.Unmarshal(rr.Body.Bytes(), &response)
	assert.NoError(t, err)
	assert.Equal(t, "internet", response.Dnn)
	assert.Equal(t, "imsi-208930000000001", response.Supi)

	// Check Location header contains binding ID
	location := rr.Header().Get("Location")
	assert.Contains(t, location, "/nbsf-management/v1/pcfBindings/")
}

func TestGetPCFBindings(t *testing.T) {
	// Initialize BSF context
	bsfContext.InitBsfContext()

	// Create a test binding first
	binding := &bsfContext.PcfBinding{
		Dnn:     "internet",
		Snssai:  &models.Snssai{Sst: 1, Sd: "010203"},
		Supi:    stringPtr("imsi-208930000000001"),
		PcfFqdn: stringPtr("pcf.free5gc.org"),
	}
	bindingId := bsfContext.BsfSelf.CreatePcfBinding(binding)

	// Set up Gin router
	gin.SetMode(gin.TestMode)
	router := gin.Default()
	router.GET("/pcfBindings", processor.GetPCFBindings)

	// Create HTTP request with query parameters
	req, err := http.NewRequestWithContext(
		context.Background(),
		"GET",
		"/pcfBindings?supi=imsi-208930000000001&dnn=internet",
		nil,
	)
	assert.NoError(t, err)

	// Create response recorder
	rr := httptest.NewRecorder()

	// Execute request
	router.ServeHTTP(rr, req)

	// Assert response
	assert.Equal(t, http.StatusOK, rr.Code)

	var response models.Bsf_Mgmt_PcfBinding
	err = json.Unmarshal(rr.Body.Bytes(), &response)
	assert.NoError(t, err)
	assert.Equal(t, "internet", response.Dnn)
	assert.Equal(t, "imsi-208930000000001", response.Supi)

	// Clean up
	bsfContext.BsfSelf.DeletePcfBinding(bindingId)
}

func TestGetPCFBindingsQueryValidation(t *testing.T) {
	bsfContext.InitBsfContext()

	gin.SetMode(gin.TestMode)
	router := gin.New()
	router.GET("/pcfBindings", processor.GetPCFBindings)

	const supi, gpsi = "imsi-208930000000001", "msisdn-0900000000"
	noUeAddress := []string{"query: ipv4Addr", "query: ipv6Prefix", "query: macAddr48"}

	// Every rejection is a 400 ProblemDetails sent as application/problem+json, with a
	// cause from 3GPP TS 29.500 table 5.2.7.2-1 and invalidParams (NOTE 1 of that table).
	rejected := []struct {
		name   string
		query  url.Values
		cause  string
		params []string
	}{
		{
			name:   "no query parameters",
			query:  url.Values{},
			cause:  "MANDATORY_QUERY_PARAM_MISSING",
			params: noUeAddress,
		},
		{
			name:   "supi only",
			query:  url.Values{"supi": {supi}},
			cause:  "MANDATORY_QUERY_PARAM_MISSING",
			params: noUeAddress,
		},
		{
			name:   "gpsi only",
			query:  url.Values{"gpsi": {gpsi}},
			cause:  "MANDATORY_QUERY_PARAM_MISSING",
			params: noUeAddress,
		},
		{
			name:   "dnn only",
			query:  url.Values{"dnn": {"internet"}},
			cause:  "MANDATORY_QUERY_PARAM_MISSING",
			params: noUeAddress,
		},
		{
			name:   "snssai and dnn without ue identity",
			query:  url.Values{"dnn": {"internet"}, "snssai": {`{"sst":1}`}},
			cause:  "MANDATORY_QUERY_PARAM_MISSING",
			params: noUeAddress,
		},
		{
			name:   "ipv4Addr and macAddr48",
			query:  url.Values{"ipv4Addr": {"10.60.0.1"}, "macAddr48": {"00-11-22-33-44-55"}},
			cause:  "MANDATORY_QUERY_PARAM_INCORRECT",
			params: []string{"query: ipv4Addr", "query: macAddr48"},
		},
		{
			name: "all three ue addresses",
			query: url.Values{
				"ipv4Addr":   {"10.60.0.1"},
				"ipv6Prefix": {"2001:db8::1/128"},
				"macAddr48":  {"00-11-22-33-44-55"},
			},
			cause:  "MANDATORY_QUERY_PARAM_INCORRECT",
			params: noUeAddress,
		},
		{
			name:   "ipDomain with ipv6Prefix",
			query:  url.Values{"ipv6Prefix": {"2001:db8::1/128"}, "ipDomain": {"domain1"}},
			cause:  "OPTIONAL_QUERY_PARAM_INCORRECT",
			params: []string{"query: ipDomain"},
		},
		{
			name:   "ipDomain with supi and dnn",
			query:  url.Values{"supi": {supi}, "dnn": {"internet"}, "ipDomain": {"domain1"}},
			cause:  "OPTIONAL_QUERY_PARAM_INCORRECT",
			params: []string{"query: ipDomain"},
		},
		{
			name:   "snssai not json",
			query:  url.Values{"ipv4Addr": {"10.60.0.1"}, "snssai": {"not-json"}},
			cause:  "OPTIONAL_QUERY_PARAM_INCORRECT",
			params: []string{"query: snssai"},
		},
	}
	for _, tc := range rejected {
		t.Run("rejects "+tc.name, func(t *testing.T) {
			rr := serveQuery(t, router, "/pcfBindings", tc.query)
			require.Equal(t, http.StatusBadRequest, rr.Code, rr.Body.String())
			assert.Equal(t, "application/problem+json", rr.Header().Get("Content-Type"))

			var problem models.ProblemDetails
			require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &problem))
			assert.EqualValues(t, http.StatusBadRequest, problem.Status)
			assert.Equal(t, tc.cause, problem.Cause)

			params := make([]string, 0, len(problem.InvalidParams))
			for _, ip := range problem.InvalidParams {
				params = append(params, ip.Param)
			}
			assert.Equal(t, tc.params, params)
		})
	}

	// Queries that identify a UE must still pass the validation:
	// 200 with the binding, or 204 when none matches (3GPP TS 29.521 clause 4.2.4.2).
	accepted := []struct {
		name  string
		query url.Values
	}{
		{"ipv4Addr only", url.Values{"ipv4Addr": {"10.60.0.1"}}},
		{"ipv6Prefix only", url.Values{"ipv6Prefix": {"2001:db8::1/128"}}},
		{"macAddr48 only", url.Values{"macAddr48": {"00-11-22-33-44-55"}}},
		{"supi and dnn", url.Values{"supi": {supi}, "dnn": {"internet"}}},
		{"gpsi and dnn", url.Values{"gpsi": {gpsi}, "dnn": {"internet"}}},
	}
	for _, tc := range accepted {
		t.Run("accepts "+tc.name, func(t *testing.T) {
			rr := serveQuery(t, router, "/pcfBindings", tc.query)
			assert.Contains(t, []int{http.StatusOK, http.StatusNoContent}, rr.Code, rr.Body.String())
		})
	}
}

func TestGetPCFForUeBindingsQueryValidation(t *testing.T) {
	bsfContext.InitBsfContext()

	gin.SetMode(gin.TestMode)
	router := gin.New()
	router.GET("/pcf-ue-bindings", processor.GetPCFForUeBindings)

	rr := serveQuery(t, router, "/pcf-ue-bindings", url.Values{})
	assert.Equal(t, http.StatusBadRequest, rr.Code)
	assert.Equal(t, "application/problem+json", rr.Header().Get("Content-Type"))
	var problem models.ProblemDetails
	assert.NoError(t, json.Unmarshal(rr.Body.Bytes(), &problem))
	assert.Equal(t, "MANDATORY_QUERY_PARAM_MISSING", problem.Cause)
	assert.Len(t, problem.InvalidParams, 2)

	for _, query := range []url.Values{
		{"supi": {"imsi-208930000000001"}},
		{"gpsi": {"msisdn-0900000000"}},
	} {
		res := serveQuery(t, router, "/pcf-ue-bindings", query)
		assert.Equal(t, http.StatusOK, res.Code, query.Encode())
	}
}

func serveQuery(t *testing.T, router *gin.Engine, path string, query url.Values) *httptest.ResponseRecorder {
	t.Helper()
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, path+"?"+query.Encode(), nil)
	require.NoError(t, err)
	rr := httptest.NewRecorder()
	router.ServeHTTP(rr, req)
	return rr
}

func TestDeleteIndPCFBinding(t *testing.T) {
	// Initialize BSF context
	bsfContext.InitBsfContext()

	// Create a test binding first
	binding := &bsfContext.PcfBinding{
		Dnn:     "internet",
		Snssai:  &models.Snssai{Sst: 1, Sd: "010203"},
		Supi:    stringPtr("imsi-208930000000001"),
		PcfFqdn: stringPtr("pcf.free5gc.org"),
	}
	bindingId := bsfContext.BsfSelf.CreatePcfBinding(binding)

	// Set up Gin router
	gin.SetMode(gin.TestMode)
	router := gin.Default()
	router.DELETE("/pcfBindings/:bindingId", processor.DeleteIndPCFBinding)

	// Create HTTP request
	req, err := http.NewRequestWithContext(context.Background(), "DELETE", "/pcfBindings/"+bindingId, nil)
	assert.NoError(t, err)

	// Create response recorder
	rr := httptest.NewRecorder()

	// Execute request
	router.ServeHTTP(rr, req)

	// Assert response
	assert.Equal(t, http.StatusNoContent, rr.Code)

	// Verify binding was deleted
	_, exists := bsfContext.BsfSelf.PcfBindings[bindingId]
	assert.False(t, exists)
}

// Helper functions
func stringPtr(s string) *string {
	return &s
}
