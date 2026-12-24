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
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/assert"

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

	testCases := []struct {
		name  string
		query string
	}{
		{"no query parameters", ""},
		{"supi only", "?supi=imsi-208930000000001"},
		{"gpsi only", "?gpsi=msisdn-0900000000"},
		{"dnn only", "?dnn=internet"},
		{"snssai and dnn without ue identity", `?dnn=internet&snssai={"sst":1}`},
		{"more than one ue address", "?ipv4Addr=10.60.0.1&macAddr48=00-11-22-33-44-55"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			req, err := http.NewRequestWithContext(
				context.Background(), http.MethodGet, "/pcfBindings"+tc.query, nil)
			assert.NoError(t, err)

			rr := httptest.NewRecorder()
			router.ServeHTTP(rr, req)

			assert.Equal(t, http.StatusBadRequest, rr.Code)
		})
	}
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
