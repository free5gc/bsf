package processor_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"

	bsfContext "github.com/free5gc/bsf/internal/context"
	"github.com/free5gc/bsf/internal/db"
	"github.com/free5gc/bsf/internal/sbi/processor"
)

type unavailableBindingStore struct {
	db.BsfDbOperation
	failRead bool
}

var errUnavailable = errors.New("test database unavailable")

func (s *unavailableBindingStore) ListPcfBindings(context.Context, db.PcfBindingQuery) ([]*db.PcfBinding, error) {
	if s.failRead {
		return nil, errUnavailable
	}
	return nil, nil
}

func (s *unavailableBindingStore) GetPcfBinding(context.Context, string) (*db.PcfBinding, error) {
	if s.failRead {
		return nil, errUnavailable
	}
	return &db.PcfBinding{BindingId: "existing", Dnn: "internet"}, nil
}

func (*unavailableBindingStore) CreatePcfBinding(context.Context, *db.PcfBinding) error {
	return errUnavailable
}

func (*unavailableBindingStore) UpdatePcfBinding(context.Context, *db.PcfBinding, *db.PcfBinding) error {
	return errUnavailable
}

func (*unavailableBindingStore) DeletePcfBinding(context.Context, string) error {
	return errUnavailable
}

func bindingRouter(t *testing.T) *gin.Engine {
	t.Helper()
	old := bsfContext.BsfSelf
	bsfContext.BsfSelf = &bsfContext.BSFContext{
		PcfBindings: make(map[string]*db.PcfBinding), DefaultBindingTTL: time.Hour,
	}
	t.Cleanup(func() { bsfContext.BsfSelf = old })
	r := gin.New()
	r.POST("/bindings", processor.CreatePCFBinding)
	r.GET("/bindings", processor.GetPCFBindings)
	r.PATCH("/bindings/:bindingId", processor.UpdateIndPCFBinding)
	r.DELETE("/bindings/:bindingId", processor.DeleteIndPCFBinding)
	r.GET("/bindings/:bindingId", processor.GetIndPCFBinding)
	return r
}

func bindingRequest(r *gin.Engine, method, path, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequestWithContext(context.Background(), method, path, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	r.ServeHTTP(response, req)
	return response
}

const createBody = `{"supi":"imsi-208930000000077","dnn":"internet","snssai":{"sst":1}}`

func TestBindingEndpointStoreErrors(t *testing.T) {
	r := bindingRouter(t)
	store := &unavailableBindingStore{}
	bsfContext.BsfSelf.SetBindingStore(store)
	cached := &db.PcfBinding{BindingId: "existing", Dnn: "internet"}
	bsfContext.BsfSelf.PcfBindings["existing"] = cached
	for _, tc := range []struct{ method, path, body string }{
		{http.MethodPost, "/bindings", createBody},
		{http.MethodPatch, "/bindings/existing", `{"pcfId":"new"}`},
		{http.MethodDelete, "/bindings/existing", ""},
	} {
		response := bindingRequest(r, tc.method, tc.path, tc.body)
		require.Equal(t, http.StatusServiceUnavailable, response.Code, "%s %s", tc.method, tc.path)
		require.Empty(t, response.Header().Get("Location"))
	}
	require.Len(t, bsfContext.BsfSelf.PcfBindings, 1)
	require.Equal(t, cached, bsfContext.BsfSelf.PcfBindings["existing"])
	require.Nil(t, cached.PcfId)
	store.failRead = true
	for _, path := range []string{"/bindings", "/bindings/uncached"} {
		require.Equal(t, http.StatusServiceUnavailable, bindingRequest(r, http.MethodGet, path, "").Code)
	}
}

func TestConcurrentBindingRequests(t *testing.T) {
	r := bindingRouter(t)
	const requests = 8
	start := make(chan struct{})
	results := make(chan *httptest.ResponseRecorder, requests)
	for range requests {
		go func() {
			<-start
			results <- bindingRequest(r, http.MethodPost, "/bindings", createBody)
		}()
	}
	close(start)
	var path string
	count := make(map[int]int)
	for range requests {
		resp := <-results
		count[resp.Code]++
		if resp.Code == http.StatusCreated {
			path = strings.Replace(resp.Header().Get("Location"), "/nbsf-management/v1/pcfBindings/", "/bindings/", 1)
		}
	}
	require.Equal(t, map[int]int{http.StatusCreated: 1, http.StatusForbidden: requests - 1}, count)

	start = make(chan struct{})
	for _, body := range []string{`{"pcfId":"changed"}`, `{"pcfFqdn":"pcf.local"}`} {
		go func() {
			<-start
			results <- bindingRequest(r, http.MethodPatch, path, body)
		}()
	}
	close(start)
	for range 2 {
		require.Equal(t, http.StatusOK, (<-results).Code)
	}
	response := bindingRequest(r, http.MethodGet, path, "")
	require.Equal(t, http.StatusOK, response.Code)
	require.Contains(t, response.Body.String(), `"pcfId":"changed"`)
	require.Contains(t, response.Body.String(), `"pcfFqdn":"pcf.local"`)
}
