package processor_test

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"

	bsfContext "github.com/free5gc/bsf/internal/context"
	"github.com/free5gc/bsf/internal/sbi/processor"
	"github.com/free5gc/openapi/models"
)

func TestMbsRegistration(t *testing.T) {
	old := bsfContext.BsfSelf
	t.Cleanup(func() { bsfContext.BsfSelf = old })
	ctx := &bsfContext.BSFContext{PcfMbsBindings: make(map[string]*bsfContext.PcfMbsBinding)}
	bsfContext.BsfSelf = ctx
	const path = "/nbsf-management/v1/pcf-mbs-bindings"
	router := gin.New()
	router.POST(path, processor.CreatePCFMbsBinding)
	post := func(body string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, path, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		router.ServeHTTP(w, req)
		return w
	}

	missing := post(`{"pcfFqdn":"pcf.example.org"}`)
	require.Equal(t, http.StatusBadRequest, missing.Code)
	require.Empty(t, ctx.PcfMbsBindings)

	// Separate requests decode into different pointers even for identical TMGIs.
	const session = `{"tmgi":{"mbsServiceId":"000001","plmnId":{"mcc":"208","mnc":"93"}}}`
	const count = 16
	start := make(chan struct{})
	results := make(chan *httptest.ResponseRecorder, count)
	for i := range count {
		go func() {
			<-start
			results <- post(fmt.Sprintf(`{"mbsSessionId":%s,"pcfFqdn":"pcf%d.example.org"}`, session, i))
		}()
	}
	close(start)
	var created, conflicts []*httptest.ResponseRecorder
	for range count {
		w := <-results
		if w.Code == http.StatusCreated {
			created = append(created, w)
		} else {
			conflicts = append(conflicts, w)
		}
	}
	require.Len(t, created, 1)
	require.Len(t, ctx.PcfMbsBindings, 1)
	var winner models.Bsf_Mgmt_PcfMbsBinding
	require.NoError(t, json.Unmarshal(created[0].Body.Bytes(), &winner))
	require.NotEmpty(t, winner.PcfFqdn)
	id := strings.TrimPrefix(created[0].Header().Get("Location"), path+"/")
	require.Contains(t, ctx.PcfMbsBindings, id)
	require.Len(t, ctx.QueryPcfMbsBindings(winner.MbsSessionId), 1)
	for _, w := range conflicts {
		require.Equal(t, http.StatusForbidden, w.Code)
		require.Empty(t, w.Header().Get("Location"))
		require.Equal(t, "application/problem+json", w.Header().Get("Content-Type"))
		var problem models.Bsf_Mgmt_MbsExtProblemDetails
		require.NoError(t, json.Unmarshal(w.Body.Bytes(), &problem))
		require.EqualValues(t, http.StatusForbidden, problem.Status)
		require.Equal(t, "EXISTING_BINDING_INFO_FOUND", problem.Cause)
		require.Equal(t, winner.PcfFqdn, problem.PcfFqdn)
	}

	// A concurrent PATCH publishes a new version without changing a reader's snapshot.
	before := ctx.PcfMbsBindings[id]
	router.PATCH(path+"/:bindingId", processor.ModifyIndPCFMbsBinding)
	for _, patch := range []string{
		`{"pcfFqdn":"new.example.org"}`,
		`{"pcfIpEndPoints":[{"ipv4Address":"192.0.2.8"}]}`,
	} {
		go func() {
			w := httptest.NewRecorder()
			req := httptest.NewRequestWithContext(t.Context(), http.MethodPatch, path+"/"+id, strings.NewReader(patch))
			req.Header.Set("Content-Type", "application/merge-patch+json")
			router.ServeHTTP(w, req)
			results <- w
		}()
	}
	first, second := <-results, <-results
	require.Equal(t, http.StatusOK, first.Code)
	require.Equal(t, http.StatusOK, second.Code)
	require.Equal(t, winner.PcfFqdn, *before.PcfFqdn)
	require.Empty(t, before.PcfIpEndPoints)
	updated := post(created[0].Body.String())
	require.Equal(t, http.StatusForbidden, updated.Code)
	require.Contains(t, updated.Body.String(), "new.example.org")
	require.Contains(t, updated.Body.String(), "192.0.2.8")

	other := strings.Replace(session, "000001", "000002", 1)
	body := `{"mbsSessionId":` + other + `,"pcfIpEndPoints":[{"ipv4Address":"192.0.2.1"}]}`
	require.Equal(t, http.StatusCreated, post(body).Code)
	duplicate := post(strings.Replace(body, "192.0.2.1", "192.0.2.2", 1))
	require.Equal(t, http.StatusForbidden, duplicate.Code)
	require.Contains(t, duplicate.Body.String(), "192.0.2.1")
	require.NotContains(t, duplicate.Body.String(), "192.0.2.2")
	require.True(t, ctx.DeletePcfMbsBinding(id))
	require.Equal(t, http.StatusCreated, post(created[0].Body.String()).Code)
	require.Len(t, ctx.PcfMbsBindings, 2)

	const ssm = `{"mbsSessionId":{"ssm":{"sourceIpAddr":{"ipv4Addr":"192.0.2.1"},` +
		`"destIpAddr":{"ipv4Addr":"232.0.0.1"}}},"pcfFqdn":"ssm.example.org"}`
	require.Equal(t, http.StatusCreated, post(ssm).Code)
	require.Equal(t, http.StatusForbidden, post(ssm).Code)
	require.Equal(t, http.StatusCreated, post(strings.Replace(ssm, "232.0.0.1", "232.0.0.2", 1)).Code)
}
