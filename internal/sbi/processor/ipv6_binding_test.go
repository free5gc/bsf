package processor_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mongodb.org/mongo-driver/bson"
	"go.mongodb.org/mongo-driver/bson/primitive"
	"go.mongodb.org/mongo-driver/event"
	"go.mongodb.org/mongo-driver/mongo/integration/mtest"
	"go.mongodb.org/mongo-driver/mongo/options"

	bsfContext "github.com/free5gc/bsf/internal/context"
	"github.com/free5gc/bsf/internal/sbi/processor"
	"github.com/free5gc/bsf/internal/util"
	"github.com/free5gc/openapi/models"
)

const (
	moreCommand       = "getMore"
	testMiddle        = "2001:db8:471::/48"
	existsKey         = "$exists"
	testNarrow        = "2001:db8:471::/96"
	findFailure       = "failed find"
	equivalentPrefix  = "2001:0db8:471::/64"
	invalidPrefix     = "invalid"
	sliceKey          = "snssai"
	updateCommand     = "update"
	killCommand       = "killCursors"
	idHeader          = "X-BSF-Binding-ID"
	prefixPath        = bindingsPath + "?ipv6Prefix="
	hostPath          = prefixPath + testHost
	otherHost         = "2001:db8:472::1"
	otherSD           = "010203"
	rightID           = "right"
	wrongID           = "wrong"
	broadID           = "broad"
	filterKey         = "filter"
	prefixKey         = "ipv6_prefix"
	testDNN           = "internet"
	testPrefix        = "2001:db8:471::/64"
	testHost          = "2001:db8:471::5"
	testWide          = "2001:db8::/32"
	bindingsPath      = "/pcfBindings"
	individualPath    = bindingsPath + "/:bindingId"
	contentTypeHeader = "Content-Type"
	jsonMediaType     = "application/json"
)

func TestIPv6DiscoveryAndRegistration(t *testing.T) {
	previous := bsfContext.BsfSelf
	t.Cleanup(func() { bsfContext.BsfSelf = previous })
	bsfContext.BsfSelf = &bsfContext.BSFContext{PcfBindings: make(map[string]*bsfContext.PcfBinding)}
	router := gin.New()
	router.POST(bindingsPath, processor.CreatePCFBinding)
	router.GET(bindingsPath, processor.GetPCFBindings)

	for i, prefix := range []string{testWide, testPrefix, testPrefix} {
		body := `{"dnn":"internet","snssai":{"sst":1},"ipv6Prefix":"` + prefix + `"}`
		req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, bindingsPath, strings.NewReader(body))
		req.Header.Set(contentTypeHeader, jsonMediaType)
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)
		if i == 2 {
			require.Equal(t, http.StatusForbidden, rec.Code)
		} else {
			require.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())
		}
	}

	for query, want := range map[string]string{
		testPrefix:                 testPrefix,
		testHost:                   testPrefix,
		"2001:db8:471::5/128":      testPrefix,
		"2001:0DB8:0471:0000::/64": testPrefix,
		testMiddle:                 testWide,
		otherHost:                  testWide,
		"2001:db9::1":              "",
		invalidPrefix:              "",
	} {
		target := prefixPath + url.QueryEscape(query)
		req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, target, nil)
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)
		if want == "" {
			require.Equal(t, http.StatusNoContent, rec.Code, query)
			require.Empty(t, rec.Body.String())
			continue
		}
		if !assert.Equal(t, http.StatusOK, rec.Code, query) {
			continue
		}
		var response models.Bsf_Mgmt_PcfBinding
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &response))
		require.Equal(t, want, response.Ipv6Prefix, query)
	}
}

func mongoBinding(id, prefix, sd string) bson.D {
	return bson.D{
		{Key: "_id", Value: id},
		{Key: prefixKey, Value: prefix},
		{Key: "dnn", Value: testDNN},
		{Key: sliceKey, Value: models.Snssai{Sst: 1, Sd: sd}},
	}
}

func TestIPv6LiteralSSTOnly(t *testing.T) {
	mt := mtest.New(t, mtest.NewOptions().ClientType(mtest.Mock))
	mt.Run("stored SD", func(mt *mtest.T) {
		previous := bsfContext.BsfSelf
		defer func() { bsfContext.BsfSelf = previous }()
		bsfContext.BsfSelf = &bsfContext.BSFContext{
			MongoDatabase: mt.DB, PcfBindings: make(map[string]*bsfContext.PcfBinding),
		}
		ns := mt.DB.Name() + "." + bsfContext.PCF_BINDINGS_COLLECTION
		row := mongoBinding(rightID, testPrefix, otherSD)
		mt.AddMockResponses(mtest.CreateCursorResponse(0, ns, mtest.FirstBatch, row),
			mtest.CreateCursorResponse(0, ns, mtest.FirstBatch, row))
		router := gin.New()
		router.GET(bindingsPath, processor.GetPCFBindings)
		params := url.Values{"ipv6Prefix": {testPrefix}, "dnn": {testDNN}, sliceKey: {`{"sst":1}`}}
		req := httptest.NewRequestWithContext(mt.Context(), http.MethodGet, bindingsPath+"?"+params.Encode(), nil)
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)
		require.Equal(mt, http.StatusOK, rec.Code)
		require.Equal(mt, rightID, rec.Header().Get(idHeader))
		var got models.Bsf_Mgmt_PcfBinding
		require.NoError(mt, json.Unmarshal(rec.Body.Bytes(), &got))
		require.Equal(mt, testPrefix, got.Ipv6Prefix)
		require.NotNil(mt, got.Snssai)
		require.Equal(mt, otherSD, got.Snssai.Sd)
		events := mt.GetAllStartedEvents()
		require.Len(mt, events, 1)
		filter := events[0].Command.Lookup(filterKey).Document()
		require.Equal(mt, testPrefix, filter.Lookup(prefixKey).StringValue())
		require.Equal(mt, int32(1), filter.Lookup("snssai.sst").Int32())
		require.Zero(mt, filter.Lookup("snssai.sd").Type)
	})
}

func TestIPv6MixedDiscovery(t *testing.T) {
	mt := mtest.New(t, mtest.NewOptions().ClientType(mtest.Mock))
	for _, query := range []string{testPrefix, testHost} {
		mt.Run(query, func(mt *mtest.T) {
			c := &bsfContext.BSFContext{MongoDatabase: mt.DB, PcfBindings: make(map[string]*bsfContext.PcfBinding)}
			previous := bsfContext.BsfSelf
			defer func() { bsfContext.BsfSelf = previous }()
			bsfContext.BsfSelf = c
			ns := mt.DB.Name() + "." + bsfContext.PCF_BINDINGS_COLLECTION
			batch := mtest.CreateCursorResponse(0, ns, mtest.FirstBatch,
				mongoBinding(broadID, testWide, ""),
				mongoBinding("bad", invalidPrefix, ""),
				bson.D{
					{Key: prefixKey, Value: bson.D{}},
					{Key: "dnn", Value: testDNN},
					{Key: sliceKey, Value: models.Snssai{Sst: 1}},
				},
				mongoBinding("alt", equivalentPrefix, otherSD),
				mongoBinding(wrongID, testNarrow, otherSD),
				append(mongoBinding("sd", testNarrow, otherSD), bson.E{Key: "pcf_fqdn", Value: bson.D{}}),
				mongoBinding(rightID, testPrefix, ""),
			)
			empty := mtest.CreateCursorResponse(0, ns, mtest.FirstBatch)
			mt.AddMockResponses(empty, batch)
			if query == testPrefix {
				mt.AddMockResponses(mtest.CreateCursorResponse(0, ns, mtest.FirstBatch,
					mongoBinding(wrongID, testPrefix, otherSD), mongoBinding(rightID, testPrefix, "")))
			} else {
				mt.AddMockResponses(empty, batch, empty, batch)
			}
			router := gin.New()
			router.GET(bindingsPath, processor.GetPCFBindings)
			get := func(addr, id string) {
				params := url.Values{"ipv6Prefix": {addr}, "dnn": {testDNN}, sliceKey: {`{"sst":1}`}}
				req := httptest.NewRequestWithContext(mt.Context(), http.MethodGet, bindingsPath+"?"+params.Encode(), nil)
				rec := httptest.NewRecorder()
				router.ServeHTTP(rec, req)
				require.Equal(mt, http.StatusOK, rec.Code)
				require.Equal(mt, id, rec.Header().Get(idHeader))
			}
			get(otherHost, broadID)
			events := mt.GetAllStartedEvents()
			require.Len(mt, events, 2)
			require.Equal(mt, otherHost, events[0].Command.Lookup(filterKey, prefixKey).StringValue())
			filter := events[1].Command.Lookup(filterKey).Document()
			require.True(mt, filter.Lookup(prefixKey, existsKey).Boolean())
			require.Equal(mt, testDNN, filter.Lookup("dnn").StringValue())
			require.Empty(mt, c.PcfBindings)
			c.PcfBindings[broadID] = &bsfContext.PcfBinding{
				BindingId: broadID, Dnn: testDNN, Snssai: &models.Snssai{Sst: 1},
				Ipv6Prefix: util.StringToPtr(testWide),
			}
			if query == testPrefix {
				// The legacy literal MongoDB query filters by SST only and returns the first row.
				get(query, wrongID)
			} else {
				get(query, rightID)
			}
			_, cached := c.PcfBindings[rightID]
			require.Equal(mt, query == testPrefix, cached)
			require.NotContains(mt, c.PcfBindings, "alt")
			c.PcfBindings[wrongID] = &bsfContext.PcfBinding{
				BindingId: wrongID, Dnn: testDNN, Snssai: &models.Snssai{Sst: 1, Sd: otherSD},
				Ipv6Prefix: util.StringToPtr(testNarrow),
			}
			get(query, rightID)
		})
	}
}

func TestIPv6DiscoveryFilters(t *testing.T) {
	mt := mtest.New(t, mtest.NewOptions().ClientType(mtest.Mock))
	mt.Run("eligible cache beats wider database prefix", func(mt *mtest.T) {
		c := &bsfContext.BSFContext{MongoDatabase: mt.DB, PcfBindings: make(map[string]*bsfContext.PcfBinding)}
		for _, id := range []string{"ok", "dnn", "supi", "gpsi", "bad"} {
			c.PcfBindings[id] = &bsfContext.PcfBinding{
				BindingId: id, Dnn: testDNN, Supi: util.StringToPtr("ue"), Gpsi: util.StringToPtr("gps"),
				Ipv6Prefix: util.StringToPtr(testHost + "/128"),
			}
		}
		c.PcfBindings["ok"].Ipv6Prefix = util.StringToPtr(testPrefix)
		c.PcfBindings["dnn"].Dnn = "other"
		c.PcfBindings["supi"].Supi = nil
		c.PcfBindings["gpsi"].Gpsi = util.StringToPtr("other")
		c.PcfBindings["bad"].Ipv6Prefix = util.StringToPtr(invalidPrefix)
		ns := mt.DB.Name() + "." + bsfContext.PCF_BINDINGS_COLLECTION
		ids := bson.D{{Key: "supi", Value: "ue"}, {Key: "gpsi", Value: "gps"}}
		row := append(mongoBinding("db", testWide, ""), ids...)
		stale := append(mongoBinding("dnn", testHost+"/128", ""), ids...)
		mt.AddMockResponses(mtest.CreateCursorResponse(0, ns, mtest.FirstBatch),
			mtest.CreateCursorResponse(0, ns, mtest.FirstBatch, row, stale))
		got := c.DiscoverIPv6Binding(mt.Context(), "ue", "gps", testDNN, testHost, nil)
		require.Len(mt, got, 1)
		require.Equal(mt, "ok", got[0].BindingId)
		c.PcfBindings["ok"].Ipv6Prefix = util.StringToPtr(otherHost)
		require.Equal(mt, testPrefix, *got[0].Ipv6Prefix)
		require.NotContains(mt, c.PcfBindings, "db")
		require.Equal(mt, "other", c.PcfBindings["dnn"].Dnn)

		c.PcfBindings["ok"].Ipv6Prefix = util.StringToPtr(testHost + "/128")
		empty := mtest.CreateCursorResponse(0, ns, mtest.FirstBatch)
		mt.AddMockResponses(empty, empty)
		got = c.DiscoverIPv6Binding(mt.Context(), "ue", "gps", testDNN, testHost, nil)
		require.Len(mt, got, 1)
		c.PcfBindings["ok"].Ipv6Prefix = util.StringToPtr(otherHost)
		require.Equal(mt, testHost+"/128", *got[0].Ipv6Prefix)
	})
}

func TestIPv6IncompleteDiscovery(t *testing.T) {
	mt := mtest.New(t, mtest.NewOptions().ClientType(mtest.Mock))
	mt.Run("interrupted fallback", func(mt *mtest.T) {
		c := &bsfContext.BSFContext{MongoDatabase: mt.DB, PcfBindings: make(map[string]*bsfContext.PcfBinding)}
		ns := mt.DB.Name() + "." + bsfContext.PCF_BINDINGS_COLLECTION
		mt.AddMockResponses(mtest.CreateCursorResponse(0, ns, mtest.FirstBatch),
			mtest.CreateCursorResponse(42, ns, mtest.FirstBatch, mongoBinding("db", testWide, "")),
			mtest.CreateCommandErrorResponse(mtest.CommandError{Code: 43, Message: "cursor lost"}),
			mtest.CreateSuccessResponse())
		require.Empty(mt, c.DiscoverIPv6Binding(mt.Context(), "", "", "", testHost, nil))
		require.Empty(mt, c.PcfBindings)
		events := mt.GetAllStartedEvents()
		require.Equal(mt, killCommand, events[len(events)-1].CommandName)

		// A valid containing prefix with an unreadable record could hide a longer match.
		broken := bson.D{{Key: prefixKey, Value: testPrefix}, {Key: "dnn", Value: bson.D{}}}
		mt.AddMockResponses(mtest.CreateCursorResponse(0, ns, mtest.FirstBatch),
			mtest.CreateCursorResponse(0, ns, mtest.FirstBatch, mongoBinding("db", testWide, ""), broken))
		require.Empty(mt, c.DiscoverIPv6Binding(mt.Context(), "", "", "", testHost, nil))
		require.Empty(mt, c.PcfBindings)

		// An unreadable wider row cannot outrank a matching /64.
		wider := append(mongoBinding("x", testWide, ""), bson.E{Key: "pcf_fqdn", Value: bson.D{}})
		valid := mongoBinding(rightID, testPrefix, "")
		mt.AddMockResponses(mtest.CreateCursorResponse(0, ns, mtest.FirstBatch),
			mtest.CreateCursorResponse(0, ns, mtest.FirstBatch, valid, wider))
		got := c.DiscoverIPv6Binding(mt.Context(), "", "", "", testHost, nil)
		require.Len(mt, got, 1)
		require.Equal(mt, testPrefix, *got[0].Ipv6Prefix)
		require.Empty(mt, c.PcfBindings)

		// Unreadable IDs must not overwrite each other under an empty map key.
		unknown := mongoBinding("unknown", testNarrow, "")
		unknown[0].Value = bson.D{}
		wider[0].Value = bson.D{}
		mt.AddMockResponses(mtest.CreateCursorResponse(0, ns, mtest.FirstBatch),
			mtest.CreateCursorResponse(0, ns, mtest.FirstBatch, valid, unknown, wider))
		require.Empty(mt, c.DiscoverIPv6Binding(mt.Context(), "", "", "", testHost, nil))
		require.Empty(mt, c.PcfBindings)
	})
}

func TestIPv6CacheDuringDiscovery(t *testing.T) {
	mt := mtest.New(t, mtest.NewOptions().ClientType(mtest.Mock))
	const (
		movedHost   = "2001:db8:472::5/128"
		currentFQDN = "current.example"
	)
	for _, change := range []string{"fill", findFailure, testWide, "2001:db8:472::/64", movedHost} {
		var (
			duringFind func()
			writes     sync.Mutex
		)
		done := make(chan struct{}, 2)
		monitor := &event.CommandMonitor{
			Started: func(_ context.Context, e *event.CommandStartedEvent) {
				switch e.CommandName {
				case updateCommand:
					writes.Lock()
				case "find":
					literal := e.Command.Lookup(filterKey, prefixKey, existsKey).Type == 0
					if literal == (change == movedHost) {
						duringFind()
					}
				}
			},
			Succeeded: func(_ context.Context, e *event.CommandSucceededEvent) {
				if e.CommandName == updateCommand {
					writes.Unlock()
					done <- struct{}{}
				}
			},
		}
		opts := mtest.NewOptions().ClientType(mtest.Mock).ClientOptions(options.Client().SetMonitor(monitor))
		mt.RunOpts(change, opts, func(mt *mtest.T) {
			c := &bsfContext.BSFContext{MongoDatabase: mt.DB, PcfBindings: map[string]*bsfContext.PcfBinding{
				"a": {BindingId: "a", Ipv6Prefix: util.StringToPtr(testMiddle)},
			}}
			previous := bsfContext.BsfSelf
			defer func() { bsfContext.BsfSelf = previous }()
			bsfContext.BsfSelf = c
			router := gin.New()
			router.GET(bindingsPath, processor.GetPCFBindings)
			router.GET(individualPath, processor.GetIndPCFBinding)
			router.PATCH(individualPath, processor.UpdateIndPCFBinding)
			ns := mt.DB.Name() + "." + bsfContext.PCF_BINDINGS_COLLECTION
			empty := mtest.CreateCursorResponse(0, ns, mtest.FirstBatch)
			found := mtest.CreateCursorResponse(0, ns, mtest.FirstBatch, mongoBinding("b", testPrefix, ""))
			ok := mtest.CreateSuccessResponse(bson.E{Key: "n", Value: int32(1)})
			if change != movedHost {
				mt.AddMockResponses(empty)
			}
			method, body, count := http.MethodGet, "", 1
			wantID, want := "b", testPrefix
			path := hostPath
			switch change {
			case movedHost:
				wantID, want = "a", testMiddle
				c.PcfBindings["a"].PcfFqdn = util.StringToPtr(currentFQDN)
				c.PcfBindings["b"] = &bsfContext.PcfBinding{
					BindingId: "b", Ipv6Prefix: util.StringToPtr(testHost + "/128"),
					PcfFqdn: util.StringToPtr("old.example"),
				}
				method, count = http.MethodPatch, 2
				body = `{"ipv6Prefix":"` + movedHost + `","pcfFqdn":"new.example"}`
				mt.AddMockResponses(ok, ok, empty, empty)
			case "fill":
				mt.AddMockResponses(found, ok, found)
			case findFailure:
				path = prefixPath + url.QueryEscape(testPrefix)
				want = equivalentPrefix
				mt.AddMockResponses(mtest.CreateCursorResponse(0, ns, mtest.FirstBatch, mongoBinding("b", want, "")),
					ok, mtest.CreateCommandErrorResponse(mtest.CommandError{Code: 2, Message: findFailure}))
			default:
				c.PcfBindings["b"] = &bsfContext.PcfBinding{BindingId: "b", Ipv6Prefix: util.StringToPtr(testPrefix)}
				method, body, count = http.MethodPatch, `{"ipv6Prefix":"`+change+`"}`, 2
				wantID, want = "a", testMiddle
				mt.AddMockResponses(ok, ok, empty)
			}
			called := false
			duringFind = func() {
				called = true
				rec := httptest.NewRecorder()
				req := httptest.NewRequestWithContext(mt.Context(), method, bindingsPath+"/b", strings.NewReader(body))
				req.Header.Set(contentTypeHeader, jsonMediaType)
				router.ServeHTTP(rec, req)
				require.Equal(mt, http.StatusOK, rec.Code)
				for range count {
					select {
					case <-done:
					case <-time.After(time.Second):
						mt.Fatal("missing update")
					}
				}
			}
			rec := httptest.NewRecorder()
			router.ServeHTTP(rec, httptest.NewRequestWithContext(mt.Context(), http.MethodGet, path, nil))
			require.True(mt, called)
			require.Equal(mt, http.StatusOK, rec.Code)
			var response models.Bsf_Mgmt_PcfBinding
			require.NoError(mt, json.Unmarshal(rec.Body.Bytes(), &response))
			require.Equal(mt, want, response.Ipv6Prefix)
			require.Equal(mt, wantID, rec.Header().Get(idHeader))
			if change == movedHost {
				require.Equal(mt, movedHost, *c.PcfBindings["b"].Ipv6Prefix)
				require.Equal(mt, "new.example", *c.PcfBindings["b"].PcfFqdn)
				require.Equal(mt, currentFQDN, response.PcfFqdn)
			}
			require.Eventually(mt, func() bool {
				return mt.Client.NumberSessionsInProgress() == 0
			}, time.Second, time.Millisecond)
		})
	}
}

func TestIPv6DiscoveryDeadline(t *testing.T) {
	mt := mtest.New(t, mtest.NewOptions().ClientType(mtest.Mock))
	for _, hit := range []bool{false, true} {
		var scan, closeBy time.Time
		monitor := &event.CommandMonitor{Started: func(ctx context.Context, e *event.CommandStartedEvent) {
			switch e.CommandName {
			case "find":
				if e.Command.Lookup(filterKey, prefixKey, existsKey).Type != 0 {
					scan, _ = ctx.Deadline()
				}
			case killCommand:
				closeBy, _ = ctx.Deadline()
			}
		}}
		opts := mtest.NewOptions().ClientType(mtest.Mock).ClientOptions(options.Client().SetMonitor(monitor))
		mt.RunOpts("bounded cleanup", opts, func(mt *mtest.T) {
			previous := bsfContext.BsfSelf
			defer func() { bsfContext.BsfSelf = previous }()
			bsfContext.BsfSelf = &bsfContext.BSFContext{
				MongoDatabase: mt.DB, PcfBindings: make(map[string]*bsfContext.PcfBinding),
			}
			ns := mt.DB.Name() + "." + bsfContext.PCF_BINDINGS_COLLECTION
			var rows []bson.D
			if hit {
				rows = append(rows, mongoBinding("b", testHost+"/128", ""))
			}
			mt.AddMockResponses(mtest.CreateCursorResponse(0, ns, mtest.FirstBatch),
				mtest.CreateCursorResponse(42, ns, mtest.FirstBatch, rows...),
				mtest.CreateCommandErrorResponse(mtest.CommandError{Code: 43, Message: "lost"}),
				mtest.CreateSuccessResponse())
			router := gin.New()
			router.GET(bindingsPath, processor.GetPCFBindings)
			rec := httptest.NewRecorder()
			deadline := time.Now().Add(500 * time.Millisecond)
			ctx, cancel := context.WithDeadline(mt.Context(), deadline)
			defer cancel()
			router.ServeHTTP(rec, httptest.NewRequestWithContext(ctx, http.MethodGet, hostPath, nil))
			require.True(mt, time.Now().Before(deadline))
			require.False(mt, scan.IsZero() || closeBy.IsZero())
			require.False(mt, scan.After(deadline) || closeBy.After(deadline))
			if hit {
				require.Equal(mt, http.StatusOK, rec.Code)
				require.Equal(mt, "b", rec.Header().Get(idHeader))
			} else {
				require.Equal(mt, http.StatusNoContent, rec.Code)
				require.Empty(mt, rec.Body.Bytes())
			}
		})
	}
}

func TestIPv6ContendedDiscovery(t *testing.T) {
	mt := mtest.New(t, mtest.NewOptions().ClientType(mtest.Mock))
	const (
		fromCache = "cache"
		stale     = "stale"
	)
	for _, source := range []string{"mongo", fromCache, "miss", stale} {
		locked, release := make(chan struct{}), make(chan struct{})
		done := make(chan bool, 1)
		var startDelete func()
		monitor := &event.CommandMonitor{Started: func(_ context.Context, e *event.CommandStartedEvent) {
			switch e.CommandName {
			case "delete":
				close(locked)
				select {
				case <-release:
				case <-time.After(time.Second):
				}
			case "find":
				literal := e.Command.Lookup(filterKey, prefixKey, existsKey).Type == 0
				if literal == (source == fromCache) {
					startDelete()
				}
			case moreCommand:
				close(release)
				<-done
			}
		}}
		opts := mtest.NewOptions().ClientType(mtest.Mock).ClientOptions(options.Client().SetMonitor(monitor))
		mt.RunOpts(source, opts, func(mt *mtest.T) {
			c := &bsfContext.BSFContext{MongoDatabase: mt.DB, PcfBindings: map[string]*bsfContext.PcfBinding{
				"x": {BindingId: "x"},
			}}
			previous := bsfContext.BsfSelf
			defer func() { bsfContext.BsfSelf = previous }()
			bsfContext.BsfSelf = c
			ns := mt.DB.Name() + "." + bsfContext.PCF_BINDINGS_COLLECTION
			empty := mtest.CreateCursorResponse(0, ns, mtest.FirstBatch)
			deleted := mtest.CreateSuccessResponse(bson.E{Key: "n", Value: int32(1)})
			target := "x"
			mt.AddMockResponses(empty)
			switch source {
			case fromCache:
				c.PcfBindings["b"] = &bsfContext.PcfBinding{BindingId: "b", Ipv6Prefix: util.StringToPtr(testHost + "/128")}
				mt.AddMockResponses(deleted)
			case stale:
				target = "b"
				c.PcfBindings[target] = &bsfContext.PcfBinding{BindingId: target, Ipv6Prefix: util.StringToPtr(otherHost + "/128")}
				mt.AddMockResponses(mtest.CreateCursorResponse(42, ns, mtest.FirstBatch, mongoBinding(target, testPrefix, "")),
					deleted, mtest.CreateCursorResponse(0, ns, mtest.NextBatch))
			case "miss":
				mt.AddMockResponses(empty, deleted)
			default:
				row := mongoBinding("b", testHost+"/128", "")
				mt.AddMockResponses(mtest.CreateCursorResponse(0, ns, mtest.FirstBatch, row), deleted)
			}
			startDelete = func() {
				go func() { done <- c.DeletePcfBinding(target) }()
				select {
				case <-locked:
				case <-time.After(time.Second):
					mt.Fatal("DELETE blocked")
				}
			}
			router := gin.New()
			router.GET(bindingsPath, processor.GetPCFBindings)
			rec := httptest.NewRecorder()
			ctx, cancel := context.WithTimeout(mt.Context(), 150*time.Millisecond)
			defer cancel()
			router.ServeHTTP(rec, httptest.NewRequestWithContext(ctx, http.MethodGet, hostPath, nil))
			responseErr := ctx.Err()
			if source != stale {
				select {
				case <-locked:
					require.Empty(mt, done)
				default:
					mt.Fatal("DELETE did not acquire the lock")
				}
				close(release)
				require.True(mt, <-done)
			} else {
				require.NotContains(mt, c.PcfBindings, target)
			}
			require.NoError(mt, responseErr)
			if source == "mongo" {
				require.Equal(mt, http.StatusOK, rec.Code)
				require.Equal(mt, "b", rec.Header().Get(idHeader))
				var got models.Bsf_Mgmt_PcfBinding
				require.NoError(mt, json.Unmarshal(rec.Body.Bytes(), &got))
				require.Equal(mt, testHost+"/128", got.Ipv6Prefix)
			} else {
				require.Equal(mt, http.StatusNoContent, rec.Code)
				require.Empty(mt, rec.Body.Bytes())
			}
		})
	}
}

func TestIPv6UnusedField(t *testing.T) {
	mt := mtest.New(t, mtest.NewOptions().ClientType(mtest.Mock))
	mt.Run("SST only", func(mt *mtest.T) {
		c := &bsfContext.BSFContext{MongoDatabase: mt.DB, PcfBindings: make(map[string]*bsfContext.PcfBinding)}
		ns := mt.DB.Name() + "." + bsfContext.PCF_BINDINGS_COLLECTION
		wrong := mongoBinding(wrongID, testNarrow, otherSD)
		wrong[2].Value = bson.D{}
		require.Equal(mt, "dnn", wrong[2].Key)
		mt.AddMockResponses(mtest.CreateCursorResponse(0, ns, mtest.FirstBatch),
			mtest.CreateCursorResponse(0, ns, mtest.FirstBatch, mongoBinding(rightID, testPrefix, ""), wrong))
		got := c.DiscoverIPv6Binding(mt.Context(), "", "", "", testHost, &models.Snssai{Sst: 1})
		require.Len(mt, got, 1)
		require.Equal(mt, rightID, got[0].BindingId)
	})
}

func TestIPv6LiteralDuringEquivalentPatch(t *testing.T) {
	previous := bsfContext.BsfSelf
	t.Cleanup(func() { bsfContext.BsfSelf = previous })
	bsfContext.BsfSelf = &bsfContext.BSFContext{PcfBindings: make(map[string]*bsfContext.PcfBinding)}
	router := gin.New()
	router.POST(bindingsPath, processor.CreatePCFBinding)
	router.GET(bindingsPath, processor.GetPCFBindings)
	router.PATCH(individualPath, processor.UpdateIndPCFBinding)
	register := func(prefix string) string {
		body := `{"dnn":"internet","snssai":{"sst":1},"ipv6Prefix":"` + prefix + `"}`
		req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, bindingsPath, strings.NewReader(body))
		req.Header.Set(contentTypeHeader, jsonMediaType)
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)
		require.Equal(t, http.StatusCreated, rec.Code)
		location := rec.Header().Get("Location")
		return location[strings.LastIndexByte(location, '/')+1:]
	}
	other := register(equivalentPrefix)
	literal := register(testPrefix)
	require.NotEqual(t, other, literal)

	done := make(chan struct{})
	go func() {
		defer close(done)
		for range 32 {
			body := strings.NewReader(`{"pcfFqdn":"updated.example"}`)
			req := httptest.NewRequestWithContext(t.Context(), http.MethodPatch, bindingsPath+"/"+other, body)
			req.Header.Set(contentTypeHeader, jsonMediaType)
			rec := httptest.NewRecorder()
			router.ServeHTTP(rec, req)
			assert.Equal(t, http.StatusOK, rec.Code)
		}
	}()
	defer func() { <-done }()
	target := prefixPath + url.QueryEscape(testPrefix)
	for range 32 {
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), http.MethodGet, target, nil))
		require.Equal(t, http.StatusOK, rec.Code)
		require.Equal(t, literal, rec.Header().Get(idHeader))
		var got models.Bsf_Mgmt_PcfBinding
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &got))
		require.Equal(t, testPrefix, got.Ipv6Prefix)
	}
}

func TestIPv6DiscoveryDuringPatch(t *testing.T) {
	previous := bsfContext.BsfSelf
	t.Cleanup(func() { bsfContext.BsfSelf = previous })
	const (
		original = "old.example"
		changed  = "narrow.example"
	)
	bsfContext.BsfSelf = &bsfContext.BSFContext{PcfBindings: map[string]*bsfContext.PcfBinding{
		rightID: {BindingId: rightID, Ipv6Prefix: util.StringToPtr(testPrefix), PcfFqdn: util.StringToPtr(original)},
	}}
	router := gin.New()
	router.GET(bindingsPath, processor.GetPCFBindings)
	router.PATCH(individualPath, processor.UpdateIndPCFBinding)

	// Both covering prefixes must retain their own FQDN. Moving away must yield an empty miss.
	done := make(chan struct{})
	go func() {
		defer close(done)
		for range 32 {
			for _, body := range []string{
				`{"ipv6Prefix":"2001:db8:472::/64","pcfFqdn":"away.example"}`,
				`{"ipv6Prefix":"` + testNarrow + `","pcfFqdn":"` + changed + `"}`,
				`{"ipv6Prefix":"` + testPrefix + `","pcfFqdn":"` + original + `"}`,
			} {
				req := httptest.NewRequestWithContext(t.Context(), http.MethodPatch, bindingsPath+"/"+rightID,
					strings.NewReader(body))
				req.Header.Set(contentTypeHeader, jsonMediaType)
				rec := httptest.NewRecorder()
				router.ServeHTTP(rec, req)
				assert.Equal(t, http.StatusOK, rec.Code)
			}
		}
	}()
	defer func() { <-done }()
	get := func() string {
		t.Helper()
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), http.MethodGet, hostPath, nil))
		if rec.Code == http.StatusNoContent {
			require.Empty(t, rec.Body.Bytes())
			return ""
		}
		require.Equal(t, http.StatusOK, rec.Code)
		require.Equal(t, rightID, rec.Header().Get(idHeader))
		var got models.Bsf_Mgmt_PcfBinding
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &got))
		if got.Ipv6Prefix == testNarrow {
			require.Equal(t, changed, got.PcfFqdn)
		} else {
			require.Equal(t, testPrefix, got.Ipv6Prefix)
			require.Equal(t, original, got.PcfFqdn)
		}
		return got.Ipv6Prefix
	}
	for range 128 {
		get()
	}
	<-done
	require.Equal(t, testPrefix, get())
}

func TestIPv6DisjointUpdate(t *testing.T) {
	other := &bsfContext.PcfBinding{BindingId: "x", Ipv6Prefix: util.StringToPtr(otherHost)}
	c := &bsfContext.BSFContext{PcfBindings: map[string]*bsfContext.PcfBinding{
		"x": other,
		"b": {BindingId: "b", Ipv6Prefix: util.StringToPtr(testPrefix)},
	}}
	done := make(chan struct{})
	go func() {
		defer close(done)
		// Mirror PATCH's in-place FQDN assignment on a disjoint binding.
		for range 100 {
			other.PcfFqdn = util.StringToPtr("other.example")
		}
	}()
	got := c.DiscoverIPv6Binding(t.Context(), "", "", "", testHost, nil)
	<-done
	require.Len(t, got, 1)
	require.Equal(t, testPrefix, *got[0].Ipv6Prefix)
}

func TestIPv6WiderCacheUpdate(t *testing.T) {
	checkMongoWinner(t, testWide, testHost)
}

func TestIPv6MongoLiteralDuringEquivalentPatch(t *testing.T) {
	checkMongoWinner(t, equivalentPrefix, testPrefix)
}

func checkMongoWinner(t *testing.T, cached, query string) {
	t.Helper()
	mt := mtest.New(t, mtest.NewOptions().ClientType(mtest.Mock))
	mt.Run("database wins", func(mt *mtest.T) {
		previous := bsfContext.BsfSelf
		defer func() { bsfContext.BsfSelf = previous }()
		other := &bsfContext.PcfBinding{
			BindingId: wrongID, Ipv6Prefix: util.StringToPtr(cached), Dnn: testDNN, Snssai: &models.Snssai{Sst: 1},
		}
		bsfContext.BsfSelf = &bsfContext.BSFContext{
			MongoDatabase: mt.DB, PcfBindings: map[string]*bsfContext.PcfBinding{wrongID: other},
		}
		ns := mt.DB.Name() + "." + bsfContext.PCF_BINDINGS_COLLECTION
		if query != testPrefix {
			mt.AddMockResponses(mtest.CreateCursorResponse(0, ns, mtest.FirstBatch))
		}
		mt.AddMockResponses(mtest.CreateCursorResponse(0, ns, mtest.FirstBatch, mongoBinding(rightID, testPrefix, "")))
		router := gin.New()
		router.GET(bindingsPath, processor.GetPCFBindings)
		target := prefixPath + url.QueryEscape(query)
		rec := httptest.NewRecorder()
		req := httptest.NewRequestWithContext(mt.Context(), http.MethodGet, target, nil)
		done := make(chan struct{})
		go func() {
			defer close(done)
			// Mirror PATCH's in-place assignment on the losing cache entry.
			for range 100 {
				other.PcfFqdn = util.StringToPtr("changed.example")
			}
		}()
		router.ServeHTTP(rec, req)
		<-done
		require.Equal(mt, http.StatusOK, rec.Code)
		require.Equal(mt, rightID, rec.Header().Get(idHeader))
		var got models.Bsf_Mgmt_PcfBinding
		require.NoError(mt, json.Unmarshal(rec.Body.Bytes(), &got))
		require.Equal(mt, testPrefix, got.Ipv6Prefix)
		if query == testPrefix {
			events := mt.GetAllStartedEvents()
			require.Len(mt, events, 1)
			require.Equal(mt, query, events[0].Command.Lookup(filterKey, prefixKey).StringValue())
		}
	})
}

func TestIPv6ObservedPrefixes(t *testing.T) {
	mt := mtest.New(t, mtest.NewOptions().ClientType(mtest.Mock))
	mt.Run("two batches", func(mt *mtest.T) {
		previous := bsfContext.BsfSelf
		defer func() { bsfContext.BsfSelf = previous }()
		c := &bsfContext.BSFContext{MongoDatabase: mt.DB, PcfBindings: map[string]*bsfContext.PcfBinding{
			wrongID: {BindingId: wrongID, Ipv6Prefix: util.StringToPtr(otherHost)},
		}}
		bsfContext.BsfSelf = c
		ns := mt.DB.Name() + "." + bsfContext.PCF_BINDINGS_COLLECTION
		mt.AddMockResponses(mtest.CreateCursorResponse(0, ns, mtest.FirstBatch),
			mtest.CreateCursorResponse(42, ns, mtest.FirstBatch,
				mongoBinding(wrongID, testHost+"/128", ""), mongoBinding(broadID, testPrefix, "")),
			mtest.CreateCursorResponse(0, ns, mtest.NextBatch, mongoBinding(rightID, testNarrow, "")))
		router := gin.New()
		router.GET(bindingsPath, processor.GetPCFBindings)
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, httptest.NewRequestWithContext(mt.Context(), http.MethodGet, hostPath, nil))
		require.Equal(mt, http.StatusOK, rec.Code)
		require.Equal(mt, rightID, rec.Header().Get(idHeader))
		var got models.Bsf_Mgmt_PcfBinding
		require.NoError(mt, json.Unmarshal(rec.Body.Bytes(), &got))
		require.Equal(mt, testNarrow, got.Ipv6Prefix)
		require.Len(mt, c.PcfBindings, 1)
		events := mt.GetAllStartedEvents()
		require.Len(mt, events, 3)
		require.Equal(mt, moreCommand, events[2].CommandName)
	})
}

func TestIPv6CanceledScan(t *testing.T) {
	mt := mtest.New(t, mtest.NewOptions().ClientType(mtest.Mock))
	for _, expire := range []bool{false, true} {
		ctx, cancel := context.WithTimeout(t.Context(), 250*time.Millisecond)
		var closed bool
		monitor := &event.CommandMonitor{Started: func(commandCtx context.Context, e *event.CommandStartedEvent) {
			if e.CommandName == moreCommand {
				if expire {
					<-commandCtx.Done()
				} else {
					cancel()
				}
			}
			if e.CommandName == killCommand {
				deadline, ok := commandCtx.Deadline()
				outer, _ := ctx.Deadline()
				closed = ok && commandCtx.Err() == nil && !deadline.After(outer)
			}
		}}
		opts := mtest.NewOptions().ClientType(mtest.Mock).ClientOptions(options.Client().SetMonitor(monitor))
		mt.RunOpts("cancel scan", opts, func(mt *mtest.T) {
			c := &bsfContext.BSFContext{MongoDatabase: mt.DB, PcfBindings: make(map[string]*bsfContext.PcfBinding)}
			ns := mt.DB.Name() + "." + bsfContext.PCF_BINDINGS_COLLECTION
			mt.AddMockResponses(mtest.CreateCursorResponse(0, ns, mtest.FirstBatch),
				mtest.CreateCursorResponse(42, ns, mtest.FirstBatch, mongoBinding(rightID, testPrefix, "")),
				mtest.CreateSuccessResponse(), mtest.CreateSuccessResponse())
			require.Empty(mt, c.DiscoverIPv6Binding(ctx, "", "", "", testHost, nil))
			require.True(mt, closed)
			if expire {
				require.NoError(mt, ctx.Err())
			}
			require.Empty(mt, c.PcfBindings)
		})
		cancel()
	}
}

func TestIPv6MongoIdentity(t *testing.T) {
	mt := mtest.New(t, mtest.NewOptions().ClientType(mtest.Mock))
	const (
		before = "before"
		after  = "after"
		mixed  = "mixed"
	)
	for _, scenario := range []string{"objects", mixed, before, after} {
		eviction := scenario == before || scenario == after
		c := &bsfContext.BSFContext{PcfBindings: make(map[string]*bsfContext.PcfBinding)}
		monitor := &event.CommandMonitor{Started: func(_ context.Context, e *event.CommandStartedEvent) {
			broad := e.Command.Lookup(filterKey, prefixKey, existsKey).Type != 0
			if (scenario == before && broad) || (scenario == after && e.CommandName == moreCommand) {
				c.DeletePcfBinding(rightID)
			}
		}}
		opts := mtest.NewOptions().ClientType(mtest.Mock).ClientOptions(options.Client().SetMonitor(monitor))
		mt.RunOpts(scenario, opts, func(mt *mtest.T) {
			previous := bsfContext.BsfSelf
			defer func() { bsfContext.BsfSelf = previous }()
			bsfContext.BsfSelf = c
			c.MongoDatabase = mt.DB
			ns := mt.DB.Name() + "." + bsfContext.PCF_BINDINGS_COLLECTION
			mt.AddMockResponses(mtest.CreateCursorResponse(0, ns, mtest.FirstBatch))
			right, wide := mongoBinding(rightID, testPrefix, ""), mongoBinding(broadID, testWide, "")
			want := rightID
			if eviction {
				c.PcfBindings[rightID] = &bsfContext.PcfBinding{BindingId: rightID, Ipv6Prefix: util.StringToPtr(testPrefix)}
				c.PcfBindings["a"] = &bsfContext.PcfBinding{BindingId: "a", Ipv6Prefix: util.StringToPtr(testMiddle)}
				if scenario == after {
					mt.AddMockResponses(mtest.CreateCursorResponse(42, ns, mtest.FirstBatch, right, wide))
				}
				mt.AddMockResponses(mtest.CreateCommandErrorResponse(mtest.CommandError{Code: 2, Message: "delete failed"}))
			} else {
				id := primitive.NewObjectID()
				right[0].Value, wide[0].Value = id, primitive.NewObjectID()
				want = id.Hex()
				if scenario == mixed {
					wide[0].Value = want
				}
			}
			if scenario == after {
				mt.AddMockResponses(mtest.CreateCursorResponse(0, ns, mtest.NextBatch))
			} else {
				mt.AddMockResponses(mtest.CreateCursorResponse(0, ns, mtest.FirstBatch, right, wide))
			}
			router := gin.New()
			router.GET(bindingsPath, processor.GetPCFBindings)
			rec := httptest.NewRecorder()
			router.ServeHTTP(rec, httptest.NewRequestWithContext(mt.Context(), http.MethodGet, hostPath, nil))
			require.Equal(mt, http.StatusOK, rec.Code)
			require.Equal(mt, want, rec.Header().Get(idHeader))
			var got models.Bsf_Mgmt_PcfBinding
			require.NoError(mt, json.Unmarshal(rec.Body.Bytes(), &got))
			require.Equal(mt, testPrefix, got.Ipv6Prefix)
			events := mt.GetAllStartedEvents()
			switch scenario {
			case after:
				require.Len(mt, events, 4)
				require.Equal(mt, moreCommand, events[3].CommandName)
			case before:
				require.Len(mt, events, 3)
			default:
				require.Len(mt, events, 2)
			}
			require.NotContains(mt, c.PcfBindings, want)
		})
	}
}
