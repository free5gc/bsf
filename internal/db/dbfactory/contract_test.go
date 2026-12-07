package dbfactory_test

import (
	"context"
	"fmt"
	"net/url"
	"os"
	"regexp"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/stretchr/testify/require"
	"go.mongodb.org/mongo-driver/mongo"
	"go.mongodb.org/mongo-driver/mongo/options"

	bsfcontext "github.com/free5gc/bsf/internal/context"
	"github.com/free5gc/bsf/internal/db"
	"github.com/free5gc/bsf/internal/db/dbfactory"
	"github.com/free5gc/bsf/pkg/factory"
	"github.com/free5gc/openapi/models"
)

type fixture struct {
	ctx     context.Context
	store   db.BsfDbOperation
	mongo   *mongo.Database
	pg      *pgx.Conn
	interop bool
}

func openFixture(t *testing.T, backend string, indexes bool) fixture {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	t.Cleanup(cancel)
	namespace := os.Getenv("FREE5GC_DB_TEST_NAMESPACE")
	interop := namespace != ""
	if namespace == "" {
		namespace = fmt.Sprintf("db45_%s_%d", "bsf", time.Now().UnixNano())
	}
	require.Regexp(t, regexp.MustCompile(`^db45_[a-z0-9_]{1,48}$`), namespace)
	if indexes {
		namespace += "_idx"
	}
	cfg := &factory.DbConfig{Type: backend, EnsureIndexes: indexes}
	f := fixture{ctx: ctx, interop: interop}
	switch backend {
	case "mongodb":
		uri := os.Getenv("FREE5GC_TEST_MONGODB_URL")
		if uri == "" {
			t.Skip("set FREE5GC_TEST_MONGODB_URL to run MongoDB contracts")
		}
		client, err := mongo.Connect(ctx, options.Client().ApplyURI(uri))
		require.NoError(t, err)
		t.Cleanup(func() { require.NoError(t, client.Disconnect(ctx)) })
		f.mongo = client.Database(namespace)
		if !interop {
			t.Cleanup(func() { require.NoError(t, f.mongo.Drop(ctx)) })
		}
		cfg.Mongodb = &factory.MongoDB{Name: namespace, Url: uri}
	case "postgresql":
		uri := os.Getenv("FREE5GC_TEST_POSTGRESQL_URL")
		if uri == "" {
			t.Skip("set FREE5GC_TEST_POSTGRESQL_URL to run PostgreSQL contracts")
		}
		parsed, err := url.Parse(uri)
		require.NoError(t, err)
		params := parsed.Query()
		require.Empty(t, params.Get("search_path"), "contract suite manages its own search path")
		conn, err := pgx.Connect(ctx, uri)
		require.NoError(t, err)
		t.Cleanup(func() { require.NoError(t, conn.Close(ctx)) })
		_, err = conn.Exec(ctx, "CREATE SCHEMA IF NOT EXISTS "+namespace)
		require.NoError(t, err)
		if !interop {
			t.Cleanup(func() {
				_, dropErr := conn.Exec(ctx, "DROP SCHEMA "+namespace+" CASCADE")
				require.NoError(t, dropErr)
			})
		}
		_, err = conn.Exec(ctx, "SET search_path TO "+namespace)
		require.NoError(t, err)
		f.pg = conn
		params.Set("search_path", namespace)
		parsed.RawQuery = params.Encode()
		cfg.Postgresql = &factory.PostgresqlConfig{URL: parsed.String()}
	}
	var err error
	f.store, err = dbfactory.Open(ctx, cfg)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, f.store.Close(ctx)) })
	return f
}

func TestStoreContract(t *testing.T) {
	if testing.Short() {
		t.Skip("requires live databases")
	}
	for _, backend := range []string{"mongodb", "postgresql"} {
		for _, indexes := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/indexes=%t", backend, indexes), func(t *testing.T) {
				f := openFixture(t, backend, indexes)
				checkContract(t, f)
				t.Run("slice lookup", func(t *testing.T) {
					checkSliceLookup(t, f)
				})
			})
		}
	}
}

func checkSliceLookup(t *testing.T, f fixture) {
	const dnn = "slice-lookup-test"
	seed := func(id string, doc map[string]any) {
		doc["_id"], doc["dnn"], doc["is_active"] = id, dnn, true
		if f.mongo != nil {
			_, err := f.mongo.Collection("pcfBindings").InsertOne(f.ctx, doc)
			require.NoError(t, err)
		} else {
			_, err := f.pg.Exec(f.ctx, "INSERT INTO pcf_bindings (binding_id, doc) VALUES ($1, $2::jsonb)", id, doc)
			require.NoError(t, err)
		}
		t.Cleanup(func() { require.NoError(t, f.store.DeletePcfBinding(f.ctx, id)) })
	}
	seed("slice-absent", map[string]any{})
	seed("slice-null", map[string]any{"snssai": nil})
	seed("slice-zero-explicit", map[string]any{"snssai": map[string]any{"sst": 0}})
	seed("slice-zero-omitted", map[string]any{"snssai": map[string]any{}})
	seed("slice-with-sd-b", map[string]any{"snssai": map[string]any{"sst": 1, "sd": "040506"}})
	seed("slice-with-sd-a", map[string]any{"snssai": map[string]any{"sst": 1, "sd": "010203"}})

	bsf := &bsfcontext.BSFContext{PcfBindings: make(map[string]*db.PcfBinding), DefaultBindingTTL: time.Hour}
	bsf.SetBindingStore(f.store)
	require.NoError(t, bsf.LoadPcfBindings(f.ctx))
	lookup := func(slice *models.Snssai, expectedIDs ...string) {
		bindings, err := bsf.QueryPcfBindings(db.PcfBindingQuery{Dnn: dnn, Snssai: slice})
		require.NoError(t, err)
		require.Len(t, bindings, len(expectedIDs))
		for i, id := range expectedIDs {
			require.Equal(t, id, bindings[i].BindingId)
		}
	}
	lookup(&models.Snssai{}, "slice-zero-explicit", "slice-zero-omitted")
	_, err := bsf.CreatePcfBinding(&db.PcfBinding{Dnn: dnn, Snssai: &models.Snssai{}})
	require.ErrorIs(t, err, db.ErrAlreadyExists)

	lookup(&models.Snssai{Sst: 1}, "slice-with-sd-a", "slice-with-sd-b")
	withoutSD := &db.PcfBinding{Dnn: dnn, Snssai: &models.Snssai{Sst: 1}}
	id, err := bsf.CreatePcfBinding(withoutSD)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, f.store.DeletePcfBinding(f.ctx, id)) })
	lookup(withoutSD.Snssai, id, "slice-with-sd-a", "slice-with-sd-b")
	lookup(&models.Snssai{Sst: 1, Sd: "040506"}, "slice-with-sd-b")
	_, err = bsf.CreatePcfBinding(withoutSD)
	require.ErrorIs(t, err, db.ErrAlreadyExists)
}

func checkContract(t *testing.T, f fixture) {
	ctx, store := f.ctx, f.store
	supi, gpsi, ip, domain := "imsi-208930000000022", "msisdn-0900000022", "10.1.2.3", "local"
	created := time.Date(2026, time.December, 1, 0, 0, 0, 0, time.UTC)
	binding := &db.PcfBinding{
		BindingId: "test-binding", Supi: &supi, Gpsi: &gpsi, Dnn: "internet",
		Ipv4Addr: &ip, IpDomain: &domain, Snssai: &models.Snssai{Sst: 1, Sd: "af1010"},
		CreatedTime: created, LastAccessTime: created, IsActive: true,
		PcfIpEndPoints: []models.Nrf_NFMgmt_IpEndPoint{{Ipv4Address: "127.0.0.7", Port: 8000}},
	}
	require.NoError(t, store.CreatePcfBinding(ctx, binding))
	require.ErrorIs(t, store.CreatePcfBinding(ctx, binding), db.ErrAlreadyExists)
	addBindingExtensions(t, f, binding.BindingId)
	result, err := store.GetPcfBinding(ctx, binding.BindingId)
	require.NoError(t, err)
	require.Equal(t, binding.PcfIpEndPoints, result.PcfIpEndPoints)
	require.Equal(t, binding.Snssai, result.Snssai)
	binding.Dnn = "test"
	require.NoError(t, store.UpdatePcfBinding(ctx, result, binding))
	newer := created.Add(time.Second)
	require.NoError(t, store.TouchPcfBinding(ctx, binding.BindingId, newer))
	require.NoError(t, store.TouchPcfBinding(ctx, binding.BindingId, created))
	checkBindingExtensions(t, f, binding.BindingId)
	results, err := store.ListPcfBindings(ctx, db.PcfBindingQuery{
		Supi: supi, Dnn: "test", Ipv4Addr: ip,
		IpDomain: domain, Snssai: &models.Snssai{Sst: 1},
	})
	require.NoError(t, err)
	require.Len(t, results, 1)
	require.True(t, newer.Equal(results[0].LastAccessTime))
	results, err = store.ListPcfBindings(ctx, db.PcfBindingQuery{Snssai: &models.Snssai{Sst: 1, Sd: "000000"}})
	require.NoError(t, err)
	require.Empty(t, results)
	results, err = store.ListPcfBindings(ctx, db.PcfBindingQuery{})
	require.NoError(t, err)
	require.Len(t, results, 1)
	require.NoError(t, store.DeletePcfBinding(ctx, binding.BindingId))
	require.ErrorIs(t, store.DeletePcfBinding(ctx, binding.BindingId), db.ErrNotFound)
	_, err = store.GetPcfBinding(ctx, binding.BindingId)
	require.ErrorIs(t, err, db.ErrNotFound)
	if f.interop {
		require.NoError(t, store.CreatePcfBinding(ctx, binding))
		addBindingExtensions(t, f, binding.BindingId)
	}
}
