package dbfactory_test

import (
	"testing"

	"github.com/stretchr/testify/require"
	"go.mongodb.org/mongo-driver/bson"
)

const vendorMetric = int64(9007199254740993)

func addBindingExtensions(t *testing.T, f fixture, id string) {
	t.Helper()
	if f.mongo != nil {
		_, err := f.mongo.Collection("pcfBindings").UpdateByID(f.ctx, id, bson.M{"$set": bson.M{
			"vendor_tag": "top", "pcf_ip_endpoints.0.vendor_metric": vendorMetric,
		}})
		require.NoError(t, err)
		return
	}
	_, err := f.pg.Exec(f.ctx, `UPDATE pcf_bindings
		SET doc = jsonb_set(doc || '{"vendor_tag":"top"}', '{pcf_ip_endpoints,0,vendor_metric}', to_jsonb($2::bigint))
		WHERE binding_id=$1`, id, vendorMetric)
	require.NoError(t, err)
}

func checkBindingExtensions(t *testing.T, f fixture, id string) {
	t.Helper()
	if f.mongo != nil {
		count, err := f.mongo.Collection("pcfBindings").CountDocuments(f.ctx, bson.M{
			"_id": id, "vendor_tag": "top", "pcf_ip_endpoints.0.vendor_metric": vendorMetric,
		})
		require.NoError(t, err)
		require.EqualValues(t, 1, count)
		return
	}
	var tag string
	var metric int64
	err := f.pg.QueryRow(f.ctx, `SELECT doc->>'vendor_tag', (doc #>> '{pcf_ip_endpoints,0,vendor_metric}')::bigint
		FROM pcf_bindings WHERE binding_id=$1`, id).Scan(&tag, &metric)
	require.NoError(t, err)
	require.Equal(t, "top", tag)
	require.Equal(t, vendorMetric, metric)
}
