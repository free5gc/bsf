package mongodb

import (
	"context"
	"errors"
	"fmt"
	"time"

	"go.mongodb.org/mongo-driver/bson"
	"go.mongodb.org/mongo-driver/mongo"
	"go.mongodb.org/mongo-driver/mongo/options"

	"github.com/free5gc/bsf/internal/db"
)

type store struct {
	client   *mongo.Client
	bindings *mongo.Collection
}

var _ db.BsfDbOperation = (*store)(nil)

func Open(ctx context.Context, name, uri string, indexes bool) (db.BsfDbOperation, error) {
	client, err := mongo.Connect(ctx, options.Client().ApplyURI(uri))
	if err != nil {
		return nil, fmt.Errorf("connect MongoDB: %w", err)
	}
	s := &store{client: client, bindings: client.Database(name).Collection("pcfBindings")}
	if err = client.Ping(ctx, nil); err != nil {
		err = errors.Join(err, s.Close(context.Background()))
		return nil, fmt.Errorf("ping MongoDB: %w", err)
	}
	if indexes {
		definitions := []mongo.IndexModel{
			{Keys: bson.D{{Key: "supi", Value: 1}, {Key: "dnn", Value: 1}}},
			{Keys: bson.D{{Key: "gpsi", Value: 1}}},
			{Keys: bson.D{{Key: "ipv4_addr", Value: 1}, {Key: "ip_domain", Value: 1}}},
			{Keys: bson.D{{Key: "ipv6_prefix", Value: 1}}},
			{Keys: bson.D{{Key: "mac_addr48", Value: 1}}},
		}
		if _, err = s.bindings.Indexes().CreateMany(ctx, definitions); err != nil {
			err = errors.Join(err, s.Close(context.Background()))
			return nil, fmt.Errorf("create MongoDB indexes: %w", err)
		}
	}
	return s, nil
}

func (s *store) Close(ctx context.Context) error { return s.client.Disconnect(ctx) }

func (s *store) CreatePcfBinding(ctx context.Context, binding *db.PcfBinding) error {
	_, err := s.bindings.InsertOne(ctx, (*bindingRecord)(binding))
	if mongo.IsDuplicateKeyError(err) {
		return db.ErrAlreadyExists
	}
	return err
}

func (s *store) GetPcfBinding(ctx context.Context, bindingID string) (*db.PcfBinding, error) {
	var binding bindingRecord
	err := s.bindings.FindOne(ctx, bson.M{"_id": bindingID}).Decode(&binding)
	if errors.Is(err, mongo.ErrNoDocuments) {
		return nil, db.ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return (*db.PcfBinding)(&binding), nil
}

func (s *store) UpdatePcfBinding(ctx context.Context, before, after *db.PcfBinding) error {
	changed, removed, err := db.BindingChanges(before, after)
	if err != nil {
		return err
	}
	filter := bson.M{"_id": before.BindingId}
	if len(changed)+len(removed) == 0 {
		_, err = s.GetPcfBinding(ctx, before.BindingId)
		return err
	}
	encoded, err := bson.Marshal((*bindingRecord)(after))
	if err != nil {
		return err
	}
	update := bson.M{}
	if len(changed) > 0 {
		set := bson.M{}
		for key := range changed {
			value, lookupErr := bson.Raw(encoded).LookupErr(key)
			if lookupErr != nil {
				return lookupErr
			}
			set[key] = value
		}
		update["$set"] = set
	}
	if len(removed) > 0 {
		unset := bson.M{}
		for _, key := range removed {
			unset[key] = ""
		}
		update["$unset"] = unset
	}
	result, err := s.bindings.UpdateOne(ctx, filter, update)
	if err == nil && result.MatchedCount == 0 {
		return db.ErrNotFound
	}
	return err
}

func (s *store) TouchPcfBinding(ctx context.Context, bindingID string, at time.Time) error {
	_, err := s.bindings.UpdateOne(ctx, bson.M{"_id": bindingID}, bson.M{"$max": bson.M{"last_access_time": at}})
	return err
}

func (s *store) DeletePcfBinding(ctx context.Context, bindingID string) error {
	result, err := s.bindings.DeleteOne(ctx, bson.M{"_id": bindingID})
	if err == nil && result.DeletedCount == 0 {
		return db.ErrNotFound
	}
	return err
}

func (s *store) ListPcfBindings(ctx context.Context, query db.PcfBindingQuery) ([]*db.PcfBinding, error) {
	filter := bson.M{}
	for field, value := range map[string]string{
		"supi": query.Supi, "gpsi": query.Gpsi, "dnn": query.Dnn, "ipv4_addr": query.Ipv4Addr,
		"ipv6_prefix": query.Ipv6Prefix, "mac_addr48": query.MacAddr48, "ip_domain": query.IpDomain,
	} {
		if value != "" {
			filter[field] = value
		}
	}
	if query.Snssai != nil {
		filter["snssai"] = bson.M{"$type": "object"}
		filter["snssai.sst"] = query.Snssai.Sst
		if query.Snssai.Sst == 0 {
			// Older documents may omit the zero SST inside a present S-NSSAI.
			filter["snssai.sst"] = bson.M{"$in": bson.A{query.Snssai.Sst, nil}}
		}
		if query.Snssai.Sd != "" {
			filter["snssai.sd"] = query.Snssai.Sd
		}
	}
	cursor, err := s.bindings.Find(ctx, filter)
	if err != nil {
		return nil, err
	}
	var records []*bindingRecord
	if err = cursor.All(ctx, &records); err != nil {
		return nil, err
	}
	results := make([]*db.PcfBinding, len(records))
	for i, record := range records {
		results[i] = (*db.PcfBinding)(record)
	}
	return results, nil
}
