package postgresql

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/free5gc/bsf/internal/db"
)

func (s *store) CreatePcfBinding(ctx context.Context, binding *db.PcfBinding) error {
	result, err := s.pool.Exec(ctx,
		"INSERT INTO pcf_bindings (binding_id, doc) VALUES ($1, $2::jsonb) ON CONFLICT DO NOTHING",
		binding.BindingId, binding)
	if err == nil && result.RowsAffected() == 0 {
		return db.ErrAlreadyExists
	}
	return err
}

func (s *store) GetPcfBinding(ctx context.Context, bindingID string) (*db.PcfBinding, error) {
	var binding db.PcfBinding
	err := s.pool.QueryRow(ctx, "SELECT doc FROM pcf_bindings WHERE binding_id = $1", bindingID).Scan(&binding)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, db.ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &binding, nil
}

func (s *store) UpdatePcfBinding(ctx context.Context, before, after *db.PcfBinding) error {
	set, unset, err := db.BindingChanges(before, after)
	if err != nil {
		return err
	}
	result, err := s.pool.Exec(ctx,
		"UPDATE pcf_bindings SET doc = (doc - $2::text[]) || $3::jsonb WHERE binding_id = $1",
		before.BindingId, unset, set)
	if err == nil && result.RowsAffected() == 0 {
		return db.ErrNotFound
	}
	return err
}

func (s *store) TouchPcfBinding(ctx context.Context, bindingID string, at time.Time) error {
	_, err := s.pool.Exec(ctx, `UPDATE pcf_bindings
		SET doc = jsonb_set(doc, '{last_access_time}', to_jsonb($2::timestamptz))
		WHERE binding_id = $1 AND ((doc->>'last_access_time') IS NULL OR (doc->>'last_access_time')::timestamptz < $2)`,
		bindingID, at)
	return err
}

func (s *store) DeletePcfBinding(ctx context.Context, bindingID string) error {
	result, err := s.pool.Exec(ctx, "DELETE FROM pcf_bindings WHERE binding_id = $1", bindingID)
	if err == nil && result.RowsAffected() == 0 {
		return db.ErrNotFound
	}
	return err
}

func (s *store) ListPcfBindings(ctx context.Context, query db.PcfBindingQuery) ([]*db.PcfBinding, error) {
	var args []any
	var conditions []string
	add := func(expression, value string) {
		if value != "" {
			args = append(args, value)
			conditions = append(conditions, fmt.Sprintf("%s = $%d", expression, len(args)))
		}
	}
	add("doc->>'supi'", query.Supi)
	add("doc->>'gpsi'", query.Gpsi)
	add("doc->>'dnn'", query.Dnn)
	add("doc->>'ipv4_addr'", query.Ipv4Addr)
	add("doc->>'ipv6_prefix'", query.Ipv6Prefix)
	add("doc->>'mac_addr48'", query.MacAddr48)
	add("doc->>'ip_domain'", query.IpDomain)
	if query.Snssai != nil {
		// Older documents may omit the zero SST inside a present S-NSSAI.
		conditions = append(conditions, "jsonb_typeof(doc->'snssai') = 'object'")
		add("COALESCE(doc->'snssai'->>'sst', '0')", strconv.FormatInt(int64(query.Snssai.Sst), 10))
		add("doc->'snssai'->>'sd'", query.Snssai.Sd)
	}
	statement := "SELECT doc FROM pcf_bindings"
	if len(conditions) != 0 {
		statement += " WHERE " + strings.Join(conditions, " AND ")
	}
	rows, err := s.pool.Query(ctx, statement, args...)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowToAddrOf[db.PcfBinding])
}
