CREATE TABLE IF NOT EXISTS pcf_bindings (
    binding_id text PRIMARY KEY,
    doc jsonb NOT NULL CHECK (jsonb_typeof(doc) = 'object')
);
