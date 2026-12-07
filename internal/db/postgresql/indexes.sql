CREATE INDEX IF NOT EXISTS bsf_binding_supi_dnn ON pcf_bindings ((doc->>'supi'), (doc->>'dnn'));
CREATE INDEX IF NOT EXISTS bsf_binding_gpsi ON pcf_bindings ((doc->>'gpsi'));
CREATE INDEX IF NOT EXISTS bsf_binding_ipv4 ON pcf_bindings ((doc->>'ipv4_addr'), (doc->>'ip_domain'));
CREATE INDEX IF NOT EXISTS bsf_binding_ipv6 ON pcf_bindings ((doc->>'ipv6_prefix'));
CREATE INDEX IF NOT EXISTS bsf_binding_mac ON pcf_bindings ((doc->>'mac_addr48'));
