ALTER TABLE nodes_dynamic ADD COLUMN ip_type TEXT NOT NULL DEFAULT '';
ALTER TABLE nodes_dynamic ADD COLUMN ip_observed_region TEXT NOT NULL DEFAULT '';
ALTER TABLE nodes_dynamic ADD COLUMN ip_registered_region TEXT NOT NULL DEFAULT '';
ALTER TABLE nodes_dynamic ADD COLUMN ip_proxy_flag INTEGER NOT NULL DEFAULT 0;
ALTER TABLE nodes_dynamic ADD COLUMN ip_proxy_kind TEXT NOT NULL DEFAULT '';
ALTER TABLE nodes_dynamic ADD COLUMN ip_proxy_source TEXT NOT NULL DEFAULT '';
ALTER TABLE nodes_dynamic ADD COLUMN ip_risk_score INTEGER;
ALTER TABLE nodes_dynamic ADD COLUMN ip_profile_updated_at_ns INTEGER NOT NULL DEFAULT 0;
