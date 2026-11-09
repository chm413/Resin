ALTER TABLE platforms ADD COLUMN proxy_filter TEXT NOT NULL DEFAULT 'any';
ALTER TABLE platforms ADD COLUMN ip_type_filters_json TEXT NOT NULL DEFAULT '[]';
