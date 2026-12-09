-- ProxyHunter database fixture generated from v2.0.0-rc.1 (9715e9f0df1e)
-- by scripts/generate_schema_fixture.py. Documentation addresses only (RFC 5737).
BEGIN TRANSACTION;
CREATE TABLE meta (
	"key" VARCHAR(64) NOT NULL, 
	value VARCHAR(255) NOT NULL, 
	PRIMARY KEY ("key")
);
INSERT INTO "meta" VALUES('schema_version','2');
CREATE TABLE proxies (
	id INTEGER NOT NULL, 
	fingerprint VARCHAR(64) NOT NULL, 
	protocol VARCHAR(16) NOT NULL, 
	host VARCHAR(255) NOT NULL, 
	port INTEGER NOT NULL, 
	uri TEXT NOT NULL, 
	remark VARCHAR(160), 
	network VARCHAR(24) NOT NULL, 
	security VARCHAR(16) NOT NULL, 
	is_telegram BOOLEAN NOT NULL, 
	status VARCHAR(16) NOT NULL, 
	status_reason VARCHAR(300), 
	validation_level VARCHAR(16), 
	first_seen_at DATETIME NOT NULL, 
	last_seen_at DATETIME NOT NULL, 
	last_checked_at DATETIME, 
	last_success_at DATETIME, 
	latency_ms FLOAT, 
	connect_ms FLOAT, 
	jitter_ms FLOAT, 
	throughput_kbps FLOAT, 
	quality_score FLOAT NOT NULL, 
	quality_category VARCHAR(16) NOT NULL, 
	check_count INTEGER NOT NULL, 
	success_count INTEGER NOT NULL, 
	failure_count INTEGER NOT NULL, 
	consecutive_failures INTEGER NOT NULL, 
	expires_at DATETIME, 
	extra JSON NOT NULL, 
	failure_kind VARCHAR(16), 
	score_details JSON, 
	telegram_verified_at DATETIME, 
	PRIMARY KEY (id)
);
INSERT INTO "proxies" VALUES(1,'a5029e26fdf0da429e7b87705cf6a19a929262ed7396be7f74254acbfe461b03','vless','192.0.2.10',443,'vless://a3482e88-686a-4a58-8126-99c9df64b7bf@192.0.2.10:443?encryption=none&security=tls&sni=fixture.example&type=tcp#fixture-vless','fixture-vless','tcp','tls',0,'working',NULL,'protocol','2026-11-29 12:00:00.000000','2026-11-29 12:00:00.000000','2026-12-01 12:00:00.000000','2026-12-01 12:00:00.000000',180.0,NULL,4.0,NULL,95.15,'excellent',3,3,0,0,NULL,'{"sni": "fixture.example"}',NULL,'{"model": 2, "score": 95.15, "category": "excellent", "confidence": "medium", "samples": 3, "computed_at": "2026-12-01T12:00:00Z", "components": {"success_rate": {"value": 0.9091, "weight": 0.3, "points": 27.27}, "latency": {"value": 1.0, "weight": 0.25, "points": 25.0}, "stability": {"value": 0.9916, "weight": 0.15, "points": 14.87}, "recency": {"value": 1.0, "weight": 0.1, "points": 10.0}, "validation": {"value": 1.0, "weight": 0.1, "points": 10.0}, "reliability": {"value": 0.8, "weight": 0.1, "points": 8.0}}, "expiry_factor": 1.0}',NULL);
INSERT INTO "proxies" VALUES(2,'b2ac22e9767cffd13aa78408c2864571973ece89b22f4f379ccf7a7512f48d38','trojan','198.51.100.20',443,'trojan://fixture-password@198.51.100.20:443?security=tls&sni=fixture.example&type=tcp#fixture-trojan','fixture-trojan','tcp','tls',0,'offline','ConnectionError: TCP connect timed out','dns','2026-11-29 12:00:00.000000','2026-11-29 12:00:00.000000','2026-12-01 12:00:00.000000',NULL,NULL,NULL,NULL,NULL,0.0,'offline',3,0,3,3,NULL,'{"sni": "fixture.example"}','error','{"model": 2, "score": 0.0, "category": "offline", "confidence": "low", "samples": 0, "computed_at": "2026-12-01T12:00:00Z", "reason": "the latest connectivity test failed or the configuration was never verified"}',NULL);
INSERT INTO "proxies" VALUES(3,'1ddbb44c6f580837f6acc21f5d2cf16550952869ebf65036f38586eee0a92be7','shadowsocks','203.0.113.30',8388,'ss://YWVzLTI1Ni1nY206Zml4dHVyZS1wYXNzd29yZA@203.0.113.30:8388#fixture-ss','fixture-ss','tcp','none',0,'pending',NULL,NULL,'2026-11-29 12:00:00.000000','2026-11-29 12:00:00.000000',NULL,NULL,NULL,NULL,NULL,NULL,0.0,'offline',0,0,0,0,NULL,'{"method": "aes-256-gcm"}',NULL,NULL,NULL);
INSERT INTO "proxies" VALUES(4,'832291468a7b2e07c922238a16214beced33c46649e908917ade545ae5e8c652','socks5','203.0.113.40',1080,'socks5://203.0.113.40:1080#fixture-socks','fixture-socks','tcp','none',0,'offline','ConnectionError: TCP connect timed out','dns','2026-11-29 12:00:00.000000','2026-11-29 12:00:00.000000','2026-12-01 12:00:00.000000','2026-11-29 12:00:00.000000',900.0,NULL,4.0,NULL,0.0,'offline',3,1,2,2,NULL,'{}','error','{"model": 2, "score": 0.0, "category": "offline", "confidence": "low", "samples": 0, "computed_at": "2026-12-01T12:00:00Z", "reason": "the latest connectivity test failed or the configuration was never verified"}',NULL);
INSERT INTO "proxies" VALUES(5,'1568c8a3ab500130e49bdfdd7b72e6c8c0cde1c036372d2cc5f17f7a54b69c4b','mtproto','192.0.2.50',443,'tg://proxy?server=192.0.2.50&port=443&secret=dd00112233445566778899aabbccddeeff',NULL,'tcp','none',1,'working',NULL,'protocol','2026-11-29 12:00:00.000000','2026-11-29 12:00:00.000000','2026-12-01 12:00:00.000000','2026-12-01 12:00:00.000000',420.0,NULL,4.0,NULL,92.23,'excellent',3,3,0,0,NULL,'{"secret_type": "secure"}',NULL,'{"model": 2, "score": 92.23, "category": "excellent", "confidence": "medium", "samples": 3, "computed_at": "2026-12-01T12:00:00Z", "components": {"success_rate": {"value": 0.9091, "weight": 0.3, "points": 27.27}, "latency": {"value": 0.8804, "weight": 0.25, "points": 22.01}, "stability": {"value": 0.9962, "weight": 0.15, "points": 14.94}, "recency": {"value": 1.0, "weight": 0.1, "points": 10.0}, "validation": {"value": 1.0, "weight": 0.1, "points": 10.0}, "reliability": {"value": 0.8, "weight": 0.1, "points": 8.0}}, "expiry_factor": 1.0}',NULL);
CREATE TABLE proxy_sources (
	proxy_id INTEGER NOT NULL, 
	source_id INTEGER NOT NULL, 
	first_seen_at DATETIME NOT NULL, 
	last_seen_at DATETIME NOT NULL, 
	seen_count INTEGER NOT NULL, 
	PRIMARY KEY (proxy_id, source_id), 
	FOREIGN KEY(proxy_id) REFERENCES proxies (id) ON DELETE CASCADE, 
	FOREIGN KEY(source_id) REFERENCES sources (id) ON DELETE CASCADE
);
INSERT INTO "proxy_sources" VALUES(1,1,'2026-11-29 12:00:00.000000','2026-11-29 12:00:00.000000',1);
INSERT INTO "proxy_sources" VALUES(2,1,'2026-11-29 12:00:00.000000','2026-11-29 12:00:00.000000',1);
INSERT INTO "proxy_sources" VALUES(3,2,'2026-11-29 12:00:00.000000','2026-11-29 12:00:00.000000',1);
INSERT INTO "proxy_sources" VALUES(4,1,'2026-11-29 12:00:00.000000','2026-11-29 12:00:00.000000',1);
INSERT INTO "proxy_sources" VALUES(5,1,'2026-11-29 12:00:00.000000','2026-11-29 12:00:00.000000',1);
CREATE TABLE runs (
	id INTEGER NOT NULL, 
	kind VARCHAR(16) NOT NULL, 
	started_at DATETIME NOT NULL, 
	finished_at DATETIME, 
	status VARCHAR(16) NOT NULL, 
	details JSON NOT NULL, 
	PRIMARY KEY (id)
);
INSERT INTO "runs" VALUES(1,'run','2026-12-09 23:28:01.555566','2026-12-09 23:28:01.558418','success','{"fixture": true}');
CREATE TABLE sources (
	id INTEGER NOT NULL, 
	name VARCHAR(64) NOT NULL, 
	type VARCHAR(32) NOT NULL, 
	location VARCHAR(512), 
	trust VARCHAR(16) NOT NULL, 
	publish BOOLEAN NOT NULL, 
	enabled BOOLEAN NOT NULL, 
	private BOOLEAN DEFAULT 0 NOT NULL, 
	created_at DATETIME NOT NULL, 
	updated_at DATETIME NOT NULL, 
	fetch_count INTEGER NOT NULL, 
	fetch_success_count INTEGER NOT NULL, 
	fetch_failure_count INTEGER NOT NULL, 
	consecutive_failures INTEGER NOT NULL, 
	last_fetch_at DATETIME, 
	last_success_at DATETIME, 
	last_error VARCHAR(512), 
	last_duration_ms FLOAT, 
	last_config_count INTEGER NOT NULL, 
	last_invalid_count INTEGER NOT NULL, 
	total_configs_found INTEGER NOT NULL, 
	PRIMARY KEY (id)
);
INSERT INTO "sources" VALUES(1,'fixture-public','url','https://example.com/list.txt','community',1,1,0,'2026-12-09 23:28:01.522093','2026-12-09 23:28:01.524442',1,1,0,0,'2026-12-01 12:00:00.000000','2026-12-01 12:00:00.000000',NULL,0.0,4,0,4);
INSERT INTO "sources" VALUES(2,'fixture-private','url','private','community',0,1,1,'2026-12-09 23:28:01.522102','2026-12-09 23:28:01.524931',1,0,1,1,'2026-12-01 12:00:00.000000',NULL,'HTTP 503',0.0,0,0,0);
CREATE TABLE test_results (
	id INTEGER NOT NULL, 
	proxy_id INTEGER NOT NULL, 
	tested_at DATETIME NOT NULL, 
	success BOOLEAN NOT NULL, 
	status VARCHAR(16) NOT NULL, 
	stage VARCHAR(16) NOT NULL, 
	validation_level VARCHAR(16) NOT NULL, 
	latency_ms FLOAT, 
	connect_ms FLOAT, 
	jitter_ms FLOAT, 
	throughput_kbps FLOAT, 
	attempts INTEGER NOT NULL, 
	successes INTEGER NOT NULL, 
	error VARCHAR(300), 
	failure_kind VARCHAR(16), 
	PRIMARY KEY (id), 
	FOREIGN KEY(proxy_id) REFERENCES proxies (id) ON DELETE CASCADE
);
INSERT INTO "test_results" VALUES(1,1,'2026-11-29 12:00:00.000000',1,'working','complete','protocol',200.0,NULL,4.0,NULL,3,3,NULL,NULL);
INSERT INTO "test_results" VALUES(2,5,'2026-11-29 12:00:00.000000',1,'working','complete','protocol',420.0,NULL,4.0,NULL,3,3,NULL,NULL);
INSERT INTO "test_results" VALUES(3,2,'2026-11-29 12:00:00.000000',0,'offline','tcp','dns',NULL,NULL,NULL,NULL,3,0,'ConnectionError: TCP connect timed out','error');
INSERT INTO "test_results" VALUES(4,4,'2026-11-29 12:00:00.000000',1,'working','complete','protocol',900.0,NULL,4.0,NULL,3,3,NULL,NULL);
INSERT INTO "test_results" VALUES(5,1,'2026-11-30 12:00:00.000000',1,'working','complete','protocol',190.0,NULL,4.0,NULL,3,3,NULL,NULL);
INSERT INTO "test_results" VALUES(6,5,'2026-11-30 12:00:00.000000',1,'working','complete','protocol',420.0,NULL,4.0,NULL,3,3,NULL,NULL);
INSERT INTO "test_results" VALUES(7,2,'2026-11-30 12:00:00.000000',0,'offline','tcp','dns',NULL,NULL,NULL,NULL,3,0,'ConnectionError: TCP connect timed out','error');
INSERT INTO "test_results" VALUES(8,4,'2026-11-30 12:00:00.000000',0,'offline','tcp','dns',NULL,NULL,NULL,NULL,3,0,'ConnectionError: TCP connect timed out','error');
INSERT INTO "test_results" VALUES(9,1,'2026-12-01 12:00:00.000000',1,'working','complete','protocol',180.0,NULL,4.0,NULL,3,3,NULL,NULL);
INSERT INTO "test_results" VALUES(10,5,'2026-12-01 12:00:00.000000',1,'working','complete','protocol',420.0,NULL,4.0,NULL,3,3,NULL,NULL);
INSERT INTO "test_results" VALUES(11,2,'2026-12-01 12:00:00.000000',0,'offline','tcp','dns',NULL,NULL,NULL,NULL,3,0,'ConnectionError: TCP connect timed out','error');
INSERT INTO "test_results" VALUES(12,4,'2026-12-01 12:00:00.000000',0,'offline','tcp','dns',NULL,NULL,NULL,NULL,3,0,'ConnectionError: TCP connect timed out','error');
CREATE UNIQUE INDEX ix_sources_name ON sources (name);
CREATE INDEX ix_proxies_status_score ON proxies (status, quality_score);
CREATE INDEX ix_proxies_status ON proxies (status);
CREATE INDEX ix_proxies_quality_score ON proxies (quality_score);
CREATE INDEX ix_proxies_is_telegram ON proxies (is_telegram);
CREATE INDEX ix_proxies_protocol ON proxies (protocol);
CREATE INDEX ix_proxies_last_checked_at ON proxies (last_checked_at);
CREATE INDEX ix_proxies_protocol_status ON proxies (protocol, status);
CREATE UNIQUE INDEX ix_proxies_fingerprint ON proxies (fingerprint);
CREATE INDEX ix_runs_started_at ON runs (started_at);
CREATE INDEX ix_runs_kind ON runs (kind);
CREATE INDEX ix_test_results_failure_kind ON test_results (failure_kind);
CREATE INDEX ix_test_results_proxy_id ON test_results (proxy_id);
CREATE INDEX ix_test_results_proxy_time ON test_results (proxy_id, tested_at);
CREATE INDEX ix_test_results_tested_at ON test_results (tested_at);
COMMIT;
