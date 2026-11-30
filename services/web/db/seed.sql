-- NexaOps Infrastructure Manager — reference data (synthetic).
-- Password hashes, check history and library file contents are filled in by
-- nexaops/seeding.py right after this script runs.

INSERT INTO settings (key, value) VALUES
  ('org_name',                 'NexaOps Global Services'),
  ('timezone',                 'Europe/London'),
  ('default_signup_role',      'Operator'),
  ('audit_retention_days',     '365'),
  ('session_timeout_minutes',  '480'),
  ('smtp_relay',               'mail-01.nexaops.internal:25'),
  ('maintenance_window',       'Sunday 02:00–04:00 UTC'),
  ('support_email',            'it-operations@nexaops.example'),
  ('poll_interval_minutes',    '5');

INSERT INTO sites (id, code, name, city, country, site_type) VALUES
  (1, 'FRA1',   'Frankfurt Data Center', 'Frankfurt am Main', 'Germany',        'Data center'),
  (2, 'DFW1',   'Dallas Data Center',    'Dallas',            'United States',  'Data center'),
  (3, 'LON-HQ', 'London Headquarters',   'London',            'United Kingdom', 'Office'),
  (4, 'PNQ-BR', 'Pune Branch Office',    'Pune',              'India',          'Branch office');

INSERT INTO users (id, username, full_name, email, role, job_title, department, status, created_at, last_login_at) VALUES
  (1,  'dana.whitfield',  'Dana Whitfield',   'dana.whitfield@nexaops.example',   'Administrator', 'IT Operations Manager',       'IT Operations',      'active',   datetime('now','-410 days'), datetime('now','-1 day')),
  (2,  'marcus.chen',     'Marcus Chen',      'marcus.chen@nexaops.example',      'Operator',      'Network Engineer',            'Network Services',   'active',   datetime('now','-380 days'), datetime('now','-3 hours')),
  (3,  'priya.nair',      'Priya Nair',       'priya.nair@nexaops.example',       'Operator',      'Systems Engineer',            'Platform Engineering','active',  datetime('now','-300 days'), datetime('now','-2 days')),
  (4,  'tomasz.kowalski', 'Tomasz Kowalski',  'tomasz.kowalski@nexaops.example',  'Operator',      'Linux Administrator',         'Platform Engineering','active',  datetime('now','-260 days'), datetime('now','-6 hours')),
  (5,  'aisha.bello',     'Aisha Bello',      'aisha.bello@nexaops.example',      'Administrator', 'Infrastructure Lead',         'IT Operations',      'active',   datetime('now','-500 days'), datetime('now','-4 days')),
  (6,  'liam.oconnor',    'Liam O''Connor',   'liam.oconnor@nexaops.example',     'Viewer',        'Service Desk Analyst',        'Service Desk',       'active',   datetime('now','-120 days'), datetime('now','-1 day')),
  (7,  'sofia.martins',   'Sofia Martins',    'sofia.martins@nexaops.example',    'Operator',      'Storage & Backup Engineer',   'Platform Engineering','active',  datetime('now','-220 days'), datetime('now','-5 days')),
  (8,  'kenji.watanabe',  'Kenji Watanabe',   'kenji.watanabe@nexaops.example',   'Viewer',        'IT Auditor',                  'Governance & Risk',  'active',   datetime('now','-90 days'),  datetime('now','-12 days')),
  (9,  'elena.petrova',   'Elena Petrova',    'elena.petrova@nexaops.example',    'Operator',      'Security Operations Analyst', 'Security Operations','active',   datetime('now','-180 days'), datetime('now','-8 hours')),
  (10, 'rahul.deshmukh',  'Rahul Deshmukh',   'rahul.deshmukh@nexaops.example',   'Operator',      'Branch IT Coordinator',       'Branch IT (Pune)',   'active',   datetime('now','-150 days'), datetime('now','-2 days')),
  (11, 'grace.liu',       'Grace Liu',        'grace.liu@nexaops.example',        'Viewer',        'Finance IT Liaison',          'Finance',            'disabled', datetime('now','-340 days'), datetime('now','-75 days')),
  (12, 'svc.reporting',   'Reporting Service','svc.reporting@nexaops.example',    'Viewer',        'Service account',             'IT Operations',      'disabled', datetime('now','-600 days'), NULL);

INSERT INTO hosts (id, hostname, fqdn, ip_address, site_id, environment, role, os, cpu_cores, memory_gb, disk_gb, owner_team, criticality, management_port, status, tags, serial_number, commissioned_on, notes) VALUES
  (1,  'app-01',        'app-01.nexaops.internal',        '10.20.1.11',  1, 'production', 'Application server',          'Ubuntu 22.04 LTS',          8,  32,  250, 'Platform Engineering', 'critical', 22,   'up',          'app,customer-portal,tier-1',     'NX-FRA-0193', '2023-03-14', 'Customer portal API node A.'),
  (2,  'app-02',        'app-02.nexaops.internal',        '10.20.1.12',  1, 'production', 'Application server',          'Ubuntu 22.04 LTS',          8,  32,  250, 'Platform Engineering', 'critical', 22,   'up',          'app,customer-portal,tier-1',     'NX-FRA-0194', '2023-03-14', 'Customer portal API node B.'),
  (3,  'app-03',        'app-03.nexaops.internal',        '10.20.1.13',  1, 'staging',    'Application server',          'Ubuntu 24.04 LTS',          4,  16,  200, 'Platform Engineering', 'medium',   22,   'up',          'app,staging',                    'NX-FRA-0241', '2024-06-02', 'Pre-production release validation.'),
  (4,  'web-01',        'web-01.nexaops.internal',        '10.20.0.21',  1, 'production', 'Web frontend (reverse proxy)','Debian 12',                 4,  8,   80,  'Platform Engineering', 'critical', 22,   'up',          'web,edge,tls',                   'NX-FRA-0170', '2022-11-08', 'Public load-balancer pool member.'),
  (5,  'web-02',        'web-02.nexaops.internal',        '10.20.0.22',  1, 'production', 'Web frontend (reverse proxy)','Debian 12',                 4,  8,   80,  'Platform Engineering', 'critical', 22,   'up',          'web,edge,tls',                   'NX-FRA-0171', '2022-11-08', 'Public load-balancer pool member.'),
  (6,  'db-01',         'db-01.nexaops.internal',         '10.20.2.31',  1, 'production', 'PostgreSQL primary',          'Rocky Linux 9.4',           16, 128, 2000,'Data Platform',        'critical', 22,   'up',          'database,postgresql,primary',    'NX-FRA-0102', '2022-05-19', 'Streaming replication to db-02.'),
  (7,  'db-02',         'db-02.nexaops.internal',         '10.20.2.32',  1, 'production', 'PostgreSQL replica',          'Rocky Linux 9.4',           16, 128, 2000,'Data Platform',        'high',     22,   'up',          'database,postgresql,replica',    'NX-FRA-0103', '2022-05-19', 'Hot standby, read-only reporting queries.'),
  (8,  'cache-01',      'cache-01.nexaops.internal',      '10.20.2.41',  1, 'production', 'Redis cache',                 'Debian 12',                 4,  64,  100, 'Platform Engineering', 'high',     22,   'degraded',    'cache,redis',                    'NX-FRA-0188', '2023-01-30', 'Memory pressure under review (CHG-4471).'),
  (9,  'mq-01',         'mq-01.nexaops.internal',         '10.20.2.51',  1, 'production', 'Message broker',              'Ubuntu 22.04 LTS',          4,  16,  200, 'Integration Services', 'high',     22,   'up',          'messaging,amqp',                 'NX-FRA-0199', '2023-04-11', 'Order and notification queues.'),
  (10, 'fw-01',         'fw-01.nexaops.internal',         '10.20.0.1',   1, 'production', 'Perimeter firewall',          'NGFW appliance firmware 7.2', 8, 16, 64,  'Network Services',     'critical', 443,  'up',          'network,firewall,perimeter',     'NX-FRA-0001', '2021-09-01', 'HA pair primary; management on HTTPS.'),
  (11, 'vpn-01',        'vpn-01.nexaops.internal',        '10.20.0.5',   1, 'production', 'Remote access VPN gateway',   'VPN appliance firmware 9.1', 4, 8,  32,  'Network Services',     'high',     443,  'up',          'network,vpn,remote-access',      'NX-FRA-0005', '2021-09-01', 'Site-to-site tunnels to DFW1 and PNQ-BR.'),
  (12, 'files-01',      'files-01.nexaops.internal',      '10.30.4.11',  2, 'production', 'File server (SMB/NFS)',       'Rocky Linux 9.4',           8,  32,  8000,'Platform Engineering', 'high',     22,   'up',          'storage,smb,nfs',                'NX-DFW-0311', '2022-08-23', 'Department shares and home folders.'),
  (13, 'backup-01',     'backup-01.nexaops.internal',     '10.30.4.21',  2, 'production', 'Backup server',               'Rocky Linux 9.4',           8,  64,  24000,'Platform Engineering','high',     22,   'up',          'backup,storage',                 'NX-DFW-0320', '2022-08-23', 'Nightly archives, 14–90 day retention.'),
  (14, 'mon-01',        'mon-01.nexaops.internal',        '10.30.5.11',  2, 'production', 'Metrics and monitoring',      'Ubuntu 22.04 LTS',          8,  32,  1000,'IT Operations',        'medium',   22,   'up',          'monitoring,metrics',             'NX-DFW-0330', '2023-02-17', 'Metrics collection and dashboards.'),
  (15, 'build-01',      'build-01.nexaops.internal',      '10.30.6.11',  2, 'production', 'CI build runner',             'Ubuntu 24.04 LTS',          16, 64,  1000,'Developer Productivity','medium',  22,   'up',          'ci,build',                       'NX-DFW-0352', '2024-09-05', 'Container builds for internal services.'),
  (16, 'db-03',         'db-03.nexaops.internal',         '10.30.2.33',  2, 'production', 'PostgreSQL (legacy billing)', 'CentOS 7.9',                8,  64,  1500,'Data Platform',        'medium',   22,   'maintenance', 'database,legacy,decommissioning','NX-DFW-0098', '2018-02-12', 'Decommissioning in progress (CHG-4390). Data migrated to db-01.'),
  (17, 'legacy-erp-01', 'legacy-erp-01.nexaops.internal', '10.30.7.15',  2, 'production', 'ERP application server',      'SUSE Linux Enterprise 12',  8,  48,  600, 'Business Applications','high',     22,   'down',        'erp,legacy',                     'NX-DFW-0074', '2017-06-30', 'Vendor support ends 2027-03. Unreachable since last patch window.'),
  (18, 'ldap-01',       'ldap-01.nexaops.internal',       '10.40.1.11',  3, 'production', 'Directory server',            'Debian 12',                 4,  8,   80,  'Identity & Access',    'critical', 22,   'up',          'identity,ldap',                  'NX-LON-0012', '2022-01-20', 'Primary directory for Linux estate.'),
  (19, 'mail-01',       'mail-01.nexaops.internal',       '10.40.1.25',  3, 'production', 'Mail relay',                  'Debian 12',                 2,  4,   60,  'IT Operations',        'medium',   22,   'up',          'mail,smtp',                      'NX-LON-0025', '2022-01-20', 'Outbound relay for alerts and reports.'),
  (20, 'win-ad-01',     'win-ad-01.nexaops.internal',     '10.40.1.5',   3, 'production', 'Domain controller',           'Windows Server 2022',       4,  16,  120, 'Identity & Access',    'critical', 3389, 'up',          'identity,windows,active-directory','NX-LON-0005', '2023-05-08', 'Primary DC, FSMO role holder.'),
  (21, 'win-fs-01',     'win-fs-01.nexaops.internal',     '10.40.2.10',  3, 'production', 'File server (Windows)',       'Windows Server 2019',       4,  16,  4000,'Platform Engineering', 'medium',   3389, 'up',          'storage,windows,smb',            'NX-LON-0031', '2020-10-12', 'Finance and HR shares.'),
  (22, 'print-01',      'print-01.nexaops.internal',      '10.40.2.40',  3, 'production', 'Print server',                'Windows Server 2016',       2,  8,   80,  'Service Desk',         'low',      3389, 'down',        'print,windows',                  'NX-LON-0040', '2019-03-04', 'Scheduled for replacement by cloud print.'),
  (23, 'app-04',        'app-04.nexaops.internal',        '10.20.1.14',  1, 'production', 'Application server',          'Ubuntu 22.04 LTS',          8,  32,  250, 'Platform Engineering', 'high',     22,   'maintenance', 'app,customer-portal',            'NX-FRA-0195', '2023-03-14', 'Hardware replacement (RMA-20931) — out of pool.'),
  (24, 'edge-gw-pnq',   'edge-gw-pnq.nexaops.internal',   '10.60.0.1',   4, 'production', 'Branch edge gateway',         'Alpine Linux 3.22',         2,  4,   32,  'Branch IT (Pune)',     'high',     22,   'up',          'network,branch,edge',            'NX-PNQ-0001', '2024-02-19', 'SD-WAN edge; local DNS forwarder and probe.');

INSERT INTO alerts (host_id, severity, title, detail, status, created_at, acknowledged_by, acknowledged_at) VALUES
  (17, 'critical', 'Host unreachable',                        'No response on management port 22 for 3 consecutive polls.',                 'open',         datetime('now','-2 days','-3 hours'), NULL, NULL),
  (22, 'warning',  'Host unreachable',                        'Print spooler host not responding. Replacement tracked in CHG-4502.',          'acknowledged', datetime('now','-6 days'),            'liam.oconnor', datetime('now','-6 days','+40 minutes')),
  (8,  'warning',  'Memory usage above 90%',                  'used_memory 58.7 GiB of 64 GiB (91.7%). Eviction policy allkeys-lru active.',  'open',         datetime('now','-5 hours'),           NULL, NULL),
  (7,  'warning',  'Replication lag above threshold',         'Replay lag 42 s (threshold 30 s) during nightly batch window.',                'open',         datetime('now','-9 hours'),           NULL, NULL),
  (10, 'warning',  'Management certificate expires in 14 days','Certificate CN=fw-01.nexaops.internal expires on renewal date. Request raised.','open',        datetime('now','-1 day'),             NULL, NULL),
  (13, 'info',     'Backup window exceeded',                  'Security records weekly job finished 18 minutes after window end.',            'open',         datetime('now','-1 day','-6 hours'),  NULL, NULL),
  (12, 'warning',  'Volume /srv/shares at 84%',               'Growth 2.1% week over week. Capacity request CAP-118 open.',                   'acknowledged', datetime('now','-3 days'),            'sofia.martins', datetime('now','-3 days','+2 hours')),
  (4,  'info',     'TLS handshake errors increased',          'Handshake failures 0.4% (baseline 0.1%) from legacy clients.',                 'resolved',     datetime('now','-8 days'),            'marcus.chen', datetime('now','-8 days','+1 hour')),
  (6,  'warning',  'Checkpoint duration high',                'Checkpoint took 94 s (threshold 60 s).',                                       'resolved',     datetime('now','-12 days'),           'tomasz.kowalski', datetime('now','-12 days','+3 hours')),
  (24, 'info',     'WAN link failover',                       'Primary ISP link down 4 min; traffic moved to LTE backup and recovered.',      'resolved',     datetime('now','-4 days'),            'rahul.deshmukh', datetime('now','-4 days','+20 minutes'));

INSERT INTO documents (folder, name, stored_name, content_type, description, uploaded_by, uploaded_at) VALUES
  ('Operations', 'Change calendar Q4 2026.csv',          'seed-ops-change-calendar',  'text/csv',   'Approved changes for October–December.',          'dana.whitfield',  datetime('now','-40 days')),
  ('Operations', 'Runbook - Database failover.txt',      'seed-ops-runbook-db',       'text/plain', 'Primary/replica failover procedure for db-01/02.', 'tomasz.kowalski', datetime('now','-75 days')),
  ('Operations', 'On-call rota December 2026.csv',       'seed-ops-oncall',           'text/csv',   'Primary and secondary on-call engineers.',         'aisha.bello',     datetime('now','-6 days')),
  ('Operations', 'Service catalogue.txt',                'seed-ops-catalogue',        'text/plain', 'Tier-1 and tier-2 service owners.',                'dana.whitfield',  datetime('now','-130 days')),
  ('Network',    'core-sw-01 running-config.txt',        'seed-net-core-config',      'text/plain', 'Exported after CHG-4418.',                         'marcus.chen',     datetime('now','-9 days')),
  ('Network',    'IP address plan 2026.csv',             'seed-net-ipam',             'text/csv',   'Site supernets and VLAN allocations.',             'marcus.chen',     datetime('now','-60 days')),
  ('Network',    'VPN peers.csv',                        'seed-net-vpn-peers',        'text/csv',   'Site-to-site tunnel inventory.',                   'marcus.chen',     datetime('now','-21 days')),
  ('Security',   'Firewall rule review - November.txt',  'seed-sec-fw-review',        'text/plain', 'Monthly rule recertification notes.',              'elena.petrova',   datetime('now','-4 days')),
  ('Security',   'Patch compliance summary.csv',         'seed-sec-patch',            'text/csv',   'Per-host patch level against baseline.',           'elena.petrova',   datetime('now','-2 days')),
  ('Security',   'Privileged access review Q3.csv',      'seed-sec-access',           'text/csv',   'Quarterly admin group recertification.',           'kenji.watanabe',  datetime('now','-50 days')),
  ('Finance-IT', 'Hardware renewal forecast 2027.csv',   'seed-fin-hw-forecast',      'text/csv',   'Lifecycle replacements and budget estimate.',      'grace.liu',       datetime('now','-80 days')),
  ('Finance-IT', 'Software licence register.csv',        'seed-fin-licences',         'text/csv',   'Subscriptions, seats and renewal dates.',          'aisha.bello',     datetime('now','-30 days')),
  ('Media',      'datacenter-floorplan-fra1.png',        'seed-media-floorplan',      'image/png',  'Hall 2 floor plan, rows A–D.',                     'priya.nair',      datetime('now','-100 days')),
  ('Media',      'network-topology-overview.png',        'seed-media-topology',       'image/png',  'Inter-site topology for the annual review.',       'marcus.chen',     datetime('now','-45 days')),
  ('Media',      'rack-elevation-dfw1-r12.png',          'seed-media-rack',           'image/png',  'Rack R12 elevation after storage refresh.',        'sofia.martins',   datetime('now','-15 days')),
  ('Media',      'status-board-banner.png',              'seed-media-banner',         'image/png',  'Banner for the internal status page.',             'liam.oconnor',    datetime('now','-7 days'));

INSERT INTO backup_sets (id, name, folder, schedule, retention_days, compression, destination, enabled, last_run_at, last_status) VALUES
  (1, 'Operations share',       'Operations', 'Daily at 01:30',        14, 'gzip', 'backup-01.nexaops.internal:/srv/backup/operations', 1, datetime('now','start of day','+90 minutes'), 'succeeded'),
  (2, 'Network configurations', 'Network',    'Daily at 02:15',        30, 'gzip', 'backup-01.nexaops.internal:/srv/backup/network',    1, datetime('now','start of day','+135 minutes'),'succeeded'),
  (3, 'Security records',       'Security',   'Weekly, Sunday 03:00',  90, 'gzip', 'backup-01.nexaops.internal:/srv/backup/security',   1, datetime('now','-2 days','start of day','+180 minutes'), 'succeeded');

INSERT INTO backup_runs (set_id, started_at, finished_at, status, archive_name, size, file_count, triggered_by, message) VALUES
  (1, datetime('now','-2 days','start of day','+90 minutes'), datetime('now','-2 days','start of day','+91 minutes'), 'succeeded', 'operations-' || strftime('%Y%m%d', 'now', '-2 days') || '-013000.tar.gz', 6821, 4, 'scheduler', 'Archive verified.'),
  (2, datetime('now','-1 day','start of day','+135 minutes'), datetime('now','-1 day','start of day','+136 minutes'), 'succeeded', 'network-' || strftime('%Y%m%d', 'now', '-1 day') || '-021500.tar.gz', 4410, 3, 'scheduler', 'Archive verified.'),
  (1, datetime('now','-1 day','start of day','+90 minutes'), datetime('now','-1 day','start of day','+91 minutes'), 'succeeded', 'operations-' || strftime('%Y%m%d', 'now', '-1 day') || '-013000.tar.gz', 6904, 4, 'scheduler', 'Archive verified.'),
  (3, datetime('now','-2 days','start of day','+180 minutes'), datetime('now','-2 days','start of day','+198 minutes'), 'succeeded', 'security-' || strftime('%Y%m%d', 'now', '-2 days') || '-030000.tar.gz', 5120, 3, 'scheduler', 'Finished after window end (18 min).'),
  (1, datetime('now','start of day','+90 minutes'), datetime('now','start of day','+91 minutes'), 'succeeded', 'operations-' || strftime('%Y%m%d', 'now') || '-013000.tar.gz', 6952, 4, 'scheduler', 'Archive verified.');

INSERT INTO reports (title, report_type, period_from, period_to, format, filename, size, status, message, requested_by, created_at) VALUES
  ('Monthly availability summary',        'availability', date('now','start of month','-1 month'), date('now','start of month','-1 day'), 'txt', 'RPT-' || strftime('%Y%m%d','now','start of month') || '-0001.txt', 4210, 'completed', '', 'dana.whitfield', datetime('now','start of month','+8 hours')),
  ('Incident review — network services',  'incidents',    date('now','-30 days'), date('now','-1 day'),                           'txt', 'RPT-' || strftime('%Y%m%d','now','-20 days') || '-0002.txt', 3388, 'completed', '', 'marcus.chen',    datetime('now','-20 days','+10 hours')),
  ('Capacity outlook — storage',          'capacity',     date('now','-90 days'), date('now','-1 day'),                           'txt', 'RPT-' || strftime('%Y%m%d','now','-14 days') || '-0003.txt', 5022, 'completed', '', 'sofia.martins',  datetime('now','-14 days','+15 hours')),
  ('Quarterly inventory snapshot',        'inventory',    date('now','-92 days'), date('now','-1 day'),                           'txt', 'RPT-' || strftime('%Y%m%d','now','-9 days') || '-0004.txt',  6120, 'completed', '', 'aisha.bello',    datetime('now','-9 days','+9 hours')),
  ('Weekly availability — tier-1 services','availability',date('now','-7 days'),  date('now','-1 day'),                           'txt', 'RPT-' || strftime('%Y%m%d','now','-2 days') || '-0005.txt',  2876, 'completed', '', 'dana.whitfield', datetime('now','-2 days','+7 hours'));

INSERT INTO log_digest_rules (id, name, source, pattern, severity, enabled, created_by, created_at) VALUES
  (1, 'Failed SSH logins',        'auth',        'Failed password for',                          'high',   1, 'elena.petrova',   datetime('now','-120 days')),
  (2, 'Disk pressure warnings',   'application', 'disk usage (9[0-9]|100)%',                     'medium', 1, 'tomasz.kowalski', datetime('now','-95 days')),
  (3, 'Interface state changes',  'network',     'changed state to (down|up)',                   'medium', 1, 'marcus.chen',     datetime('now','-70 days')),
  (4, 'Backup job failures',      'backup',      'job [A-Za-z-]+ (failed|aborted)',              'high',   1, 'sofia.martins',   datetime('now','-60 days'));

INSERT INTO scheduled_jobs (id, name, job_type, description, targets, ports, backup_set_id, interval_minutes, enabled, next_run_at, last_run_at, last_status, created_by, created_at) VALUES
  (1, 'Perimeter port audit', 'port_audit',
      'Confirms that only approved management and service ports answer on internet-facing hosts.',
      'web-01.nexaops.internal' || char(10) || 'web-02.nexaops.internal' || char(10) || 'vpn-01.nexaops.internal',
      '22,443', NULL, 60, 1, datetime('now','+40 minutes'), datetime('now','-20 minutes'), 'succeeded', 'dana.whitfield', datetime('now','-200 days')),
  (2, 'Nightly log digest', 'log_digest',
      'Evaluates the log digest rules against the previous day of collected logs and publishes the digest.',
      '', '', NULL, 1440, 1, datetime('now','start of day','+1 day','+2 hours'), datetime('now','start of day','+2 hours'), 'succeeded', 'elena.petrova', datetime('now','-150 days')),
  (3, 'Operations share backup', 'backup',
      'Archives the Operations document library to the backup server.',
      '', '', 1, 1440, 1, datetime('now','start of day','+1 day','+90 minutes'), datetime('now','start of day','+90 minutes'), 'succeeded', 'sofia.martins', datetime('now','-220 days')),
  (4, 'Availability polling', 'availability_poll',
      'Checks the management port of every inventory host and updates availability.',
      '', '', NULL, 5, 1, datetime('now','+1 minute'), datetime('now','-4 minutes'), 'succeeded', 'dana.whitfield', datetime('now','-400 days'));

INSERT INTO job_runs (job_id, queued_at, started_at, finished_at, status, duration_ms, summary, triggered_by) VALUES
  (1, datetime('now','-140 minutes'), datetime('now','-140 minutes'), datetime('now','-140 minutes','+3 seconds'), 'succeeded', 3120, '6 of 6 endpoints reachable', 'schedule'),
  (1, datetime('now','-80 minutes'),  datetime('now','-80 minutes'),  datetime('now','-80 minutes','+3 seconds'),  'succeeded', 2980, '6 of 6 endpoints reachable', 'schedule'),
  (1, datetime('now','-20 minutes'),  datetime('now','-20 minutes'),  datetime('now','-20 minutes','+3 seconds'),  'succeeded', 3044, '6 of 6 endpoints reachable', 'schedule'),
  (2, datetime('now','-1 day','start of day','+2 hours'), datetime('now','-1 day','start of day','+2 hours'), datetime('now','-1 day','start of day','+2 hours','+2 seconds'), 'succeeded', 1840, '4 rules evaluated, 61 matching lines', 'schedule'),
  (2, datetime('now','start of day','+2 hours'), datetime('now','start of day','+2 hours'), datetime('now','start of day','+2 hours','+2 seconds'), 'succeeded', 1712, '4 rules evaluated, 57 matching lines', 'schedule'),
  (3, datetime('now','-1 day','start of day','+90 minutes'), datetime('now','-1 day','start of day','+90 minutes'), datetime('now','-1 day','start of day','+91 minutes'), 'succeeded', 41200, 'Archive created (4 files)', 'schedule'),
  (3, datetime('now','start of day','+90 minutes'), datetime('now','start of day','+90 minutes'), datetime('now','start of day','+91 minutes'), 'succeeded', 39870, 'Archive created (4 files)', 'schedule'),
  (4, datetime('now','-9 minutes'), datetime('now','-9 minutes'), datetime('now','-9 minutes','+6 seconds'), 'succeeded', 6120, '20 of 24 hosts reachable', 'schedule'),
  (4, datetime('now','-4 minutes'), datetime('now','-4 minutes'), datetime('now','-4 minutes','+6 seconds'), 'succeeded', 5980, '20 of 24 hosts reachable', 'schedule');

INSERT INTO digest_runs (job_run_id, started_at, finished_at, status, triggered_by, results_json) VALUES
  (4, datetime('now','-1 day','start of day','+2 hours'), datetime('now','-1 day','start of day','+2 hours','+2 seconds'), 'succeeded', 'schedule',
      '[{"rule_id":1,"matches":38,"status":"ok"},{"rule_id":2,"matches":9,"status":"ok"},{"rule_id":3,"matches":12,"status":"ok"},{"rule_id":4,"matches":2,"status":"ok"}]'),
  (5, datetime('now','start of day','+2 hours'), datetime('now','start of day','+2 hours','+2 seconds'), 'succeeded', 'schedule',
      '[{"rule_id":1,"matches":35,"status":"ok"},{"rule_id":2,"matches":7,"status":"ok"},{"rule_id":3,"matches":14,"status":"ok"},{"rule_id":4,"matches":1,"status":"ok"}]');

INSERT INTO maintenance_runs (task, service, retention_days, status, message, duration_ms, username, created_at) VALUES
  ('rotate_logs',   'nginx',       14, 'completed', 'Log rotation completed for nginx.',                 412, 'tomasz.kowalski', datetime('now','-6 days')),
  ('purge_temp',    '',            7,  'completed', 'Temporary files older than 7 days were removed.',   220, 'aisha.bello',     datetime('now','-3 days')),
  ('verify_config', 'nexaops-api', NULL,'completed', 'Configuration for nexaops-api is valid.',          95,  'dana.whitfield',  datetime('now','-1 day'));

INSERT INTO diagnostic_runs (username, probe, tool, target, count, status, exit_code, duration_ms, output, created_at) VALUES
  ('marcus.chen',    'core', 'ping',       'db-01.nexaops.internal',  3, 'completed', 0, 2041, '', datetime('now','-2 days')),
  ('rahul.deshmukh', 'edge', 'ping',       'app-01.nexaops.internal', 3, 'completed', 0, 2087, '', datetime('now','-1 day')),
  ('tomasz.kowalski','core', 'traceroute', 'backup-01.nexaops.internal', NULL, 'completed', 0, 1310, '', datetime('now','-20 hours')),
  ('marcus.chen',    'core', 'ping',       'legacy-erp-01.nexaops.internal', 3, 'failed', 2, 120, '', datetime('now','-9 hours'));

INSERT INTO dns_queries (username, hostname, record_type, status, duration_ms, output, created_at) VALUES
  ('marcus.chen',   'ldap-01.nexaops.internal', 'A',  'completed', 38, '', datetime('now','-3 days')),
  ('elena.petrova', 'mail-01.nexaops.internal', 'A',  'completed', 41, '', datetime('now','-1 day')),
  ('marcus.chen',   'db-03.nexaops.internal',   'A',  'failed',    29, '', datetime('now','-7 hours'));

INSERT INTO audit_log (ts, actor, action, target, ip, details) VALUES
  (datetime('now','-14 days','+9 hours'),  'dana.whitfield',  'auth.login',            'dana.whitfield',            '10.40.10.23', 'Interactive sign-in'),
  (datetime('now','-14 days','+9 hours','+12 minutes'), 'dana.whitfield', 'settings.update', 'session_timeout_minutes', '10.40.10.23', '600 → 480'),
  (datetime('now','-12 days','+11 hours'), 'tomasz.kowalski', 'alert.acknowledge',     'db-01: Checkpoint duration high', '10.20.9.41', ''),
  (datetime('now','-10 days','+14 hours'), 'aisha.bello',     'user.role_change',      'priya.nair',                '10.40.10.31', 'Viewer → Operator'),
  (datetime('now','-9 days','+16 hours'),  'marcus.chen',     'document.upload',       'Network/core-sw-01 running-config.txt', '10.20.9.17', '18.2 KB'),
  (datetime('now','-9 days','+9 hours'),   'aisha.bello',     'report.generate',       'Quarterly inventory snapshot', '10.40.10.31', 'inventory'),
  (datetime('now','-8 days','+10 hours'),  'marcus.chen',     'alert.acknowledge',     'web-01: TLS handshake errors increased', '10.20.9.17', ''),
  (datetime('now','-7 days','+13 hours'),  'liam.oconnor',    'document.upload',       'Media/status-board-banner.png', '10.40.12.8', ''),
  (datetime('now','-6 days','+8 hours'),   'tomasz.kowalski', 'maintenance.run',       'rotate_logs',               '10.20.9.41', 'service=nginx retention=14'),
  (datetime('now','-6 days','+6 hours'),   'aisha.bello',     'document.upload',       'Operations/On-call rota December 2026.csv', '10.40.10.31', ''),
  (datetime('now','-5 days','+15 hours'),  'kenji.watanabe',  'auth.login',            'kenji.watanabe',            '10.40.11.52', 'Interactive sign-in'),
  (datetime('now','-5 days','+15 hours','+5 minutes'), 'kenji.watanabe', 'report.download', 'Quarterly inventory snapshot', '10.40.11.52', ''),
  (datetime('now','-4 days','+11 hours'),  'elena.petrova',   'document.upload',       'Security/Firewall rule review - November.txt', '10.40.13.4', ''),
  (datetime('now','-4 days','+12 hours'),  'rahul.deshmukh',  'alert.acknowledge',     'edge-gw-pnq: WAN link failover', '10.60.0.44', ''),
  (datetime('now','-3 days','+8 hours'),   'aisha.bello',     'maintenance.run',       'purge_temp',                '10.40.10.31', 'retention=7'),
  (datetime('now','-3 days','+10 hours'),  'sofia.martins',   'alert.acknowledge',     'files-01: Volume /srv/shares at 84%', '10.30.9.12', ''),
  (datetime('now','-3 days','+10 hours','+30 minutes'), 'marcus.chen', 'dns.lookup', 'ldap-01.nexaops.internal (A)', '10.20.9.17', ''),
  (datetime('now','-2 days','+9 hours'),   'elena.petrova',   'document.upload',       'Security/Patch compliance summary.csv', '10.40.13.4', ''),
  (datetime('now','-2 days','+9 hours','+40 minutes'), 'marcus.chen', 'diagnostics.run', 'ping db-01.nexaops.internal (core)', '10.20.9.17', ''),
  (datetime('now','-2 days','+7 hours'),   'dana.whitfield',  'report.generate',       'Weekly availability — tier-1 services', '10.40.10.23', 'availability'),
  (datetime('now','-1 day','+8 hours'),    'dana.whitfield',  'auth.login',            'dana.whitfield',            '10.40.10.23', 'Interactive sign-in'),
  (datetime('now','-1 day','+8 hours','+20 minutes'), 'dana.whitfield', 'maintenance.run', 'verify_config',      '10.40.10.23', 'service=nexaops-api'),
  (datetime('now','-1 day','+9 hours'),    'rahul.deshmukh',  'diagnostics.run',       'ping app-01.nexaops.internal (edge)', '10.60.0.44', ''),
  (datetime('now','-1 day','+13 hours'),   'liam.oconnor',    'auth.login_failed',     'liam.oconnor',              '10.40.12.8',  'Invalid password'),
  (datetime('now','-1 day','+13 hours','+1 minute'), 'liam.oconnor', 'auth.login', 'liam.oconnor',                  '10.40.12.8',  'Interactive sign-in'),
  (datetime('now','-1 day','+15 hours'),   'elena.petrova',   'dns.lookup',            'mail-01.nexaops.internal (A)', '10.40.13.4', ''),
  (datetime('now','-20 hours'),            'tomasz.kowalski', 'diagnostics.run',       'traceroute backup-01.nexaops.internal (core)', '10.20.9.41', ''),
  (datetime('now','-9 hours'),             'marcus.chen',     'diagnostics.run',       'ping legacy-erp-01.nexaops.internal (core)', '10.20.9.17', ''),
  (datetime('now','-7 hours'),             'marcus.chen',     'dns.lookup',            'db-03.nexaops.internal (A)', '10.20.9.17', ''),
  (datetime('now','-3 hours'),             'marcus.chen',     'auth.login',            'marcus.chen',               '10.20.9.17',  'Interactive sign-in');
