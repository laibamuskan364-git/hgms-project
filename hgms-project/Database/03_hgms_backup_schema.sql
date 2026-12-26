-- =====================================================================
-- HGMS_BACKUP: separate schema that stores backups
-- Run as SYSTEM (or another DBA) connected to the pluggable database (FREEPDB1)
-- Run this FIRST, before the HGMS scripts.
-- Replace <StrongPassword> with your own password. Never commit the real one.
-- =====================================================================

CREATE USER hgms_backup IDENTIFIED BY "<StrongPassword>"
  DEFAULT TABLESPACE users QUOTA UNLIMITED ON users;

GRANT CREATE SESSION TO hgms_backup;
GRANT CREATE SYNONYM TO hgms;

CREATE TABLE hgms_backup.backups (
  backup_id   NUMBER GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  file_name   VARCHAR2(100) NOT NULL,
  taken_by    NUMBER,
  backup_time TIMESTAMP DEFAULT SYSTIMESTAMP NOT NULL,
  status      VARCHAR2(20) DEFAULT 'COMPLETED' NOT NULL
);

CREATE TABLE hgms_backup.backup_data (
  backup_data_id NUMBER GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  backup_id      NUMBER NOT NULL REFERENCES hgms_backup.backups(backup_id),
  table_name     VARCHAR2(50) NOT NULL,
  row_data       CLOB
);

CREATE INDEX hgms_backup.ix_backup_data_bid ON hgms_backup.backup_data(backup_id);

-- The application schema may only read and append, never update or delete
GRANT SELECT, INSERT ON hgms_backup.backups     TO hgms;
GRANT SELECT, INSERT ON hgms_backup.backup_data TO hgms;

-- Nobody needs to log in to this schema directly
ALTER USER hgms_backup ACCOUNT LOCK;

-- Then, in the HGMS schema, create synonyms (included in 01_tables.sql):
--   CREATE SYNONYM backups     FOR hgms_backup.backups;
--   CREATE SYNONYM backup_data FOR hgms_backup.backup_data;
