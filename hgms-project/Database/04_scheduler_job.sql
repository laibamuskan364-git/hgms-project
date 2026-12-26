-- =====================================================================
-- Scheduler jobs (run in the HGMS schema after 02_procedures_triggers.sql)
-- =====================================================================

-- Automatic daily backup at 21:00
BEGIN
  DBMS_SCHEDULER.CREATE_JOB(
    job_name        => 'HGMS_DAILY_BACKUP',
    job_type        => 'PLSQL_BLOCK',
    job_action      => 'BEGIN take_backup(p_user_id => 1, p_action => ''AUTO BACKUP''); END;',
    start_date      => SYSTIMESTAMP,
    repeat_interval => 'FREQ=DAILY; BYHOUR=21; BYMINUTE=0',
    enabled         => TRUE,
    comments        => 'Automatic daily backup for HGMS'
  );
END;
/

-- Optional: clear expired account locks every minute
BEGIN
  DBMS_SCHEDULER.CREATE_JOB(
    job_name        => 'HGMS_AUTO_UNLOCK',
    job_type        => 'PLSQL_BLOCK',
    job_action      => 'BEGIN UPDATE users SET failed_attempts = 0, locked_until = NULL WHERE locked_until IS NOT NULL AND locked_until <= SYSTIMESTAMP; COMMIT; END;',
    start_date      => SYSTIMESTAMP,
    repeat_interval => 'FREQ=MINUTELY; INTERVAL=1',
    enabled         => TRUE,
    comments        => 'Clears expired account locks'
  );
END;
/

-- Run the backup job immediately (for demo):
-- BEGIN DBMS_SCHEDULER.RUN_JOB('HGMS_DAILY_BACKUP'); END;
