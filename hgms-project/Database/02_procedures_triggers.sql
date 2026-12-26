-- =====================================================================
-- HGMS: procedures, functions, package and triggers
-- Run in the HGMS schema AFTER 01_tables.sql and 03_hgms_backup_schema.sql
-- Order matters: package -> log procedures -> functions -> backup/restore -> triggers
-- =====================================================================

-- ---------------------------------------------------------------------
-- 1. Context package (flag used by restore to bypass protection triggers)
-- ---------------------------------------------------------------------
CREATE OR REPLACE PACKAGE hgms_ctx AS
  g_restoring BOOLEAN := FALSE;
END;
/

-- ---------------------------------------------------------------------
-- 2. Logging procedures
-- ---------------------------------------------------------------------
CREATE OR REPLACE PROCEDURE log_action (
  p_action IN VARCHAR2,
  p_branch IN NUMBER DEFAULT NULL
)
IS
  v_user   NUMBER;
  v_branch NUMBER;
  v_ip     VARCHAR2(100);
BEGIN
  BEGIN v_user := TO_NUMBER(V('G_USER_ID'));
  EXCEPTION WHEN OTHERS THEN v_user := NULL; END;

  v_branch := p_branch;
  IF v_branch IS NULL THEN
    BEGIN v_branch := TO_NUMBER(V('G_BRANCH_ID'));
    EXCEPTION WHEN OTHERS THEN v_branch := NULL; END;
  END IF;

  BEGIN v_ip := NVL(OWA_UTIL.GET_CGI_ENV('REMOTE_ADDR'), 'SYSTEM');
  EXCEPTION WHEN OTHERS THEN v_ip := 'SYSTEM'; END;

  INSERT INTO audit_logs (user_id, branch_id, action, ip_address, log_time)
  VALUES (v_user, v_branch, p_action, v_ip, SYSTIMESTAMP);
END;
/

CREATE OR REPLACE PROCEDURE log_auth (
  p_user_id IN NUMBER,
  p_branch  IN NUMBER,
  p_action  IN VARCHAR2
)
IS
  PRAGMA AUTONOMOUS_TRANSACTION;
  v_ip VARCHAR2(100);
BEGIN
  BEGIN v_ip := NVL(OWA_UTIL.GET_CGI_ENV('REMOTE_ADDR'), 'SYSTEM');
  EXCEPTION WHEN OTHERS THEN v_ip := 'SYSTEM'; END;

  INSERT INTO audit_logs (user_id, branch_id, action, ip_address, log_time)
  VALUES (p_user_id, p_branch, SUBSTR(p_action, 1, 200), v_ip, SYSTIMESTAMP);
  COMMIT;
END;
/

-- ---------------------------------------------------------------------
-- 3. Custom authentication (SHA-256, lockout after 5 attempts for 10 min)
-- ---------------------------------------------------------------------
CREATE OR REPLACE FUNCTION authenticate_user (
  p_username IN VARCHAR2,
  p_password IN VARCHAR2
) RETURN BOOLEAN
IS
  v_exists       NUMBER;
  v_match        NUMBER;
  v_locked_until TIMESTAMP;
  v_failed       NUMBER;
  v_username     VARCHAR2(50)  := TRIM(p_username);
  v_password     VARCHAR2(200) := TRIM(p_password);
  v_branch_id    NUMBER;
  v_role         VARCHAR2(20);
  v_user_id      NUMBER;
BEGIN
  SELECT COUNT(*), MAX(user_id), MAX(branch_id), MAX(role),
         MAX(locked_until), MAX(NVL(failed_attempts,0))
  INTO   v_exists, v_user_id, v_branch_id, v_role, v_locked_until, v_failed
  FROM   users
  WHERE  UPPER(username) = UPPER(v_username);

  IF v_exists = 0 THEN
    log_auth(NULL, NULL, 'LOGIN FAILED (unknown user: ' || SUBSTR(v_username,1,30) || ')');
    apex_util.set_custom_auth_status('Invalid username or password.');
    RETURN FALSE;
  END IF;

  -- Lock check before password check
  IF v_locked_until IS NOT NULL AND v_locked_until > SYSTIMESTAMP THEN
    log_auth(v_user_id, v_branch_id, 'LOGIN BLOCKED (account locked)');
    apex_util.set_custom_auth_status(
      'Account locked due to 5 wrong attempts. Try again in ' ||
      CEIL((CAST(v_locked_until AS DATE) - CAST(SYSTIMESTAMP AS DATE)) * 1440) || ' minute(s).');
    RETURN FALSE;
  END IF;

  -- Lock expired: reset counter
  IF v_locked_until IS NOT NULL AND v_locked_until <= SYSTIMESTAMP THEN
    UPDATE users SET failed_attempts = 0, locked_until = NULL WHERE user_id = v_user_id;
    v_failed := 0;
  END IF;

  SELECT COUNT(*) INTO v_match
  FROM   users
  WHERE  user_id = v_user_id
  AND    password_hash = STANDARD_HASH(v_password, 'SHA256');

  IF v_match = 1 THEN
    UPDATE users SET failed_attempts = 0, locked_until = NULL WHERE user_id = v_user_id;

    APEX_UTIL.SET_SESSION_STATE('G_USER_ID', v_user_id);
    APEX_UTIL.SET_SESSION_STATE('G_BRANCH_ID', v_branch_id);
    APEX_UTIL.SET_SESSION_STATE('G_ROLE', v_role);

    log_auth(v_user_id, v_branch_id, 'LOGIN SUCCESS');
    RETURN TRUE;
  ELSE
    v_failed := v_failed + 1;
    IF v_failed >= 5 THEN
      UPDATE users SET failed_attempts = v_failed,
                       locked_until = SYSTIMESTAMP + INTERVAL '10' MINUTE
      WHERE user_id = v_user_id;
      log_auth(v_user_id, v_branch_id, 'ACCOUNT LOCKED (5 failed attempts, 10 minutes)');
      apex_util.set_custom_auth_status('Account locked for 10 minutes due to 5 wrong attempts.');
    ELSE
      UPDATE users SET failed_attempts = v_failed WHERE user_id = v_user_id;
      log_auth(v_user_id, v_branch_id, 'LOGIN FAILED (wrong password, attempt ' || v_failed || ')');
      apex_util.set_custom_auth_status(
        'Invalid username or password. ' || (5 - v_failed) || ' attempt(s) left.');
    END IF;
    RETURN FALSE;
  END IF;
END;
/

-- ---------------------------------------------------------------------
-- 4. Backup (stored in HGMS_BACKUP schema through synonyms)
-- ---------------------------------------------------------------------
CREATE OR REPLACE PROCEDURE take_backup (
  p_user_id IN NUMBER,
  p_action  IN VARCHAR2 DEFAULT 'BACKUP'
)
IS
  v_backup_id NUMBER;
  v_file_name VARCHAR2(100);
  v_branch_id NUMBER;
  v_ip        VARCHAR2(100);
BEGIN
  v_file_name := 'BACKUP_' || TO_CHAR(SYSTIMESTAMP, 'YYYYMMDD_HH24MISSFF3');

  INSERT INTO backups (file_name, taken_by, status)
  VALUES (v_file_name, p_user_id, 'COMPLETED')
  RETURNING backup_id INTO v_backup_id;

  INSERT INTO backup_data (backup_id, table_name, row_data)
  SELECT v_backup_id, 'BRANCHES',
         JSON_OBJECT('branch_id' VALUE branch_id, 'branch_name' VALUE branch_name,
                     'city' VALUE city, 'status' VALUE status,
                     'created_at' VALUE TO_CHAR(created_at,'YYYY-MM-DD"T"HH24:MI:SS') RETURNING CLOB)
  FROM branches;

  INSERT INTO backup_data (backup_id, table_name, row_data)
  SELECT v_backup_id, 'USERS',
         JSON_OBJECT('user_id' VALUE user_id, 'branch_id' VALUE branch_id,
                     'username' VALUE username, 'password_hash' VALUE password_hash,
                     'full_name' VALUE full_name, 'role' VALUE role,
                     'failed_attempts' VALUE failed_attempts,
                     'locked_until' VALUE TO_CHAR(locked_until,'YYYY-MM-DD"T"HH24:MI:SS'),
                     'created_at' VALUE TO_CHAR(created_at,'YYYY-MM-DD"T"HH24:MI:SS') RETURNING CLOB)
  FROM users;

  INSERT INTO backup_data (backup_id, table_name, row_data)
  SELECT v_backup_id, 'PATIENTS',
         JSON_OBJECT('patient_id' VALUE patient_id, 'branch_id' VALUE branch_id,
                     'full_name' VALUE full_name, 'gender' VALUE gender,
                     'dob' VALUE TO_CHAR(dob,'YYYY-MM-DD'), 'phone' VALUE phone,
                     'address' VALUE address,
                     'created_at' VALUE TO_CHAR(created_at,'YYYY-MM-DD"T"HH24:MI:SS') RETURNING CLOB)
  FROM patients;

  INSERT INTO backup_data (backup_id, table_name, row_data)
  SELECT v_backup_id, 'DOCTORS',
         JSON_OBJECT('doctor_id' VALUE doctor_id, 'branch_id' VALUE branch_id,
                     'full_name' VALUE full_name, 'specialty' VALUE specialty,
                     'phone' VALUE phone RETURNING CLOB)
  FROM doctors;

  INSERT INTO backup_data (backup_id, table_name, row_data)
  SELECT v_backup_id, 'APPOINTMENTS',
         JSON_OBJECT('appointment_id' VALUE appointment_id, 'branch_id' VALUE branch_id,
                     'patient_id' VALUE patient_id, 'doctor_id' VALUE doctor_id,
                     'appointment_date' VALUE TO_CHAR(appointment_date,'YYYY-MM-DD"T"HH24:MI:SS'),
                     'status' VALUE status RETURNING CLOB)
  FROM appointments;

  INSERT INTO backup_data (backup_id, table_name, row_data)
  SELECT v_backup_id, 'INVOICES',
         JSON_OBJECT('invoice_id' VALUE invoice_id, 'branch_id' VALUE branch_id,
                     'patient_id' VALUE patient_id, 'amount' VALUE amount,
                     'status' VALUE status,
                     'created_at' VALUE TO_CHAR(created_at,'YYYY-MM-DD"T"HH24:MI:SS') RETURNING CLOB)
  FROM invoices;

  INSERT INTO backup_data (backup_id, table_name, row_data)
  SELECT v_backup_id, 'MEDICINES',
         JSON_OBJECT('medicine_id' VALUE medicine_id, 'name' VALUE name,
                     'unit_price' VALUE unit_price RETURNING CLOB)
  FROM medicines;

  INSERT INTO backup_data (backup_id, table_name, row_data)
  SELECT v_backup_id, 'STOCK',
         JSON_OBJECT('stock_id' VALUE stock_id, 'branch_id' VALUE branch_id,
                     'medicine_id' VALUE medicine_id, 'quantity' VALUE quantity RETURNING CLOB)
  FROM stock;

  INSERT INTO backup_data (backup_id, table_name, row_data)
  SELECT v_backup_id, 'STOCK_TRANSFERS',
         JSON_OBJECT('transfer_id' VALUE transfer_id, 'medicine_id' VALUE medicine_id,
                     'from_branch' VALUE from_branch, 'to_branch' VALUE to_branch,
                     'quantity' VALUE quantity, 'status' VALUE status,
                     'requested_at' VALUE TO_CHAR(requested_at,'YYYY-MM-DD"T"HH24:MI:SS') RETURNING CLOB)
  FROM stock_transfers;

  BEGIN v_ip := NVL(OWA_UTIL.GET_CGI_ENV('REMOTE_ADDR'), 'SCHEDULER');
  EXCEPTION WHEN OTHERS THEN v_ip := 'SCHEDULER'; END;

  BEGIN SELECT branch_id INTO v_branch_id FROM users WHERE user_id = p_user_id;
  EXCEPTION WHEN NO_DATA_FOUND THEN v_branch_id := NULL; END;

  INSERT INTO audit_logs (user_id, branch_id, action, ip_address, log_time)
  VALUES (p_user_id, v_branch_id, p_action || ' ' || v_file_name, v_ip, SYSTIMESTAMP);

  COMMIT;
END;
/

-- ---------------------------------------------------------------------
-- 5. Restore (FK-safe order, role check, rollback on error)
-- ---------------------------------------------------------------------
CREATE OR REPLACE PROCEDURE restore_backup (
  p_backup_id IN NUMBER,
  p_user_id   IN NUMBER DEFAULT NULL
)
IS
  v_cnt       NUMBER;
  v_role      users.role%TYPE;
  v_branch_id NUMBER;
  v_ip        VARCHAR2(100);
  v_file      VARCHAR2(200);
BEGIN
  IF p_user_id IS NOT NULL THEN
    SELECT role INTO v_role FROM users WHERE user_id = p_user_id;
    IF v_role != 'SUPER_ADMIN' THEN
      RAISE_APPLICATION_ERROR(-20001, 'Unauthorized: only Super Admin can restore');
    END IF;
  END IF;

  SELECT COUNT(*) INTO v_cnt FROM backup_data WHERE backup_id = p_backup_id;
  IF v_cnt = 0 THEN
    RAISE_APPLICATION_ERROR(-20002, 'Backup not found or empty: ' || p_backup_id);
  END IF;
  SELECT file_name INTO v_file FROM backups WHERE backup_id = p_backup_id;

  hgms_ctx.g_restoring := TRUE;

  -- Delete: children first
  DELETE FROM appointments;
  DELETE FROM invoices;
  DELETE FROM stock_transfers;
  DELETE FROM stock;
  DELETE FROM doctors;
  DELETE FROM patients;
  DELETE FROM users WHERE username != 'superadmin';
  DELETE FROM medicines;
  DELETE FROM branches;

  -- Insert: parents first
  INSERT INTO branches (branch_id, branch_name, city, status, created_at)
  SELECT jt.branch_id, jt.branch_name, jt.city, jt.status,
         NVL(TO_TIMESTAMP(jt.created_at,'YYYY-MM-DD"T"HH24:MI:SS'), SYSTIMESTAMP)
  FROM   backup_data bd,
         JSON_TABLE(bd.row_data, '$' COLUMNS (
           branch_id NUMBER PATH '$.branch_id', branch_name VARCHAR2(200) PATH '$.branch_name',
           city VARCHAR2(100) PATH '$.city', status VARCHAR2(50) PATH '$.status',
           created_at VARCHAR2(30) PATH '$.created_at')) jt
  WHERE  bd.backup_id = p_backup_id AND bd.table_name = 'BRANCHES';

  INSERT INTO medicines (medicine_id, name, unit_price)
  SELECT jt.medicine_id, jt.name, jt.unit_price
  FROM   backup_data bd,
         JSON_TABLE(bd.row_data, '$' COLUMNS (
           medicine_id NUMBER PATH '$.medicine_id', name VARCHAR2(200) PATH '$.name',
           unit_price NUMBER PATH '$.unit_price')) jt
  WHERE  bd.backup_id = p_backup_id AND bd.table_name = 'MEDICINES';

  INSERT INTO users (user_id, branch_id, username, password_hash, full_name, role,
                     failed_attempts, locked_until, created_at)
  SELECT jt.user_id, jt.branch_id, jt.username, jt.password_hash, jt.full_name, jt.role,
         NVL(jt.failed_attempts, 0),
         TO_TIMESTAMP(jt.locked_until,'YYYY-MM-DD"T"HH24:MI:SS'),
         NVL(TO_TIMESTAMP(jt.created_at,'YYYY-MM-DD"T"HH24:MI:SS'), SYSTIMESTAMP)
  FROM   backup_data bd,
         JSON_TABLE(bd.row_data, '$' COLUMNS (
           user_id NUMBER PATH '$.user_id', branch_id NUMBER PATH '$.branch_id',
           username VARCHAR2(100) PATH '$.username', password_hash VARCHAR2(200) PATH '$.password_hash',
           full_name VARCHAR2(200) PATH '$.full_name', role VARCHAR2(50) PATH '$.role',
           failed_attempts NUMBER PATH '$.failed_attempts',
           locked_until VARCHAR2(30) PATH '$.locked_until',
           created_at VARCHAR2(30) PATH '$.created_at')) jt
  WHERE  bd.backup_id = p_backup_id AND bd.table_name = 'USERS'
  AND    jt.username != 'superadmin';

  INSERT INTO patients (patient_id, branch_id, full_name, gender, dob, phone, address, created_at)
  SELECT jt.patient_id, jt.branch_id, jt.full_name, jt.gender,
         TO_DATE(jt.dob,'YYYY-MM-DD'), jt.phone, jt.address,
         NVL(TO_TIMESTAMP(jt.created_at,'YYYY-MM-DD"T"HH24:MI:SS'), SYSTIMESTAMP)
  FROM   backup_data bd,
         JSON_TABLE(bd.row_data, '$' COLUMNS (
           patient_id NUMBER PATH '$.patient_id', branch_id NUMBER PATH '$.branch_id',
           full_name VARCHAR2(200) PATH '$.full_name', gender VARCHAR2(20) PATH '$.gender',
           dob VARCHAR2(20) PATH '$.dob', phone VARCHAR2(50) PATH '$.phone',
           address VARCHAR2(500) PATH '$.address', created_at VARCHAR2(30) PATH '$.created_at')) jt
  WHERE  bd.backup_id = p_backup_id AND bd.table_name = 'PATIENTS';

  INSERT INTO doctors (doctor_id, branch_id, full_name, specialty, phone)
  SELECT jt.doctor_id, jt.branch_id, jt.full_name, jt.specialty, jt.phone
  FROM   backup_data bd,
         JSON_TABLE(bd.row_data, '$' COLUMNS (
           doctor_id NUMBER PATH '$.doctor_id', branch_id NUMBER PATH '$.branch_id',
           full_name VARCHAR2(200) PATH '$.full_name', specialty VARCHAR2(200) PATH '$.specialty',
           phone VARCHAR2(50) PATH '$.phone')) jt
  WHERE  bd.backup_id = p_backup_id AND bd.table_name = 'DOCTORS';

  INSERT INTO stock (stock_id, branch_id, medicine_id, quantity)
  SELECT jt.stock_id, jt.branch_id, jt.medicine_id, jt.quantity
  FROM   backup_data bd,
         JSON_TABLE(bd.row_data, '$' COLUMNS (
           stock_id NUMBER PATH '$.stock_id', branch_id NUMBER PATH '$.branch_id',
           medicine_id NUMBER PATH '$.medicine_id', quantity NUMBER PATH '$.quantity')) jt
  WHERE  bd.backup_id = p_backup_id AND bd.table_name = 'STOCK';

  INSERT INTO stock_transfers (transfer_id, medicine_id, from_branch, to_branch, quantity, status, requested_at)
  SELECT jt.transfer_id, jt.medicine_id, jt.from_branch, jt.to_branch, jt.quantity, jt.status,
         NVL(TO_TIMESTAMP(jt.requested_at,'YYYY-MM-DD"T"HH24:MI:SS'), SYSTIMESTAMP)
  FROM   backup_data bd,
         JSON_TABLE(bd.row_data, '$' COLUMNS (
           transfer_id NUMBER PATH '$.transfer_id', medicine_id NUMBER PATH '$.medicine_id',
           from_branch NUMBER PATH '$.from_branch', to_branch NUMBER PATH '$.to_branch',
           quantity NUMBER PATH '$.quantity', status VARCHAR2(50) PATH '$.status',
           requested_at VARCHAR2(30) PATH '$.requested_at')) jt
  WHERE  bd.backup_id = p_backup_id AND bd.table_name = 'STOCK_TRANSFERS';

  INSERT INTO invoices (invoice_id, branch_id, patient_id, amount, status, created_at)
  SELECT jt.invoice_id, jt.branch_id, jt.patient_id, jt.amount, jt.status,
         NVL(TO_TIMESTAMP(jt.created_at,'YYYY-MM-DD"T"HH24:MI:SS'), SYSTIMESTAMP)
  FROM   backup_data bd,
         JSON_TABLE(bd.row_data, '$' COLUMNS (
           invoice_id NUMBER PATH '$.invoice_id', branch_id NUMBER PATH '$.branch_id',
           patient_id NUMBER PATH '$.patient_id', amount NUMBER PATH '$.amount',
           status VARCHAR2(50) PATH '$.status', created_at VARCHAR2(30) PATH '$.created_at')) jt
  WHERE  bd.backup_id = p_backup_id AND bd.table_name = 'INVOICES';

  INSERT INTO appointments (appointment_id, branch_id, patient_id, doctor_id, appointment_date, status)
  SELECT jt.appointment_id, jt.branch_id, jt.patient_id, jt.doctor_id,
         TO_TIMESTAMP(jt.appointment_date,'YYYY-MM-DD"T"HH24:MI:SS'), jt.status
  FROM   backup_data bd,
         JSON_TABLE(bd.row_data, '$' COLUMNS (
           appointment_id NUMBER PATH '$.appointment_id', branch_id NUMBER PATH '$.branch_id',
           patient_id NUMBER PATH '$.patient_id', doctor_id NUMBER PATH '$.doctor_id',
           appointment_date VARCHAR2(30) PATH '$.appointment_date',
           status VARCHAR2(50) PATH '$.status')) jt
  WHERE  bd.backup_id = p_backup_id AND bd.table_name = 'APPOINTMENTS';

  BEGIN v_ip := NVL(OWA_UTIL.GET_CGI_ENV('REMOTE_ADDR'), 'SYSTEM');
  EXCEPTION WHEN OTHERS THEN v_ip := 'SYSTEM'; END;

  BEGIN SELECT branch_id INTO v_branch_id FROM users WHERE user_id = p_user_id;
  EXCEPTION WHEN NO_DATA_FOUND THEN v_branch_id := NULL; END;

  INSERT INTO audit_logs (user_id, branch_id, action, ip_address, log_time)
  VALUES (p_user_id, v_branch_id, 'RESTORE ' || v_file, v_ip, SYSTIMESTAMP);

  COMMIT;
  hgms_ctx.g_restoring := FALSE;
EXCEPTION
  WHEN OTHERS THEN
    ROLLBACK;
    hgms_ctx.g_restoring := FALSE;
    RAISE;
END;
/

-- ---------------------------------------------------------------------
-- 6. Audit log protection: logs cannot be edited or deleted
--    (re-created here; adjust if your original trigger names differ)
-- ---------------------------------------------------------------------
CREATE OR REPLACE TRIGGER trg_audit_logs_immutable
BEFORE UPDATE OR DELETE ON audit_logs
BEGIN
  RAISE_APPLICATION_ERROR(-20099, 'Audit logs cannot be modified or deleted.');
END;
/

-- ---------------------------------------------------------------------
-- 7. Delete allowed only for Super Admin (inside app 100); restore bypasses
-- ---------------------------------------------------------------------
BEGIN
  FOR t IN (SELECT column_value AS tn FROM TABLE(sys.odcivarchar2list(
      'PATIENTS','DOCTORS','APPOINTMENTS','INVOICES','MEDICINES',
      'STOCK','STOCK_TRANSFERS','USERS','BRANCHES'))) LOOP
    EXECUTE IMMEDIATE
      'CREATE OR REPLACE TRIGGER trg_no_delete_' || LOWER(t.tn) ||
      ' BEFORE DELETE ON ' || t.tn ||
      ' BEGIN IF NOT hgms_ctx.g_restoring AND V(''APP_ID'') = ''100'' ' ||
      'AND NVL(V(''G_ROLE''),''NONE'') != ''SUPER_ADMIN'' THEN ' ||
      'RAISE_APPLICATION_ERROR(-20010, ''Only Super Admin can delete records.''); ' ||
      'END IF; END;';
  END LOOP;
END;
/

-- ---------------------------------------------------------------------
-- 8. Only Super Admin can add Branches, Stock, Stock Transfers
-- ---------------------------------------------------------------------
BEGIN
  FOR t IN (SELECT 'BRANCHES' AS tn, 'branches' AS nm FROM dual UNION ALL
            SELECT 'STOCK', 'stock' FROM dual UNION ALL
            SELECT 'STOCK_TRANSFERS', 'transfers' FROM dual) LOOP
    EXECUTE IMMEDIATE
      'CREATE OR REPLACE TRIGGER trg_only_sa_insert_' || t.nm ||
      ' BEFORE INSERT ON ' || t.tn ||
      ' BEGIN IF NOT hgms_ctx.g_restoring AND V(''APP_ID'') = ''100'' ' ||
      'AND NVL(V(''G_ROLE''),''NONE'') != ''SUPER_ADMIN'' THEN ' ||
      'RAISE_APPLICATION_ERROR(-20020, ''Only Super Admin can add this record.''); ' ||
      'END IF; END;';
  END LOOP;
END;
/

-- ---------------------------------------------------------------------
-- 9. Branch Admin can manage users of own branch only
-- ---------------------------------------------------------------------
CREATE OR REPLACE TRIGGER trg_users_own_branch
BEFORE INSERT OR UPDATE OF branch_id ON users
FOR EACH ROW
BEGIN
  IF NOT hgms_ctx.g_restoring AND V('APP_ID') = '100'
     AND V('G_ROLE') IS NOT NULL
     AND V('G_ROLE') != 'SUPER_ADMIN' THEN
    IF :NEW.branch_id IS NULL
       OR :NEW.branch_id != TO_NUMBER(V('G_BRANCH_ID')) THEN
      RAISE_APPLICATION_ERROR(-20030, 'You can only manage users of your own branch.');
    END IF;
  END IF;
END;
/

-- ---------------------------------------------------------------------
-- 10. Audit triggers: ADD / EDIT / DELETE for every data table
-- ---------------------------------------------------------------------
BEGIN
  FOR t IN (SELECT 'PATIENTS' tn, 'patient_id' pk FROM dual UNION ALL
            SELECT 'DOCTORS','doctor_id' FROM dual UNION ALL
            SELECT 'APPOINTMENTS','appointment_id' FROM dual UNION ALL
            SELECT 'INVOICES','invoice_id' FROM dual UNION ALL
            SELECT 'MEDICINES','medicine_id' FROM dual UNION ALL
            SELECT 'STOCK','stock_id' FROM dual UNION ALL
            SELECT 'STOCK_TRANSFERS','transfer_id' FROM dual UNION ALL
            SELECT 'USERS','user_id' FROM dual UNION ALL
            SELECT 'BRANCHES','branch_id' FROM dual) LOOP
    EXECUTE IMMEDIATE
      'CREATE OR REPLACE TRIGGER trg_audit_' || LOWER(t.tn) ||
      ' AFTER INSERT OR UPDATE OR DELETE ON ' || t.tn ||
      ' FOR EACH ROW BEGIN ' ||
      ' IF NOT hgms_ctx.g_restoring AND V(''APP_ID'') = ''100'' AND V(''G_USER_ID'') IS NOT NULL THEN ' ||
      ' log_action(CASE WHEN INSERTING THEN ''ADD '' WHEN UPDATING THEN ''EDIT '' ELSE ''DELETE '' END || ''' || t.tn ||
      ' #'' || CASE WHEN DELETING THEN :OLD.' || t.pk || ' ELSE :NEW.' || t.pk || ' END); ' ||
      ' END IF; END;';
  END LOOP;
END;
/
