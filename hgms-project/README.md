# Hospital Group Management System (HGMS)

A multi-branch hospital management system built on **Oracle Database** and **Oracle APEX**, developed as an Enterprise Systems semester project.

All branches share one central database. Every branch-related record carries a `branch_id`, and each Branch Admin sees only the data of their own branch.

## Features

### Shared database and branch isolation
- One central Oracle schema (`HGMS`) with 9 data tables plus audit and backup tables
- `branch_id` on all branch-related records
- Branch Admins see and manage only their own branch (enforced in reports, forms, validations and database triggers)

### Roles
- **Super Admin:** adds branches, adds users for any branch, manages stock and stock transfers, takes backups and restores them, deletes records
- **Branch Admin:** adds users for their own branch only, manages patients, doctors, appointments and invoices of their own branch
- Other roles supported: Doctor, Nurse, Reception, Pharmacist, Accountant

### Modules
- Branches, Users, Patients, Doctors, Appointments
- **Finance:** Invoices and billing
- **Stock Transfer:** Medicines, Stock and transfers between branches
- Dashboard with summary cards and charts

### Backup and restore
- **Backup Now** button (Super Admin only)
- Automatic daily backup through `DBMS_SCHEDULER` (21:00)
- Backups are stored in a **separate schema (`HGMS_BACKUP`)**. The application account has only `SELECT` and `INSERT` rights on it, and the schema account is locked
- Restore from a list of backups, with a confirmation prompt
- Restore rebuilds all 9 data tables in foreign-key-safe order and rolls back on error

### Audit logs (not editable)
- Logs logins (success, failed, blocked, locked), add/edit/delete, backups and restores
- Each entry has date and time, user, branch and IP address
- Database triggers block any `UPDATE` or `DELETE` on the log table

### Security
- Passwords hashed with **SHA-256** (`STANDARD_HASH`); plain passwords are never stored or displayed
- Account lockout: 5 wrong attempts lock the account for 10 minutes
- SQL injection protection through bind variables
- XSS protection through APEX output escaping
- Server-side role checks: authorization schemes, validations and database triggers (not only hidden buttons)
- Delete and sensitive inserts restricted to Super Admin at database level

## Tech stack
- Oracle Database Free (PDB `FREEPDB1`)
- Oracle APEX 26.2
- Oracle REST Data Services (ORDS)
- PL/SQL

## Repository structure

```
hgms-project/
├── README.md
├── database/
│   ├── 01_tables.sql
│   ├── 02_procedures_triggers.sql
│   ├── 03_hgms_backup_schema.sql
│   └── 04_scheduler_job.sql
├── apex/
│   └── f100.sql
└── docs/
    ├── er_diagram.png
    └── screenshots/
```

## Setup

Run the scripts in this order.

1. **Backup schema** (as `SYSTEM`, connected to `FREEPDB1`)
   Open `database/03_hgms_backup_schema.sql`, replace `<StrongPassword>` with your own password, then run it.
   Note: it grants rights to the `HGMS` user, so create the `HGMS` schema (and APEX workspace) first.
2. **Tables** (as `HGMS`): run `database/01_tables.sql`
3. **Procedures and triggers** (as `HGMS`): run `database/02_procedures_triggers.sql`
4. **Scheduler jobs** (as `HGMS`): run `database/04_scheduler_job.sql`
5. **Application:** in APEX go to *App Builder > Import* and import `apex/f100.sql`
6. **Create the first user** (Super Admin). Generate the hash with:
   ```sql
   SELECT STANDARD_HASH('YourPassword', 'SHA256') FROM dual;
   ```
   then insert the user with role `SUPER_ADMIN`. After that, further users can be added through the application.

## Demo credentials
Demo credentials are not stored in this repository. Create your own Super Admin as described in step 6.

## Database overview

| Table | Purpose |
|---|---|
| BRANCHES | Hospital branches |
| USERS | Login accounts (hashed passwords, lockout fields) |
| PATIENTS, DOCTORS, APPOINTMENTS | Clinical data, per branch |
| INVOICES | Finance module |
| MEDICINES, STOCK, STOCK_TRANSFERS | Stock transfer module |
| AUDIT_LOGS | Non-editable activity log |
| HGMS_BACKUP.BACKUPS, BACKUP_DATA | Backups (separate schema, accessed through synonyms) |

## ER diagram
![ER Diagram](docs/er_diagram.png)

## Author
**<Your Name>**, Enterprise Systems semester project
