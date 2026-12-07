-- Read-only login for mission control. Roles are cluster-wide: create once, tolerate a concurrent migrate.
DO $$ BEGIN
  BEGIN
    CREATE ROLE gd_mission LOGIN;
  EXCEPTION WHEN duplicate_object THEN NULL;
  END;
  EXECUTE format('GRANT CONNECT ON DATABASE %I TO gd_mission', current_database());
  -- No temp tables for anyone but the owner (gd is superuser, unaffected).
  EXECUTE format('REVOKE TEMP ON DATABASE %I FROM PUBLIC', current_database());
END $$;
ALTER ROLE gd_mission SET default_transaction_read_only = on;
GRANT USAGE ON SCHEMA public TO gd_mission;
GRANT SELECT ON ALL TABLES IN SCHEMA public TO gd_mission;
ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT SELECT ON TABLES TO gd_mission;
