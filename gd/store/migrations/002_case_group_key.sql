-- Set only on catch-all cases for alerts with no subject entity ('unattributed:<observer>').
ALTER TABLE cases ADD COLUMN group_key text;
