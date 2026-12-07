"""Case queries shared by the CLI and mission control."""

# Case alerts the latest ok triage didn't see and that are newer than its oldest shown alert:
# its verdict doesn't cover them. (Older unseen ones were dropped by the prompt cap on purpose.)
FRESH_SQL = """(SELECT count(*) FROM case_alerts ca JOIN alerts a ON a.id = ca.alert_id,
             (SELECT input_alert_ids AS ids FROM agent_steps WHERE case_id = c.id AND agent = 'triage'
               AND status = 'ok' ORDER BY id DESC LIMIT 1) s
           WHERE ca.case_id = c.id AND NOT a.id = ANY(s.ids)
             AND a.time > (SELECT min(time) FROM alerts WHERE id = ANY(s.ids)))"""
