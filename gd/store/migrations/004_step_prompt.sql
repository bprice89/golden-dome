-- The user prompt exactly as sent; the system prompt is versioned by prompt_version.
ALTER TABLE agent_steps ADD COLUMN prompt text;
