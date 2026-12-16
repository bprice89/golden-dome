# Agent lanes on mission control

Short design (small change). Approved 2026-12-16.

## Why

The pipeline is three agents (triage, investigate, respond), but the board shows none of them; runs are only
visible inside one case's drawer. Seeing each agent as its own lane shows the hand-offs live, and gives M7
(attacks on the agents) a place to show which agent was hit.

## Goals

- One board-wide panel with a lane per agent: triage, investigate, respond.
- Each lane: queue counts (pending / running jobs), tokens in the last hour, up to 5 newest items.
- Items: running jobs first (`case N · running`), then newest finished runs (verdict or status, tokens, age).
  Runs with status `rejected`, `budget_exceeded` or `error` show red with the reason.
- Respond lane: actions waiting for approval listed first.
- Injection marker on a run whose input alerts (`agent_steps.input_alert_ids`) have non-empty `injection_flags`.
- Clicking an item opens that case's drawer.

## Non-goals

- Agent controls (pause, retry), a lane for the `memory_embed` job, new tables or columns, animation.

## Constraints

- Read-only: one new `GET /api/agents`, polled on the board's existing 2.5 s loop; re-render only on change.
- No animation (board already heats the laptop).
- Job kinds match agent names (`triage`, `investigate`, `respond`), so queue counts come from `jobs` directly.

## Approaches

- **A. Board-wide panel, one lane per agent (picked).** Shows hand-offs across cases live.
- B. Lanes inside the case drawer. Smaller, but agents are only visible after opening a case.

## Decided

- Placement: the bottom strip becomes two tabs, **Agents** (default) and **S1 attack run**; last pick kept in
  `localStorage`.
- Tests for the query and the API, in the style of the existing mission tests.

## Left to the builder

- Exact item text and short verdict wording; CSS within the current board style.
