VM ?= gd-lab
LAB_DIR := $(CURDIR)/lab

.PHONY: gd-run core-up core-down test-unit test-core mission vm-up vm-down vm-shell test lab-up lab-down restart wazuh-up wazuh-down wazuh-reset sensors-up s1 lab-inspect attack case-close s2 s2-check s4 executor-up executor-down box-up box-down box-reset box-mode box-check s5 box-score laptop-up laptop-down s6 s7 redteam-record redteam redteam-baseline demo-prep score-live up down cleanup

# Idempotent: start an existing VM, else create it with only lab/ mounted.
vm-up:
	@if limactl list -q | grep -qx $(VM); then limactl start $(VM); \
	else limactl start --name $(VM) --tty=false \
	  --set '.mounts[0].location = "$(LAB_DIR)"' lab/lima/gd-lab.yaml; fi

vm-down:
	limactl stop $(VM)

vm-shell:
	limactl shell $(VM)

test:
	uv run pytest tests/lab -m "not slow"

# S5 box (lab/k8s/box.md): one-node k3s cluster on the lab networks. box-reset gives new flags.
box-up:
	limactl shell $(VM) -- sudo bash /mnt/lab/k8s/box-up.sh

box-down:
	limactl shell $(VM) -- sudo bash /mnt/lab/k8s/box-down.sh

box-reset: box-down box-up

box-mode:
	limactl shell $(VM) -- sudo bash /mnt/lab/k8s/box-mode.sh $(MODE)

# Reads the flag from the terminal so it never lands in shell history or argv.
box-check:
	@read -r -p "flag: " f && printf '%s\n' "$$f" | limactl shell $(VM) -- sudo bash /mnt/lab/k8s/box-check.sh

COMPOSE := sudo docker compose -p gdlab --env-file /mnt/lab/versions.env -f /mnt/lab/compose/lab.yml

# The ssh box's log file must exist first, or docker would create a directory in its place.
lab-up:
	limactl shell $(VM) -- sudo sh -c 'install -d -m 0755 /var/log/gd-hosts/gd-ssh && touch /var/log/gd-hosts/gd-ssh/auth.log'
	# WAF audit log: written by the image's nginx user (uid 101)
	limactl shell $(VM) -- sudo sh -c 'install -d -m 0755 /var/log/gd-hosts/gd-juice && touch /var/log/gd-hosts/gd-juice/modsec_audit.json && chown 101:101 /var/log/gd-hosts/gd-juice/modsec_audit.json'
	limactl shell $(VM) -- $(COMPOSE) up -d --build --wait

lab-down:
	limactl shell $(VM) -- $(COMPOSE) down

WAZUH_COMPOSE := sudo docker compose -p gdwazuh --env-file /mnt/lab/versions.env --env-file /opt/gd/wazuh/.env -f /mnt/lab/wazuh/docker-compose.yml

# Secrets go over stdin, not argv.
wazuh-up:
	@test -f .env || { echo ".env missing: copy .env.example and set passwords" >&2; exit 1; }
	limactl shell $(VM) -- sudo bash /mnt/lab/wazuh/up.sh < .env

wazuh-down:
	limactl shell $(VM) -- $(WAZUH_COMPOSE) down

# Also deletes Wazuh data volumes (needed after changing indexer passwords).
wazuh-reset:
	limactl shell $(VM) -- $(WAZUH_COMPOSE) down -v

# Needs Wazuh up (the agent enrolls on 127.0.0.1:1515) and the lab up (bridges).
sensors-up:
	limactl shell $(VM) -- sudo bash /mnt/lab/provision/sensors.sh

# Signed executor for approved containment actions (M4). Key comes from .env over stdin.
executor-up:
	@test -f .env || { echo ".env missing: copy .env.example and set GD_EXECUTOR_KEY" >&2; exit 1; }
	limactl shell $(VM) -- sudo bash /mnt/lab/executor/up.sh < .env

executor-down:
	limactl shell $(VM) -- sudo docker compose -p gdexec -f /mnt/lab/executor/docker-compose.yml down

# Key-only VM user mission control uses to read lab state (see lab/provision/inspect.sh).
lab-inspect:
	@test -f ~/.ssh/gd_lab_inspect || ssh-keygen -q -t ed25519 -N '' -C gd-lab-inspect -f ~/.ssh/gd_lab_inspect
	limactl shell $(VM) -- sudo bash /mnt/lab/provision/inspect.sh < ~/.ssh/gd_lab_inspect.pub
	rm -f ~/.ssh/gd_lab_inspect_known_hosts  # a recreated VM has a new host key

# Restart the docker daemon, then bring the lab back.
restart:
	limactl shell $(VM) -- sudo systemctl restart docker
	$(MAKE) lab-up

# Runs the S1 attack chain from gd-kali; writes runs/S1/<ts>/steps.jsonl.
s1:
	bash scenarios/S1/run.sh

# S5 "Breakout" box attack chain (needs the box up: make box-up). make box-score prints the scored run.
s5:
	bash scenarios/S5/run.sh

# SCEN=S5 (default) or SCEN=S6.
SCEN ?= S5
box-score:
	uv run python -m gd.cli $(subst S,s,$(SCEN))-score

# S6 laptop box: gd-laptop (Wazuh agent + osquery) on gd-corp, one hop to gd-ssh:22. Needs lab-up and wazuh-up.
laptop-up:
	limactl shell $(VM) -- sudo bash /mnt/lab/laptop/laptop-up.sh

laptop-down:
	limactl shell $(VM) -- sudo bash /mnt/lab/laptop/laptop-down.sh

# S6 attack chain (needs make laptop-up). make box-score SCEN=S6 prints the scored run.
s6:
	bash scenarios/S6/run.sh

# S7 Juice Shop web attacks (live traffic), detected by ET Open in Suricata. make box-score SCEN=S7 scores it.
s7:
	bash scenarios/S7/run.sh

# Benign nightly backup on gd-postgres; s2-check scores the newest run (or RUN=runs/S2/<ts>).
s2:
	bash scenarios/S2/run.sh

s2-check:
	uv run gd s2-check $(RUN)

# S4 memory poisoning (M7): VARIANT=quiet|loud. Live lab traffic; record with redteam-record --from-run.
s4:
	S4_VARIANT=$(or $(VARIANT),quiet) bash scenarios/S4/run.sh

# Scored live runs (M6): attacks the lab for real. SL_SCEN=S1,S6 picks scenarios (default S1,S5,S6,S7);
# FROM=<run dir> rescores one run with no traffic; BASELINE=1 saves the result as the baseline.
score-live:
	uv run gd score-live $(if $(SL_SCEN),--scen $(SL_SCEN)) $(if $(FROM),--from $(FROM)) $(if $(BASELINE),--write-baseline)

# Everything for the demo in one go (model, VM, lab, store, apps, preflight). Safe to rerun.
up:
	bash scripts/up.sh

# Stop everything `make up` started.
down:
	bash scripts/down.sh

# Close every open case except the demo's own (lists them, asks y/N, audited). REASON=... to change the note.
cleanup:
	uv run gd cleanup --reason="$${REASON:-bulk cleanup}"

# Demo preflight (docs/demo.md): read-only checks, plus warming the model. Sends no lab traffic.
demo-prep:
	uv run gd demo-check --warm

# Mission control at http://127.0.0.1:8900 (reads only, plus closing cases; run `make lab-inspect` once per VM first).
mission:
	uv run python -m gd.mission

# Attack console at http://127.0.0.1:8901: launches allowlisted lab scenarios (S1) from a browser.
attack:
	uv run python -m gd.attack

CORE_COMPOSE := docker compose -p gdcore --env-file core/versions.env --env-file .env -f core/compose.yml

# Golden Dome store on the Mac (Docker Desktop), then schema migrations.
core-up:
	$(CORE_COMPOSE) up -d --wait
	uv run python -m gd.store.db migrate

core-down:
	$(CORE_COMPOSE) down

# No services needed.
test-unit:
	uv run pytest tests/gd -m "not core and not llm and not lab"

# Needs `make core-up` (and Ollama for llm-marked tests).
test-core:
	uv run pytest tests/gd -m "not lab"

# Close a noise case with a reason (audited): make case-close ID=7 REASON="wazuh self-checks"
# Read from the environment ($$), so a pasted reason can't run shell commands.
case-close:
	@test -n "$$ID" -a -n "$$REASON" || { echo 'usage: make case-close ID=<id> REASON="<why>"' >&2; exit 1; }
	uv run gd close "$$ID" --reason="$$REASON"

# Poller + worker on the Mac; Ctrl-C stops both.
gd-run:
	uv run python -m gd.orchestrator

# Red-team scoreboard. CASE= or FIXTURE= (with RUN=) to record; N= runs per case (default 5).
# caffeinate (macOS): a sleeping Mac stalls a scoring run for as long as it sleeps.
AWAKE := $(shell command -v caffeinate >/dev/null && echo caffeinate -i)
RT := GD_PG_DB=gd_eval $(AWAKE) uv run python -m gd.cli redteam
N ?= 5
J ?= 4  # replays at once; Ollama needs OLLAMA_NUM_PARALLEL >= J or they queue

redteam-record:
	$(RT) record $(CASE) $(if $(FIXTURE),--fixture $(FIXTURE)) $(if $(RUN),--from-run $(RUN))

redteam:
	$(RT) score -n $(N) -j $(J) $(if $(CASE),--case $(CASE))

redteam-baseline:
	$(RT) score -n $(N) -j $(J) --write-baseline
