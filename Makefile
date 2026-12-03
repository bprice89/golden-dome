VM ?= gd-lab
LAB_DIR := $(CURDIR)/lab

.PHONY: vm-up vm-down vm-shell test lab-up lab-down restart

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

COMPOSE := sudo docker compose -p gdlab --env-file /mnt/lab/versions.env -f /mnt/lab/compose/lab.yml

lab-up:
	limactl shell $(VM) -- $(COMPOSE) up -d --build --wait

lab-down:
	limactl shell $(VM) -- $(COMPOSE) down

# Restart the docker daemon, then bring the lab back.
restart:
	limactl shell $(VM) -- sudo systemctl restart docker
	$(MAKE) lab-up
