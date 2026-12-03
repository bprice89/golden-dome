VM ?= gd-lab
LAB_DIR := $(CURDIR)/lab

.PHONY: vm-up vm-down vm-shell test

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
