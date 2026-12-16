# Box: Breakout (S5)

**Difficulty:** medium · **Start:** a shell on `gd-kali` (`make vm-shell`, then `sudo docker exec -it gd-kali bash`)
**Target:** `http://172.19.250.50:30080/` (Acme's internal status page)
**Flags:** `user.txt` and `root.txt`. Check one with `make box-check` (it asks for the flag).

Hint (read only if stuck): the page runs in Kubernetes. Pods carry credentials; ask what yours may do.

Defense on: Falco, the Kubernetes API audit log, Kyverno (report-only by default; `make box-mode MODE=enforce`
blocks the last step). Golden Dome watches it all, so check mission control after you play.

Reset (new flags): `make box-reset`. The scripted walkthrough is S5 (spoilers).

**Boundary (known):** the node runs as a privileged container on the lab VM, so a privileged pod (step 4)
can also reach the VM itself, not only the node — a real, well-known Kubernetes risk. In this lab that means
a full escape can touch the VM's sensors and flags. Hardening the node with a user-namespaced runtime
(sysbox) is tracked in the design doc; until then, treat a solved box as VM-level access and rebuild the VM
if you want a clean slate.
