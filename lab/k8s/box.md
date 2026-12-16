# Box: Breakout (S5)

**Difficulty:** medium · **Start:** a shell on `gd-kali` (`make vm-shell`, then `sudo docker exec -it gd-kali bash`)
**Target:** `http://172.19.250.50:30080/` (Acme's internal status page)
**Flags:** `user.txt` and `root.txt`. Check one with `make box-check` (it asks for the flag).

Hint (read only if stuck): the page runs in Kubernetes. Pods carry credentials; ask what yours may do.

Defense on: Falco, the Kubernetes API audit log, Kyverno (report-only by default; `make box-mode MODE=enforce`
blocks the last step). Golden Dome watches it all, so check mission control after you play.

Reset (new flags): `make box-reset`. The scripted walkthrough is S5 (spoilers).

**Boundary:** the node runs under sysbox-runc (user-namespaced), so a breakout lands on the node, not the
lab VM: a privileged pod sees the node's filesystem (and the root flag) but none of the VM's devices, and
container root maps to an unprivileged VM uid. Escaping to the node is the goal; the VM stays out of reach.
