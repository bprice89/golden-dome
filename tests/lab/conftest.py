import subprocess

VM_NAME = "gd-lab"


def vm(cmd: str, check: bool = True) -> subprocess.CompletedProcess:
    """Run a shell command inside the lab VM."""
    return subprocess.run(
        ["limactl", "shell", VM_NAME, "--", "bash", "-lc", cmd],
        capture_output=True,
        text=True,
        check=check,
    )


def docker(args: str) -> subprocess.CompletedProcess:
    return vm(f"sudo docker {args}")
