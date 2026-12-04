"""Shared router operations used by the VPN controllers."""
import os
from pathlib import Path
import subprocess
import tempfile


class Problem(Exception):
    """A diagnostic suitable for display in LuCI."""


def command(*args, check=True, data=None, timeout=8):
    try:
        result = subprocess.run(args, input=data, text=True, stdout=subprocess.PIPE,
                                stderr=subprocess.DEVNULL, timeout=timeout)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise Problem('Could not complete the %s command.' % Path(args[0]).name) from exc
    if check and result.returncode:
        raise Problem('%s failed. Check the router service and retry.' % Path(args[0]).name)
    return result


def atomic(path, content):
    with tempfile.NamedTemporaryFile(mode='w', dir=path.parent, delete=False) as temp:
        try:
            temp.write(content)
            temp.flush()
            os.fsync(temp.fileno())
            os.replace(temp.name, path)
        finally:
            if os.path.exists(temp.name):
                os.unlink(temp.name)
