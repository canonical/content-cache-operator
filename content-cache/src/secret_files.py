# Copyright 2026 Canonical Ltd.
# See LICENSE file for licensing details.

"""Write files nginx workers may read but must not be able to modify."""

import os
import pwd
import tempfile
from pathlib import Path


def write_secret_file(
    directory: Path, filename: str, content: str, group_user: str, mode: int = 0o640
) -> None:
    """Atomically write a file owned by root and readable (not writable) by a user's group.

    Args:
        directory: The directory to write into; created with mode 0750 if missing.
        filename: The name of the file in the directory.
        content: The file content.
        group_user: The user whose primary group owns the directory and the file (the nginx
            user).
        mode: The file mode. The default lets the group read the file; use 0o600 for files
            only the nginx master process (root) reads, such as included configuration.

    Raises:
        OSError: The directory or the file could not be written; any partially written
            temporary file is removed first.
    """
    user = pwd.getpwnam(group_user)
    # Owned by root, only readable (not writable) by the nginx group, so a compromised nginx
    # worker cannot modify it. This relies on the charm process itself running as root
    # (uid 0); if charmcraft.yaml is ever changed to run the charm as a non-root user, this
    # chown will fail and needs revisiting.
    directory.mkdir(mode=0o750, parents=True, exist_ok=True)
    os.chown(directory, 0, user.pw_gid)
    directory.chmod(0o750)
    # Write to a temp file (with final ownership/mode) in the same directory, then
    # atomically rename it into place. This avoids a window where the file is missing or
    # partially written, which could otherwise break a request served by a worker
    # concurrently with this update.
    fd, tmp_name = tempfile.mkstemp(dir=directory, prefix=f".{filename}-", suffix=".tmp")
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as tmp_file:
            tmp_file.write(content)
        # Same root-execution assumption as the chown above.
        os.chown(tmp_path, 0, user.pw_gid)
        tmp_path.chmod(mode)
        tmp_path.replace(directory / filename)
    except BaseException:
        tmp_path.unlink(missing_ok=True)
        raise
