"""Authenticate to a local, launcher-identified Tor instance."""
import sys

import stem
from custom_lb import _connect_controller
from reload_idle import config_path


def main(port, pid, action):
    config = config_path(port)
    if config.is_symlink() or config.parent.is_symlink():
        return 1
    with config.open() as source:
        control = int([line.split()[1] for line in source if line.startswith("ControlPort ")][-1])
    with _connect_controller(("127.0.0.1", port), control) as controller:
        if controller.get_info("process/pid") != pid or controller.get_info("config-file") != str(config):
            return 1
        if action == "new":
            controller.signal(stem.Signal.NEWNYM)
        print(f"Tor PID {pid}, SOCKS port {port}, control port {control}, action {action}")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main(int(sys.argv[1]), sys.argv[2], sys.argv[3]))
    except Exception:
        sys.exit(1)
