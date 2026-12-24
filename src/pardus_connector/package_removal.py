"""What is done before the package is removed: ``python3 -m pardus_connector.package_removal``, from its ``prerm``.

Everything else stays as it is, so that the PC stays on the network. But the
password somebody logged in to the PC with is deleted when they log out (Q86),
and no daemon will be there to do that. The machine's connection takes over.
"""

import logging
import sys

from pardus_connector import settings
from pardus_connector.backends.networkmanager import NetworkManager
from pardus_connector.errors import PardusConnectorError
from pardus_connector.profiles import Profiles

log = logging.getLogger("pardus_connector.package_removal")


def forget_logins(profiles: Profiles) -> bool:
    """Delete every connection with the password of a login to the PC. Return whether that worked."""
    done = True
    for name in profiles.names():
        try:
            profile, _ = profiles.inspect(name)
            if profile is not None and profiles.stored_login(profile) is not None:
                profiles.forget_login(profile)
        except PardusConnectorError as error:
            log.error("the password of a login may still be in the connection of profile %s: %s", name, error)
            done = False
    return done


def main() -> int:
    logging.basicConfig(level=logging.WARNING, format="pardus-connector: %(message)s")
    return 0 if forget_logins(Profiles(NetworkManager(cable_prefix=settings.load().cable_prefix))) else 1


if __name__ == "__main__":
    sys.exit(main())
