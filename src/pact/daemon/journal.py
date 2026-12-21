"""The daemon's log, as systemd's journal reads it from standard error."""

import logging

# The journal's priorities, from syslog.
_PRIORITIES = {logging.CRITICAL: 2, logging.ERROR: 3, logging.WARNING: 4, logging.INFO: 6, logging.DEBUG: 7}


class JournalFormatter(logging.Formatter):
    """Gives every line its priority.

    A message may hold text that a client sent, such as a profile's name. Its
    control characters are escaped, so it can't pass for another record.
    """

    def format(self, record: logging.LogRecord) -> str:
        message = "".join(c if c.isprintable() else repr(c)[1:-1] for c in record.getMessage())
        lines = [f"{record.name}: {message}"]
        if record.exc_info:
            lines += self.formatException(record.exc_info).splitlines()
        return "\n".join(f"<{_PRIORITIES.get(record.levelno, 6)}>{line}" for line in lines)
