class SecuraError(Exception):
    """Raised when Secura itself cannot do its job. The CLI maps it to exit code 2,
    so a failed scan never looks like a clean one."""
