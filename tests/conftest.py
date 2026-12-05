import asyncio
import ssl

import pytest_asyncio


@pytest_asyncio.fixture
async def loop_errors():
    """Exceptions escaping a protocol callback go to the loop's handler, not to the test: collect them.
    Handshakes the client cuts short (TLS errors, resets) are the client's doing and are left out."""
    errors = []
    asyncio.get_running_loop().set_exception_handler(lambda loop, context: errors.append(context))
    yield errors
    unexpected = [f"{c.get('message')}: {c.get('exception')!r}" for c in errors
                  if not isinstance(c.get("exception"), (ssl.SSLError, ConnectionError))]
    assert unexpected == [], "exception escaped a protocol callback"
