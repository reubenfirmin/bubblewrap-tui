"""Zero-upward-dependency leaf primitives shared across ``bui.core``.

Layer invariant:
    Modules inside ``bui.core.primitives`` may import ONLY from Python's
    standard library and sibling modules in ``bui.core.primitives``. They must
    never import from higher-level ``bui.core.*``, ``bui.cli.*``, ``bui.tui.*``,
    or ``bui.manager.*`` modules.

Standalone ``python3 -I`` sandbox daemons (``control_server.py``,
``dns_proxy_script.py``, ``port_forwarder.py``, ``detach_holder.py``,
``secrets_handoff.py``) still remain pure-stdlib at top level so they can be
invoked without ``bui`` on ``sys.path``.
"""

from __future__ import annotations
